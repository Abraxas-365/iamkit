package authpg

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/event"
	"github.com/Abraxas-365/iamkit/internal/iam/event/adapters/eventpg"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/telemetry"
	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
)

type Repository struct{ db *sqlx.DB }

func New(db *sqlx.DB) *Repository { return &Repository{db} }

type Transaction struct {
	tx *sqlx.Tx
	// Outcomes recorded as metrics once the transaction commits.
	signIns  [][]string // amr of created sessions
	failures int        // wrong passwords counted
	rehashes int        // stale password hashes replaced
}

func Wrap(tx *sqlx.Tx) *Transaction { return &Transaction{tx: tx} }
func (r *Repository) Begin(ctx context.Context) (authentication.Transaction, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, failure(err)
	}
	return Wrap(tx), nil
}
func failure(err error) error {
	if err == nil {
		return nil
	}
	return errx.Wrap(err, "authentication persistence failed", errx.TypeInternal)
}

// credentialError maps "no row" to the same message every credential failure
// uses, so responses never reveal whether an account or grant exists.
func credentialError(err error) error {
	if err == sql.ErrNoRows {
		return errx.Unauthorized("invalid credentials or access token")
	}
	return failure(err)
}
func (t *Transaction) Commit() error {
	if err := t.tx.Commit(); err != nil {
		return failure(err)
	}
	ctx := context.Background()
	for _, amr := range t.signIns {
		telemetry.SignIn(ctx, amr, telemetry.Success)
	}
	for range t.failures {
		telemetry.SignIn(ctx, []string{"pwd"}, telemetry.Failure)
	}
	for range t.rehashes {
		telemetry.PasswordRehash(ctx)
	}
	return nil
}
func (t *Transaction) Rollback() error { return t.tx.Rollback() }

// Emails always contain "@" and usernames never do, so one login matches
// at most one of the two columns.
func (t *Transaction) PasswordUser(ctx context.Context, b authentication.Context, login string) (authentication.PasswordAccount, error) {
	var row authentication.PasswordAccount
	err := t.tx.GetContext(ctx, &row, `SELECT id,email,password_hash,failed_logins,locked_until,password_changed_at,password_change_required FROM users WHERE environment_id=$1 AND (email=$2 OR username=$2) AND active AND kind='human' FOR UPDATE`, b.EnvironmentID, login)
	return row, credentialError(err)
}
func (t *Transaction) ActiveEmail(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (string, error) {
	var email string
	err := t.tx.GetContext(ctx, &email, `SELECT email FROM users WHERE environment_id=$1 AND id=$2 AND active AND kind='human'`, environment, user)
	return email, credentialError(err)
}
func (t *Transaction) ActiveProfile(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (authentication.Profile, error) {
	var row authentication.Profile
	err := t.tx.GetContext(ctx, &row, `SELECT id,email,name,coalesce(username,'') AS username,avatar_url,email_verified,environment_id FROM users WHERE environment_id=$1 AND id=$2 AND active AND kind='human'`, environment, user)
	if errors.Is(err, sql.ErrNoRows) {
		return row, errx.NotFound("user not found")
	}
	return row, failure(err)
}
func (t *Transaction) SetLoginFailures(ctx context.Context, user identity.UserID, failures int, lockedUntil *time.Time) error {
	var environment identity.EnvironmentID
	err := t.tx.GetContext(ctx, &environment, `UPDATE users SET failed_logins=$2,locked_until=$3 WHERE id=$1 RETURNING environment_id`, user, failures, lockedUntil)
	if err != nil || failures == 0 {
		return failure(err)
	}
	t.failures++
	return eventpg.Emit(ctx, t.tx, environment, user.String(), event.LoginFailed, event.Subject{Kind: "user", ID: user.String()},
		map[string]any{"method": "password", "failures": failures, "locked": lockedUntil != nil})
}
func (t *Transaction) SetPassword(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, hash string) error {
	if _, err := t.tx.ExecContext(ctx, `UPDATE users SET password_hash=$3,password_changed_at=now(),password_change_required=false,failed_logins=0,locked_until=NULL WHERE id=$1 AND environment_id=$2`, user, environment, hash); err != nil {
		return failure(err)
	}
	return passwordChanged(ctx, t.tx, environment, user, "sign_in")
}

// RehashPassword swaps a stale hash for a fresh one of the same password.
// Migration 009's triggers skip a password_hash-only change while
// iamkit.password_rehash is on, so sessions and challenges survive; the flag
// is set for this one statement only. password_changed_at, the lockout and
// the event log are not touched. It runs in a savepoint: a failure here must
// not abort the sign-in's transaction.
func (t *Transaction) RehashPassword(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, old, hash string) (err error) {
	if _, err = t.tx.ExecContext(ctx, `SAVEPOINT password_rehash`); err != nil {
		return failure(err)
	}
	defer func() {
		if err != nil {
			t.tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT password_rehash`)
		}
		t.tx.ExecContext(ctx, `RELEASE SAVEPOINT password_rehash`)
	}()
	if _, err = t.tx.ExecContext(ctx, `SELECT set_config('iamkit.password_rehash','on',true)`); err != nil {
		return failure(err)
	}
	res, err := t.tx.ExecContext(ctx, `UPDATE users SET password_hash=$4 WHERE environment_id=$1 AND id=$2 AND password_hash=$3`, environment, user, old, hash)
	if err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			t.rehashes++
		}
	}
	if _, resetErr := t.tx.ExecContext(ctx, `SELECT set_config('iamkit.password_rehash','off',true)`); err == nil {
		err = resetErr
	}
	return failure(err)
}

// passwordChanged records that the user set a new password (never the
// password): at sign-in when it had expired or a change was required, or
// through a reset code.
func passwordChanged(ctx context.Context, tx *sqlx.Tx, environment identity.EnvironmentID, user identity.UserID, method string) error {
	return eventpg.Emit(ctx, tx, environment, user.String(), event.UserPasswordChanged, event.Subject{Kind: "user", ID: user.String()}, map[string]any{"method": method})
}
func (t *Transaction) Audit(ctx context.Context, m authentication.Mutation) error {
	return audit(ctx, t.tx, m)
}
func (t *Transaction) SSORequired(ctx context.Context, b authentication.Context, email string) (bool, error) {
	var required bool
	// A zero organization (hosted login, organization not chosen yet) checks
	// every organization that enforces SSO for the email's domain.
	err := t.tx.GetContext(ctx, &required, `SELECT EXISTS(
		SELECT 1 FROM federation_connections c
		JOIN organization_domains d ON d.organization_id=c.organization_id AND d.environment_id=c.environment_id
		WHERE c.environment_id=$1 AND ($2::uuid IS NULL OR c.organization_id=$2) AND c.active AND c.enforcement='enforced'
		  AND d.domain=$3 AND d.verified_at IS NOT NULL
		  AND NOT EXISTS(SELECT 1 FROM memberships m JOIN users u ON u.id=m.user_id AND u.environment_id=m.environment_id
		                 WHERE m.environment_id=$1 AND m.organization_id=c.organization_id AND u.email=$4 AND m.sso_bypass))`,
		b.EnvironmentID, b.OrganizationID, identity.EmailDomain(email), email)
	return required, failure(err)
}
func (t *Transaction) OrganizationMethods(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (authentication.Methods, error) {
	var out authentication.Methods
	err := t.tx.GetContext(ctx, &out, `SELECT allow_password,allow_email_code,allow_social,allow_passkey AND 'webauthn'=ANY(allowed_factors) AS allow_passkey FROM organizations WHERE environment_id=$1 AND id=$2`, environment, organization)
	return out, credentialError(err)
}
func (t *Transaction) JoinByDomain(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) error {
	return joinByDomain(ctx, t.tx, environment, user)
}

// joinByDomain is Transaction.JoinByDomain on any transaction, shared with
// the sign-up completion.
func joinByDomain(ctx context.Context, tx *sqlx.Tx, environment identity.EnvironmentID, user identity.UserID) error {
	var email string
	err := tx.GetContext(ctx, &email, `SELECT email FROM users WHERE environment_id=$1 AND id=$2 AND active AND kind='human' AND email_verified AND email IS NOT NULL`, environment, user)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return failure(err)
	}
	domain := identity.EmailDomain(email)
	if domain == "" {
		return nil
	}
	// A domain belongs to one organization per environment, so at most one
	// row; ON CONFLICT leaves existing (also inactive) memberships alone.
	var joined []struct {
		Organization identity.OrganizationID `db:"organization_id"`
		Group        identity.GroupID        `db:"domain_join_group_id"`
	}
	err = tx.SelectContext(ctx, &joined, `WITH added AS (
		INSERT INTO memberships(environment_id,organization_id,user_id)
		SELECT o.environment_id,o.id,$2 FROM organizations o
		JOIN organization_domains d ON d.organization_id=o.id AND d.environment_id=o.environment_id
		WHERE o.environment_id=$1 AND o.active AND o.domain_join AND d.domain=$3 AND d.verified_at IS NOT NULL
		ON CONFLICT (organization_id,user_id) DO NOTHING RETURNING organization_id)
		SELECT a.organization_id,o.domain_join_group_id FROM added a JOIN organizations o ON o.id=a.organization_id AND o.environment_id=$1`, environment, user, domain)
	if err != nil {
		return failure(err)
	}
	for _, j := range joined {
		if err = eventpg.Emit(ctx, tx, environment, user.String(), event.MembershipCreated, event.Subject{Kind: "user", ID: user.String()},
			map[string]any{"organization_id": j.Organization.String(), "user_id": user.String(), "source": "domain_join"}); err != nil {
			return err
		}
		if j.Group.IsZero() {
			continue
		}
		var added bool
		err = tx.GetContext(ctx, &added, `WITH g AS (INSERT INTO group_members(group_id,environment_id,organization_id,user_id)
			SELECT id,environment_id,organization_id,$4 FROM groups WHERE id=$1 AND environment_id=$2 AND organization_id=$3 AND connection_id IS NULL
			ON CONFLICT DO NOTHING RETURNING 1) SELECT EXISTS(SELECT 1 FROM g)`, j.Group, environment, j.Organization, user)
		if err != nil {
			return failure(err)
		}
		if !added {
			continue
		}
		if err = eventpg.Emit(ctx, tx, environment, user.String(), event.GroupMembersChanged, event.Subject{Kind: "group", ID: j.Group.String()},
			map[string]any{"organization_id": j.Organization.String(), "user_id": user.String(), "source": "domain_join", "change": "added"}); err != nil {
			return err
		}
	}
	return nil
}
func (t *Transaction) AccessibleOrganizations(ctx context.Context, target authentication.Target, user identity.UserID) ([]authentication.Organization, error) {
	out := []authentication.Organization{}
	err := t.tx.SelectContext(ctx, &out, `SELECT o.id,o.name,m.org_unit_id,m.manager_id,o.allow_password,o.allow_email_code,o.allow_social,o.allow_passkey AND 'webauthn'=ANY(o.allowed_factors) AS allow_passkey FROM memberships m
		JOIN users u ON u.id=m.user_id AND u.environment_id=m.environment_id
		JOIN organizations o ON o.id=m.organization_id AND o.environment_id=m.environment_id
		JOIN applications a ON a.id=$3 AND a.environment_id=m.environment_id
		JOIN application_resources ar ON ar.environment_id=m.environment_id AND ar.application_id=a.id AND ar.resource_id=$4
		WHERE m.environment_id=$1 AND m.user_id=$2 AND m.active AND u.active AND o.active AND a.active
		  AND EXISTS(SELECT 1 FROM effective_grants g WHERE g.environment_id=m.environment_id AND g.organization_id=m.organization_id AND g.user_id=m.user_id AND g.resource_id=$4)
		ORDER BY o.name, o.id`, target.Environment, user, target.Application, target.Resource)
	return out, failure(err)
}
func Resolve(ctx context.Context, q sqlx.QueryerContext, b authentication.Context, user identity.UserID) (authentication.Access, error) {
	var row struct {
		Audience    string         `db:"audience"`
		Permissions pq.StringArray `db:"permissions"`
	}
	err := sqlx.GetContext(ctx, q, &row, `SELECT r.audience,g.permissions FROM memberships m JOIN users u ON u.id=m.user_id AND u.environment_id=m.environment_id JOIN organizations o ON o.id=m.organization_id AND o.environment_id=m.environment_id JOIN effective_grants g ON g.environment_id=m.environment_id AND g.organization_id=m.organization_id AND g.user_id=m.user_id JOIN resources r ON r.id=g.resource_id AND r.environment_id=g.environment_id JOIN application_resources ar ON ar.environment_id=r.environment_id AND ar.resource_id=r.id JOIN applications a ON a.id=ar.application_id AND a.environment_id=ar.environment_id WHERE m.environment_id=$1 AND m.organization_id=$2 AND m.user_id=$3 AND m.active AND u.active AND o.active AND r.id=$4 AND a.id=$5 AND a.active`, b.EnvironmentID, b.OrganizationID, user, b.ResourceID, b.ApplicationID)
	if err != nil {
		return authentication.Access{}, credentialError(err)
	}
	return authentication.Access{Audience: row.Audience, Permissions: []string(row.Permissions)}, nil
}
func (t *Transaction) Resolve(ctx context.Context, b authentication.Context, user identity.UserID) (authentication.Access, error) {
	return Resolve(ctx, t.tx, b, user)
}
func (t *Transaction) CreateSession(ctx context.Context, b authentication.Context, user identity.UserID, id identity.SessionID, authenticated, expires time.Time, amr []string) error {
	clientIP, clientAgent := identity.ClientInfoFrom(ctx).Args()
	// What risk evaluation saw (nothing when it did not run) goes to the
	// session and its session.created event.
	var country any
	detections := []string{}
	if d, ok := risk.DecisionFrom(ctx); ok && !d.Off {
		if d.Country != "" {
			country = d.Country
		}
		if d.Detections != nil {
			detections = d.Detections
		}
	}
	_, err := t.tx.ExecContext(ctx, `INSERT INTO sessions(id,environment_id,organization_id,user_id,application_id,resource_id,expires_at,amr,authenticated_at,ip_address,user_agent,country,risk_detections) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, id, b.EnvironmentID, b.OrganizationID, user, b.ApplicationID, b.ResourceID, expires, pq.StringArray(amr), authenticated, clientIP, clientAgent, country, pq.StringArray(detections))
	if err != nil {
		return failure(err)
	}
	// A SAML sign-in with single logout: what the identity provider needs
	// to find this session again (same transaction as the session).
	if link := authentication.FederationLinkFrom(ctx); link.Valid() {
		if _, err = t.tx.ExecContext(ctx, `INSERT INTO federation_sessions(session_id,environment_id,connection_id,name_id,name_id_format,session_index) VALUES($1,$2,$3,$4,$5,$6)`, id, b.EnvironmentID, link.Connection, link.NameID, link.NameIDFormat, link.SessionIndex); err != nil {
			return failure(err)
		}
	}
	_, err = t.tx.ExecContext(ctx, `UPDATE users SET last_signed_in_at=$3 WHERE environment_id=$1 AND id=$2`, b.EnvironmentID, user, authenticated)
	if err == nil {
		t.signIns = append(t.signIns, amr)
	}
	return failure(err)
}
func (t *Transaction) SaveRefresh(ctx context.Context, hash []byte, user identity.UserID, session identity.SessionID, expires time.Time) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO refresh_tokens(secret_hash,session_id,environment_id,expires_at) VALUES($1,$2,(SELECT environment_id FROM sessions WHERE id=$2),$3)`, hash, session, expires)
	return failure(err)
}
func (t *Transaction) Refresh(ctx context.Context, b authentication.Context, hash []byte) (authentication.Session, error) {
	var row struct {
		ID      identity.SessionID `db:"session_id"`
		User    identity.UserID    `db:"user_id"`
		Expires time.Time          `db:"expires_at"`
		Used    bool               `db:"used"`
		Recent  bool               `db:"used_recently"`
		Salt    []byte             `db:"successor_salt"`
		Revoked sql.NullTime       `db:"revoked_at"`
		AMR     pq.StringArray     `db:"amr"`
		Auth    time.Time          `db:"authenticated_at"`
		Actor   bool               `db:"impersonated"`
		Client  bool               `db:"oauth_client"`
	}
	err := t.tx.GetContext(ctx, &row, `SELECT s.id AS session_id,s.user_id,s.expires_at,t.used_at IS NOT NULL AS used,COALESCE(t.used_at>clock_timestamp()-$6*interval '1 second',false) AS used_recently,t.successor_salt,s.revoked_at,s.amr,s.authenticated_at,(s.actor_id IS NOT NULL OR s.actor_account_id IS NOT NULL) AS impersonated,(s.oauth_client_id IS NOT NULL) AS oauth_client FROM refresh_tokens t JOIN sessions s ON s.id=t.session_id AND s.environment_id=t.environment_id WHERE t.secret_hash=$1 AND s.environment_id=$2 AND s.organization_id=$3 AND s.application_id=$4 AND s.resource_id=$5 AND t.expires_at>now() FOR UPDATE OF s,t`, hash, b.EnvironmentID, b.OrganizationID, b.ApplicationID, b.ResourceID, config.RefreshGrace.Seconds())
	return authentication.Session{ID: row.ID, User: row.User, Expires: row.Expires, Used: row.Used, UsedRecently: row.Recent, Salt: row.Salt, Revoked: row.Revoked.Valid, AMR: []string(row.AMR), Authenticated: row.Auth, Impersonated: row.Actor, OAuthClient: row.Client}, credentialError(err)
}
func (t *Transaction) SpentRefresh(ctx context.Context, session identity.SessionID, hash []byte) (bool, []byte, error) {
	var row struct {
		Used bool   `db:"used"`
		Salt []byte `db:"successor_salt"`
	}
	err := t.tx.GetContext(ctx, &row, `SELECT used_at IS NOT NULL AS used,successor_salt FROM refresh_tokens WHERE secret_hash=$1 AND session_id=$2 AND expires_at>now()`, hash, session)
	return row.Used, row.Salt, credentialError(err)
}
func (t *Transaction) RevokeSession(ctx context.Context, id identity.SessionID) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE sessions SET revoked_at=now() WHERE id=$1`, id)
	return failure(err)
}
func (t *Transaction) UseRefresh(ctx context.Context, hash, salt []byte) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE refresh_tokens SET used_at=clock_timestamp(),successor_salt=$2 WHERE secret_hash=$1`, hash, salt)
	return failure(err)
}
func (t *Transaction) EligibleChallengeUser(ctx context.Context, environment identity.EnvironmentID, login, purpose string) (identity.UserID, string, error) {
	var row struct {
		ID    identity.UserID `db:"id"`
		Email string          `db:"email"`
	}
	err := t.tx.GetContext(ctx, &row, `SELECT id,email FROM users WHERE environment_id=$1 AND (email=$2 OR username=$2) AND active AND kind='human' AND ($3!='login' OR otp_enabled) AND ($3!='password_reset' OR password_hash!='') FOR UPDATE`, environment, login, purpose)
	if err == sql.ErrNoRows {
		return identity.UserID{}, "", nil
	}
	return row.ID, row.Email, failure(err)
}
func (t *Transaction) RecentChallenges(ctx context.Context, user identity.UserID, purpose string) (int, error) {
	var count int
	err := t.tx.GetContext(ctx, &count, `SELECT count(*) FROM identity_challenges WHERE user_id=$1 AND purpose=$2 AND created_at>now()-interval '10 minutes'`, user, purpose)
	return count, failure(err)
}
func (t *Transaction) CreateChallenge(ctx context.Context, id identity.ChallengeID, user identity.UserID, purpose string, environment identity.EnvironmentID, hash []byte) error {
	if _, err := t.tx.ExecContext(ctx, `UPDATE identity_challenges SET consumed_at=now() WHERE environment_id=$1 AND user_id=$2 AND purpose=$3 AND consumed_at IS NULL`, environment, user, purpose); err != nil {
		return failure(err)
	}
	_, err := t.tx.ExecContext(ctx, `INSERT INTO identity_challenges(id,environment_id,user_id,purpose,secret_hash,expires_at) VALUES($1,$2,$3,$4,$5,now()+make_interval(secs => $6))`, id, environment, user, purpose, hash, config.ChallengeTTL.Seconds())
	return failure(err)
}
func (t *Transaction) Challenge(ctx context.Context, id identity.ChallengeID, _ identity.UserID, purpose string) (authentication.Challenge, error) {
	var out authentication.Challenge
	var user identity.UserID
	if err := t.tx.GetContext(ctx, &user, `SELECT user_id FROM identity_challenges WHERE id=$1`, id); err != nil {
		return out, credentialError(err)
	}
	var account struct {
		Active bool   `db:"eligible"`
		Email  string `db:"email"`
	}
	if err := t.tx.GetContext(ctx, &account, `SELECT (active AND kind='human' AND ($2!='login' OR otp_enabled) AND ($2!='password_reset' OR password_hash!='')) AS eligible, coalesce(email,'') AS email FROM users WHERE id=$1 FOR UPDATE`, user, purpose); err != nil {
		return out, credentialError(err)
	}
	if !account.Active {
		return out, errx.Unauthorized("invalid challenge")
	}
	var row struct {
		User        identity.UserID        `db:"user_id"`
		Environment identity.EnvironmentID `db:"environment_id"`
		Hash        []byte                 `db:"secret_hash"`
		Attempts    int                    `db:"attempts"`
	}
	err := t.tx.GetContext(ctx, &row, `SELECT user_id,environment_id,secret_hash,attempts FROM identity_challenges WHERE id=$1 AND purpose=$2 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE`, id, purpose)
	return authentication.Challenge{User: row.User, Environment: row.Environment, Email: account.Email, Hash: row.Hash, Attempts: row.Attempts}, credentialError(err)
}
func (t *Transaction) FailChallenge(ctx context.Context, id identity.ChallengeID) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE identity_challenges SET attempts=attempts+1 WHERE id=$1`, id)
	return failure(err)
}
func (t *Transaction) CompleteChallenge(ctx context.Context, id identity.ChallengeID, user identity.UserID, purpose string, environment identity.EnvironmentID, hash string) error {
	if purpose == "password_reset" {
		// A reset proves the mailbox: it also lifts a lockout and restarts
		// the password's age.
		if _, err := t.tx.ExecContext(ctx, `UPDATE users SET password_hash=$3,email_verified=true,password_changed_at=now(),password_change_required=false,failed_logins=0,locked_until=NULL WHERE id=$1 AND environment_id=$2`, user, environment, hash); err != nil {
			return failure(err)
		}
		if err := passwordChanged(ctx, t.tx, environment, user, "reset"); err != nil {
			return err
		}
	} else {
		if _, err := t.tx.ExecContext(ctx, `UPDATE users SET email_verified=true WHERE id=$1 AND environment_id=$2`, user, environment); err != nil {
			return failure(err)
		}
	}
	_, err := t.tx.ExecContext(ctx, `UPDATE identity_challenges SET consumed_at=now() WHERE id=$1`, id)
	return failure(err)
}

var _ authentication.Repository = (*Repository)(nil)
var _ authentication.Transaction = (*Transaction)(nil)
