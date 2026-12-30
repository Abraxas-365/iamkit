package authpg

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/event"
	"github.com/Abraxas-365/iamkit/internal/iam/event/adapters/eventpg"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/lib/pq"
)

// Who manages the email of users row u: a SCIM directory, or an
// organization's active single sign-on connection.
const (
	directoryManaged = `EXISTS(SELECT 1 FROM provisioned_identities p WHERE p.environment_id=u.environment_id AND p.user_id=u.id AND p.deprovisioned_at IS NULL)`
	ssoManaged       = `EXISTS(SELECT 1 FROM external_identities x JOIN federation_connections c ON c.id=x.connection_id AND c.environment_id=x.environment_id
		WHERE x.environment_id=u.environment_id AND x.user_id=u.id AND c.organization_id IS NOT NULL AND c.active)`
)

// EmailAccount locks the active human user and reads what decides whether
// they may change their own email from session.
func (t *Transaction) EmailAccount(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, session identity.SessionID) (authentication.EmailAccount, error) {
	var row authentication.EmailAccount
	err := t.tx.GetContext(ctx, &row, `SELECT coalesce(u.email,'') AS email,u.locale,
		EXISTS(SELECT 1 FROM sessions s WHERE s.id=$3 AND s.environment_id=$1 AND s.user_id=u.id AND s.revoked_at IS NULL AND s.expires_at>now()
			AND s.protected_resource_id IS NULL AND s.parent_session_id IS NULL AND s.api_key_id IS NULL AND s.actor_id IS NULL AND s.actor_account_id IS NULL
			AND (s.oauth_client_id IS NULL OR EXISTS(SELECT 1 FROM oauth_clients oc WHERE oc.id=s.oauth_client_id AND oc.environment_id=s.environment_id
				AND oc.source='registered' AND oc.preset='' AND oc.consent_policy='skip'))) AS own_session,
		`+directoryManaged+` AS directory, `+ssoManaged+` AS sso,
		(SELECT count(*) FROM external_identities x JOIN federation_connections c ON c.id=x.connection_id AND c.environment_id=x.environment_id
			WHERE x.environment_id=$1 AND x.user_id=u.id AND c.organization_id IS NULL) AS social,
		u.password_hash<>'' AS password, u.otp_enabled AS email_code,
		EXISTS(SELECT 1 FROM user_factors f WHERE f.environment_id=$1 AND f.user_id=u.id AND f.passkey AND f.confirmed_at IS NOT NULL) AS passkey
		FROM users u WHERE u.environment_id=$1 AND u.id=$2 AND u.active AND u.kind='human' FOR UPDATE OF u`, environment, user, session)
	return row, credentialError(err)
}

// EmailRequiresSSO reports whether an organization that verified email's
// domain enforces single sign-on, unless user bypasses it there.
func (t *Transaction) EmailRequiresSSO(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, email string) (bool, error) {
	var required bool
	err := t.tx.GetContext(ctx, &required, `SELECT EXISTS(
		SELECT 1 FROM federation_connections c
		JOIN organization_domains d ON d.organization_id=c.organization_id AND d.environment_id=c.environment_id
		WHERE c.environment_id=$1 AND c.active AND c.enforcement='enforced' AND d.domain=$3 AND d.verified_at IS NOT NULL
		  AND NOT EXISTS(SELECT 1 FROM memberships m WHERE m.environment_id=$1 AND m.organization_id=c.organization_id AND m.user_id=$2 AND m.sso_bypass))`,
		environment, user, identity.EmailDomain(email))
	return required, failure(err)
}

// EmailChange reads the user's pending change (zero when there is none);
// EmailAccount holds the lock.
func (t *Transaction) EmailChange(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (authentication.EmailChange, error) {
	var row authentication.EmailChange
	err := t.tx.GetContext(ctx, &row, `SELECT email,code_hash,expires_at,sent_at,attempts,codes_sent,codes_window FROM email_changes WHERE environment_id=$1 AND user_id=$2`, environment, user)
	if errors.Is(err, sql.ErrNoRows) {
		return authentication.EmailChange{}, nil
	}
	return row, failure(err)
}

func (t *Transaction) SaveEmailChange(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, c authentication.EmailChange) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO email_changes(user_id,environment_id,email,code_hash,expires_at,sent_at,attempts,codes_sent,codes_window) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (user_id) DO UPDATE SET email=$3,code_hash=$4,expires_at=$5,sent_at=$6,attempts=$7,codes_sent=$8,codes_window=$9`,
		user, environment, c.Email, c.CodeHash, c.Expires, c.Sent, c.Attempts, c.CodesSent, c.CodesWindow)
	return failure(err)
}

// ChangeOwnEmail stores the address the user proved to read. Like
// ChangeOwnPassword it turns the session triggers off for the statement
// (iamkit.email_change, migration 032) and does their work here, keeping the
// current session: the other sessions end with the reason email_changed, and
// whatever the old inbox could still finish is spent (emailed codes, the
// email factor's code, sign-ins waiting for a second factor). Social
// identities were linked for the old address, so they go too.
func (t *Transaction) ChangeOwnEmail(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, current identity.SessionID, email string) (authentication.EmailChanged, error) {
	out := authentication.EmailChanged{Email: email}
	for _, set := range [][2]string{{"iamkit.session_actor", user.String()}, {"iamkit.session_reason", "email_changed"}, {"iamkit.email_change", "on"}} {
		if _, err := t.tx.ExecContext(ctx, `SELECT set_config($1,$2,true)`, set[0], set[1]); err != nil {
			return out, failure(err)
		}
	}
	res, err := t.tx.ExecContext(ctx, `UPDATE users SET email=$3,email_verified=true WHERE id=$1 AND environment_id=$2 AND active AND kind='human'`, user, environment, email)
	if err != nil {
		var pgErr *pq.Error
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.Constraint == "users_environment_id_email_key" {
			return out, authentication.ErrEmailTaken()
		}
		return out, failure(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return out, errx.Unauthorized("invalid credentials or access token")
	}
	for _, statement := range []string{
		`UPDATE identity_challenges SET consumed_at=now() WHERE environment_id=$1 AND user_id=$2 AND consumed_at IS NULL`,
		`UPDATE user_factors SET code_hash=NULL,code_expires_at=NULL WHERE environment_id=$1 AND user_id=$2 AND kind='email'`,
		`DELETE FROM mfa_logins WHERE environment_id=$1 AND user_id=$2`,
		`DELETE FROM hosted_logins WHERE environment_id=$1 AND user_id=$2`,
		`DELETE FROM federation_results WHERE environment_id=$1 AND user_id=$2`,
		// The counters stay, so a change does not lift the sending limits.
		`UPDATE email_changes SET code_hash=NULL,expires_at=NULL WHERE environment_id=$1 AND user_id=$2`,
	} {
		if _, err = t.tx.ExecContext(ctx, statement, environment, user); err != nil {
			return out, failure(err)
		}
	}
	if _, err = t.tx.ExecContext(ctx, `SELECT set_config('iamkit.email_change','off',true)`); err != nil {
		return out, failure(err)
	}
	var unlinked []string
	if err = t.tx.SelectContext(ctx, &unlinked, `DELETE FROM external_identities x USING federation_connections c
		WHERE c.id=x.connection_id AND c.environment_id=x.environment_id AND c.organization_id IS NULL AND x.environment_id=$1 AND x.user_id=$2 RETURNING x.connection_id::text`, environment, user); err != nil {
		return out, failure(err)
	}
	var ended []sql.NullString
	if err = t.tx.SelectContext(ctx, &ended, `UPDATE sessions SET revoked_at=now() WHERE environment_id=$1 AND user_id=$2 AND revoked_at IS NULL AND COALESCE(parent_session_id,id)<>`+currentRoot2+` RETURNING parent_session_id::text`, environment, user, current); err != nil {
		return out, failure(err)
	}
	for _, parent := range ended {
		// Token-exchange children are not counted: the user sees sessions.
		if !parent.Valid {
			out.SessionsRevoked++
		}
	}
	out.IdentitiesUnlinked = len(unlinked)
	subject := event.Subject{Kind: "user", ID: user.String()}
	// First, so it takes data.changes (the old and the new address).
	if err = eventpg.Emit(ctx, t.tx, environment, user.String(), event.UserEmailChanged, subject,
		map[string]any{"sessions_revoked": out.SessionsRevoked, "identities_unlinked": out.IdentitiesUnlinked}); err != nil {
		return out, err
	}
	for _, connection := range unlinked {
		if err = eventpg.Emit(ctx, t.tx, environment, user.String(), event.IdentityUnlinked, subject,
			map[string]any{"connection_id": connection, "reason": "email_changed"}); err != nil {
			return out, err
		}
	}
	return out, nil
}
