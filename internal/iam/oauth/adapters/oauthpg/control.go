package oauthpg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication/adapters/authpg"
	"github.com/Abraxas-365/iamkit/internal/iam/event"
	"github.com/Abraxas-365/iamkit/internal/iam/event/adapters/eventpg"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
)

func failure(err error) error {
	if err == nil {
		return nil
	}
	return errx.Wrap(err, "OAuth persistence failed", errx.TypeInternal)
}
func lookup(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return errx.Unauthorized("invalid OAuth credential")
	}
	return failure(err)
}
func conflict(err error) error {
	var pg *pq.Error
	if errors.As(err, &pg) && pg.Code.Class() == "23" {
		return errx.Conflict("invalid application/resource binding")
	}
	return failure(err)
}
func (r *Repository) Environment(ctx context.Context, id identity.ClientID) (identity.EnvironmentID, error) {
	var environment identity.EnvironmentID
	err := r.db.GetContext(ctx, &environment, `SELECT environment_id FROM oauth_clients WHERE id=$1 AND active`, id)
	return environment, lookup(err)
}
func (r *Repository) AccessTokenClient(ctx context.Context, key string) (identity.EnvironmentID, identity.ClientID, error) {
	var row struct {
		Environment identity.EnvironmentID `db:"environment_id"`
		Client      identity.ClientID      `db:"client_id"`
	}
	err := r.db.GetContext(ctx, &row, `SELECT environment_id,client_id FROM oauth_requests WHERE kind='access' AND signature_hash=$1 AND active AND expires_at>clock_timestamp() LIMIT 1`, key)
	return row.Environment, row.Client, lookup(err)
}
func (r *Repository) Create(ctx context.Context, environment identity.EnvironmentID, id identity.ClientID, input oauth.Registration, hash []byte) error {
	auth := input.ClientAuth
	return eventpg.Tx(ctx, r.db, func(tx *sqlx.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO oauth_clients(id,environment_id,application_id,resource_id,redirect_uris,public,secret_hash,hosted_login,post_logout_redirect_uris,token_endpoint_auth_method,token_endpoint_auth_signing_alg,jwks,jwks_uri,access_token_format,backchannel_logout_uri,backchannel_logout_session_required,grant_types,allowed_origins,initiate_login_uri,consent_policy,device_ui,device_verification_uri) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`, id, environment, input.Application, input.Resource, pq.StringArray(nonNil(input.Redirects)), input.Public, hash, input.HostedLogin, pq.StringArray(nonNil(input.PostLogoutRedirects)), auth.Method, auth.SigningAlg, auth.StoredJWKS(), auth.JWKSURI, input.AccessTokenFormat, input.BackchannelLogoutURI, input.BackchannelLogoutSessionRequired, pq.StringArray(input.Grants()), pq.StringArray(nonNil(input.AllowedOrigins)), input.InitiateLoginURI, input.ConsentPolicy, input.DeviceUI, input.DeviceVerificationURI); err != nil {
			return conflict(err)
		}
		return eventpg.Record(ctx, tx, environment, event.OAuthClientCreated, event.Subject{Kind: "oauth_client", ID: id.String()},
			map[string]any{"application_id": input.Application.String(), "resource_id": input.Resource.String()})
	})
}
func (r *Repository) Update(ctx context.Context, m oauth.Mutation, id identity.ClientID, input oauth.ClientUpdate, auth *identity.ClientAuth) error {
	var redirects any
	if input.Redirects != nil {
		redirects = pq.StringArray(*input.Redirects)
	}
	var postLogout any
	if input.PostLogoutRedirects != nil {
		postLogout = pq.StringArray(nonNil(*input.PostLogoutRedirects))
	}
	var grants any
	if input.GrantTypes != nil {
		grants = pq.StringArray(*input.GrantTypes)
	}
	var origins any
	if input.AllowedOrigins != nil {
		origins = pq.StringArray(nonNil(*input.AllowedOrigins))
	}
	if auth != nil {
		return r.audited(ctx, m, `UPDATE oauth_clients SET hosted_login=COALESCE($3,hosted_login), redirect_uris=COALESCE($4,redirect_uris), post_logout_redirect_uris=COALESCE($5,post_logout_redirect_uris), access_token_format=COALESCE($6,access_token_format), backchannel_logout_uri=COALESCE($11,backchannel_logout_uri), backchannel_logout_session_required=COALESCE($12,backchannel_logout_session_required), grant_types=COALESCE($13,grant_types), allowed_origins=COALESCE($14,allowed_origins), initiate_login_uri=COALESCE($15,initiate_login_uri), consent_policy=COALESCE($16,consent_policy), device_ui=COALESCE($17,device_ui), device_verification_uri=COALESCE($18,device_verification_uri), token_endpoint_auth_method=$7, token_endpoint_auth_signing_alg=$8, jwks=$9, jwks_uri=$10 WHERE environment_id=$1 AND id=$2 AND active AND source='registered'`, m.Environment, id, input.HostedLogin, redirects, postLogout, input.AccessTokenFormat, auth.Method, auth.SigningAlg, auth.StoredJWKS(), auth.JWKSURI, input.BackchannelLogoutURI, input.BackchannelLogoutSessionRequired, grants, origins, input.InitiateLoginURI, input.ConsentPolicy, input.DeviceUI, input.DeviceVerificationURI)
	}
	return r.audited(ctx, m, `UPDATE oauth_clients SET hosted_login=COALESCE($3,hosted_login), redirect_uris=COALESCE($4,redirect_uris), post_logout_redirect_uris=COALESCE($5,post_logout_redirect_uris), access_token_format=COALESCE($6,access_token_format), backchannel_logout_uri=COALESCE($7,backchannel_logout_uri), backchannel_logout_session_required=COALESCE($8,backchannel_logout_session_required), grant_types=COALESCE($9,grant_types), allowed_origins=COALESCE($10,allowed_origins), initiate_login_uri=COALESCE($11,initiate_login_uri), consent_policy=COALESCE($12,consent_policy), device_ui=COALESCE($13,device_ui), device_verification_uri=COALESCE($14,device_verification_uri) WHERE environment_id=$1 AND id=$2 AND active AND source='registered'`, m.Environment, id, input.HostedLogin, redirects, postLogout, input.AccessTokenFormat, input.BackchannelLogoutURI, input.BackchannelLogoutSessionRequired, grants, origins, input.InitiateLoginURI, input.ConsentPolicy, input.DeviceUI, input.DeviceVerificationURI)
}
func (r *Repository) Disable(ctx context.Context, m oauth.Mutation, id identity.ClientID) error {
	return r.audited(ctx, m, `UPDATE oauth_clients SET active=false WHERE environment_id=$1 AND id=$2 AND source='registered'`, m.Environment, id)
}

// audited runs a single-client change together with its audit event.
func (r *Repository) audited(ctx context.Context, m oauth.Mutation, statement string, args ...any) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return failure(err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, statement, args...)
	if err != nil {
		return failure(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return failure(err)
	}
	if n == 0 {
		return errx.NotFound("resource not found")
	}
	if err = eventpg.Audit(ctx, tx, m.Environment, m.Actor, m.Action, m.Target); err != nil {
		return failure(err)
	}
	return failure(tx.Commit())
}
func (r *Repository) List(ctx context.Context, environment identity.EnvironmentID, filter oauth.ClientFilter, page query.Pagination) (query.Paginated[oauth.ClientView], error) {
	base := `FROM oauth_clients oc JOIN applications a ON a.id=oc.application_id JOIN resources res ON res.id=oc.resource_id WHERE oc.environment_id=$1`
	args := []any{environment}
	n := 1
	if !filter.Application.IsZero() {
		n++
		base += fmt.Sprintf(" AND oc.application_id=$%d", n)
		args = append(args, filter.Application)
	}
	if like := query.EscapeLike(page.Search); like != "" {
		n++
		base += fmt.Sprintf(" AND (a.name ILIKE $%d OR res.name ILIKE $%d)", n, n)
		args = append(args, like)
	}
	var total int
	if err := r.db.GetContext(ctx, &total, "SELECT count(*) "+base, args...); err != nil {
		return query.Paginated[oauth.ClientView]{}, failure(err)
	}
	rows := []clientViewRow{}
	sel := fmt.Sprintf("SELECT %s %s ORDER BY a.name LIMIT %d OFFSET %d", clientColumns, base, page.Limit, page.Offset)
	if err := r.db.SelectContext(ctx, &rows, sel, args...); err != nil {
		return query.Paginated[oauth.ClientView]{}, failure(err)
	}
	out := make([]oauth.ClientView, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.view())
	}
	return query.NewPaginated(out, total, page), nil
}
func (r *Repository) Find(ctx context.Context, environment identity.EnvironmentID, id identity.ClientID) (oauth.ClientView, error) {
	var row clientViewRow
	err := r.db.GetContext(ctx, &row, "SELECT "+clientColumns+` FROM oauth_clients oc JOIN applications a ON a.id=oc.application_id JOIN resources res ON res.id=oc.resource_id WHERE oc.environment_id=$1 AND oc.id=$2`, environment, id)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.ClientView{}, errx.NotFound("OAuth client not found")
	}
	if err != nil {
		return oauth.ClientView{}, failure(err)
	}
	return row.view(), nil
}

func (r *Repository) OriginAllowed(ctx context.Context, origin string) (bool, error) {
	var ok bool
	err := r.db.GetContext(ctx, &ok, `SELECT EXISTS(SELECT 1 FROM oauth_clients oc JOIN applications a ON a.id=oc.application_id AND a.environment_id=oc.environment_id WHERE oc.allowed_origins @> ARRAY[$1]::text[] AND oc.active AND a.active)`, origin)
	return ok, failure(err)
}

const clientColumns = "oc.id, oc.application_id, a.name AS application_name, oc.resource_id, res.name AS resource_name, oc.redirect_uris, oc.post_logout_redirect_uris, oc.public, oc.hosted_login, oc.active, oc.token_endpoint_auth_method, oc.token_endpoint_auth_signing_alg, oc.jwks, oc.jwks_uri, oc.access_token_format, oc.backchannel_logout_uri, oc.backchannel_logout_session_required, oc.initiate_login_uri, oc.device_ui, oc.device_verification_uri, oc.grant_types, oc.allowed_origins, coalesce(oc.system,'') AS system, oc.consent_policy, oc.preset"

type clientViewRow struct {
	ID              identity.ClientID      `db:"id"`
	Application     identity.ApplicationID `db:"application_id"`
	ApplicationName string                 `db:"application_name"`
	Resource        identity.ResourceID    `db:"resource_id"`
	ResourceName    string                 `db:"resource_name"`
	Redirects       pq.StringArray         `db:"redirect_uris"`
	PostLogout      pq.StringArray         `db:"post_logout_redirect_uris"`
	Public          bool                   `db:"public"`
	HostedLogin     bool                   `db:"hosted_login"`
	Active          bool                   `db:"active"`
	TokenFormat     string                 `db:"access_token_format"`
	Backchannel     string                 `db:"backchannel_logout_uri"`
	SessionRequired bool                   `db:"backchannel_logout_session_required"`
	Initiate        string                 `db:"initiate_login_uri"`
	DeviceUI        string                 `db:"device_ui"`
	DeviceURI       string                 `db:"device_verification_uri"`
	Grants          pq.StringArray         `db:"grant_types"`
	Origins         pq.StringArray         `db:"allowed_origins"`
	System          string                 `db:"system"`
	ConsentPolicy   string                 `db:"consent_policy"`
	Preset          string                 `db:"preset"`
	authRow
}

func (row clientViewRow) view() oauth.ClientView {
	return oauth.ClientView{ID: row.ID, Application: row.Application, ApplicationName: row.ApplicationName, Resource: row.Resource, ResourceName: row.ResourceName, Redirects: []string(row.Redirects), PostLogoutRedirects: nonNil([]string(row.PostLogout)), Public: row.Public, HostedLogin: row.HostedLogin, Active: row.Active, AccessTokenFormat: row.TokenFormat, BackchannelLogoutURI: row.Backchannel, BackchannelLogoutSessionRequired: row.SessionRequired, InitiateLoginURI: row.Initiate, DeviceUI: row.DeviceUI, DeviceVerificationURI: row.DeviceURI, GrantTypes: nonNil([]string(row.Grants)), AllowedOrigins: nonNil([]string(row.Origins)), System: row.System, ConsentPolicy: row.ConsentPolicy, Preset: row.Preset, ClientAuth: row.auth()}
}

// authRow scans the token endpoint authentication columns.
type authRow struct {
	Method     string  `db:"token_endpoint_auth_method"`
	SigningAlg string  `db:"token_endpoint_auth_signing_alg"`
	JWKS       *[]byte `db:"jwks"`
	JWKSURI    string  `db:"jwks_uri"`
}

func (row clientViewRow) auth() identity.ClientAuth {
	out := row.authRow.auth()
	if row.Public {
		out.Method = identity.AuthNone
	}
	return out
}
func (row authRow) auth() identity.ClientAuth {
	out := identity.ClientAuth{Method: row.Method, SigningAlg: row.SigningAlg, JWKSURI: row.JWKSURI}
	if row.JWKS != nil {
		out.JWKS = *row.JWKS
	}
	return out
}
func (r *Repository) SaveTicket(ctx context.Context, hash, binding []byte, client *oauth.Client, form string) error {
	// A client with no row yet (external, not approved: nothing is written
	// before its user signs in) is named by URL and protected resource.
	var row, protected any = client.ID, nil
	var external any
	if client.ID.IsZero() {
		if client.Protected == nil || client.ExternalID == "" {
			return errx.Internal("authorization ticket without a client")
		}
		row, external, protected = nil, client.ExternalID, client.Protected.ID
	}
	_, err := r.db.ExecContext(ctx, `INSERT INTO oauth_authorizations(secret_hash,environment_id,client_id,external_id,protected_resource_id,binding_hash,request_form,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,now()+make_interval(secs => $8))`, hash, client.Environment, row, external, protected, binding, form, ticketTTL())
	return failure(err)
}

// ticketTTL is the authorization ticket lifetime in seconds.
func ticketTTL() float64 { return config.OAuthAuthorizationTicketTTL.Seconds() }

// ticketColumns select a ticketRow from oauth_authorizations.
const ticketColumns = `client_id,external_id,protected_resource_id,binding_hash,request_form,requested_at,device_hash,consent_session_id,consent_scopes,consent_session_hosted`

type ticketRow struct {
	oauth.Ticket
	Scopes pq.StringArray `db:"consent_scopes"`
}

func (r ticketRow) toDomain() oauth.Ticket {
	t := r.Ticket
	t.ConsentScopes = []string(r.Scopes)
	return t
}

func (r *Repository) PendingTicket(ctx context.Context, hash []byte) (oauth.Ticket, error) {
	var row ticketRow
	err := r.db.GetContext(ctx, &row, `SELECT `+ticketColumns+` FROM oauth_authorizations WHERE secret_hash=$1 AND expires_at>now() AND consumed_at IS NULL`, hash)
	return row.toDomain(), lookup(err)
}

type authorization struct{ tx *sqlx.Tx }

func (r *Repository) Begin(ctx context.Context) (oauth.Authorization, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, failure(err)
	}
	return &authorization{tx}, nil
}
func (t *authorization) Ticket(ctx context.Context, hash []byte) (oauth.Ticket, error) {
	var row ticketRow
	err := t.tx.GetContext(ctx, &row, `SELECT `+ticketColumns+` FROM oauth_authorizations WHERE secret_hash=$1 AND expires_at>now() AND consumed_at IS NULL FOR UPDATE`, hash)
	return row.toDomain(), lookup(err)
}
func (t *authorization) HoldProtected(ctx context.Context, protected identity.ProtectedResourceID) error {
	var found int
	err := t.tx.GetContext(ctx, &found, `SELECT 1 FROM protected_resources WHERE id=$1 FOR KEY SHARE`, protected)
	return lookup(err)
}
func (t *authorization) Admission(ctx context.Context, client identity.ClientID) (oauth.AdmissionState, error) {
	var row struct {
		Admission string     `db:"admission"`
		Expires   *time.Time `db:"admission_expires_at"`
		Allow     bool       `db:"allow_client_metadata"`
	}
	// FOR SHARE: a block of the client waits for this transaction and then
	// revokes what it issued.
	err := t.tx.GetContext(ctx, &row, `SELECT c.admission,c.admission_expires_at,`+allowsSource+` AS allow_client_metadata FROM oauth_clients c JOIN protected_resources pr ON pr.id=c.protected_resource_id AND pr.environment_id=c.environment_id WHERE c.id=$1 AND c.source<>'registered' AND c.active FOR SHARE OF c`, client)
	return oauth.AdmissionState{Admission: row.Admission, Expires: row.Expires, Disabled: !row.Allow}, lookup(err)
}
func (t *authorization) Session(ctx context.Context, id identity.SessionID) (oauth.SessionInfo, error) {
	var row struct {
		Expires       time.Time               `db:"expires_at"`
		Authenticated time.Time               `db:"authenticated_at"`
		Created       time.Time               `db:"created_at"`
		AMR           pq.StringArray          `db:"amr"`
		User          identity.UserID         `db:"user_id"`
		Organization  identity.OrganizationID `db:"organization_id"`
	}
	err := t.tx.GetContext(ctx, &row, `SELECT expires_at,authenticated_at,created_at,amr,user_id,organization_id FROM sessions WHERE id=$1 AND revoked_at IS NULL`, id)
	return oauth.SessionInfo{Expires: row.Expires, Authenticated: row.Authenticated, Started: row.Created, AMR: []string(row.AMR), User: row.User, Organization: row.Organization}, lookup(err)
}
func (t *authorization) Bind(ctx context.Context, session identity.SessionID, client identity.ClientID, protected identity.ProtectedResourceID, lifetime time.Duration) (time.Time, error) {
	// The first binding to a protected resource's client gives the session
	// the resource's lifetime from its start; the sign-in's own identity
	// refresh tokens end then, so only this grant lives that long.
	var resource *identity.ProtectedResourceID
	if !protected.IsZero() {
		resource = &protected
	}
	res, err := t.tx.ExecContext(ctx, `UPDATE sessions SET oauth_client_id=$2, protected_resource_id=$4, expires_at=CASE WHEN $3::bigint>0 THEN created_at+($3::bigint*interval '1 millisecond') ELSE expires_at END WHERE id=$1 AND oauth_client_id IS NULL`, session, client, lifetime.Milliseconds(), resource)
	if err != nil {
		return time.Time{}, failure(err)
	}
	if n, _ := res.RowsAffected(); n == 1 && lifetime > 0 {
		if _, err = t.tx.ExecContext(ctx, `UPDATE refresh_tokens SET expires_at=now() WHERE session_id=$1 AND used_at IS NULL AND expires_at>now()`, session); err != nil {
			return time.Time{}, failure(err)
		}
	}
	// Each grant ends within its own window from the sign-in: a resource
	// grant its lifetime, any other the ordinary session window. A session
	// reused by a second authorization (custom sign-in UI) therefore never
	// lends a resource's longer lifetime to a plain OIDC grant, nor more
	// than the resource's to a resource grant.
	var deadline time.Time
	err = t.tx.GetContext(ctx, &deadline, `SELECT LEAST(s.expires_at, s.created_at+(CASE WHEN $2::bigint>0 THEN $2::bigint ELSE COALESCE(p.session_max_ttl_seconds*1000,$3::bigint) END*interval '1 millisecond')) FROM sessions s LEFT JOIN sign_in_policies p ON p.environment_id=s.environment_id WHERE s.id=$1`, session, lifetime.Milliseconds(), config.SessionTTL.Milliseconds())
	return deadline, lookup(err)
}
func (t *authorization) Consume(ctx context.Context, hash []byte) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE oauth_authorizations SET consumed_at=now() WHERE secret_hash=$1`, hash)
	return failure(err)
}
func (t *authorization) AwaitConsent(ctx context.Context, hash []byte, pending oauth.ConsentPending) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE oauth_authorizations SET consent_session_id=$2, consent_scopes=$3, consent_session_hosted=$4 WHERE secret_hash=$1 AND consumed_at IS NULL`, hash, pending.Session, pq.StringArray(pending.Scopes), pending.Hosted)
	return failure(err)
}
func (t *authorization) Agreed(ctx context.Context, key oauth.ConsentKey, admin bool) (oauth.Agreed, error) {
	return agreed(ctx, t.tx, key, admin, false)
}
func (t *authorization) RecordConsent(ctx context.Context, record oauth.ConsentRecord) error {
	return recordConsent(ctx, t.tx, record)
}
func (t *authorization) DenyConsent(ctx context.Context, record oauth.ConsentRecord, end *identity.SessionID) error {
	if end != nil {
		if err := sessionReason(ctx, t.tx, "consent_denied"); err != nil {
			return err
		}
		if _, err := t.tx.ExecContext(ctx, `UPDATE sessions SET revoked_at=now() WHERE id=$1 AND environment_id=$2 AND revoked_at IS NULL`, *end, record.Key.Environment); err != nil {
			return failure(err)
		}
	}
	return consentEvent(ctx, t.tx, event.OAuthConsentDenied, record, identity.ConsentID{}, nil)
}
func (t *authorization) Commit() error   { return failure(t.tx.Commit()) }
func (t *authorization) Rollback() error { return failure(t.tx.Rollback()) }
func (r *Repository) Access(ctx context.Context, client *oauth.Client, subject identity.UserID, session identity.SessionID, organization identity.OrganizationID) (authentication.Access, error) {
	var live bool
	err := r.db.GetContext(ctx, &live, `SELECT EXISTS(SELECT 1 FROM sessions WHERE id=$1 AND environment_id=$2 AND user_id=$3 AND organization_id=$4 AND application_id=$5 AND resource_id=$6 AND revoked_at IS NULL AND expires_at>now())`, session, client.Environment, subject, organization, client.Application, client.Resource)
	if err != nil {
		return authentication.Access{}, failure(err)
	}
	if !live {
		return authentication.Access{}, errx.Unauthorized("session revoked")
	}
	return authpg.Resolve(ctx, r.db, authentication.Context{EnvironmentID: client.Environment, OrganizationID: organization, ApplicationID: client.Application, ResourceID: client.Resource}, subject)
}

// EndSession revokes one live session of the user and audits it in the
// same transaction.
func (r *Repository) EndSession(ctx context.Context, m oauth.Mutation, user identity.UserID, session identity.SessionID) (bool, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return false, failure(err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at=now() WHERE id=$1 AND environment_id=$2 AND user_id=$3 AND revoked_at IS NULL`, session, m.Environment, user)
	if err != nil {
		return false, failure(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, failure(err)
	}
	if n == 0 {
		return false, nil
	}
	if err = eventpg.Audit(ctx, tx, m.Environment, m.Actor, m.Action, m.Target); err != nil {
		return false, failure(err)
	}
	return true, failure(tx.Commit())
}

// nonNil keeps empty lists as [] (JSON and text[] alike).
func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

var _ oauth.Repository = (*Repository)(nil)
