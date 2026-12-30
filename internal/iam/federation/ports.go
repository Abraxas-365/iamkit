package federation

import (
	"context"
	"time"

	"github.com/Abraxas-365/iamkit/internal/iam/action"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
)

type Commands interface {
	Create(ctx context.Context, m Mutation, input ConnectionInput) (identity.ConnectionID, error)
	Update(ctx context.Context, m Mutation, connection identity.ConnectionID, input ConnectionUpdate) error
	Link(ctx context.Context, m Mutation, connection identity.ConnectionID, user identity.UserID, subject string) error
	Unlink(ctx context.Context, m Mutation, connection identity.ConnectionID, user identity.UserID) error
	Disable(ctx context.Context, m Mutation, connection identity.ConnectionID) error
	// Enable turns a disabled connection back on as it was, keeping the
	// identities linked to it.
	Enable(ctx context.Context, m Mutation, connection identity.ConnectionID) error
	// IssueTest issues the one-time ticket (TestPrefix) that opens a test
	// sign-in of the connection, active or not (a draft needs its
	// metadata): the URL to open in a browser. Audited with m.
	IssueTest(ctx context.Context, m Mutation, connection identity.ConnectionID) (TestTicket, error)
}
type Queries interface {
	List(ctx context.Context, environment identity.EnvironmentID, filter ConnectionFilter, page query.Pagination) (query.Paginated[ConnectionView], error)
	Connection(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID) (ConnectionDetail, error)
	Identities(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID, page query.Pagination) (query.Paginated[ExternalIdentityView], error)
	// LoginClients lists the clients an IdP-initiated sign-in of the
	// organization can go to (those Repository.LoginClient accepts).
	LoginClients(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, page query.Pagination) (query.Paginated[LoginClientView], error)
}
type Flows interface {
	Discover(ctx context.Context, environment identity.EnvironmentID, email string) (Discovery, error)
	Start(ctx context.Context, boundary authentication.Context, connection identity.ConnectionID, back Return) (Start, error)
	// StartHosted starts a login for the hosted pages: the organization is
	// the connection's own, or chosen after the callback for environment
	// connections. continuation is the authorization ticket to resume;
	// ask is what the authorization asked for: the OIDC prompt (login,
	// select_account) and max_age, sent to OIDC, Google and Microsoft
	// providers (the prompt on top of the connection's own Options.Prompt);
	// the callback then checks the ID token's auth_time against them.
	StartHosted(ctx context.Context, target authentication.Target, connection identity.ConnectionID, continuation string, ask Ask) (Start, error)
	Callback(ctx context.Context, code, state, binding string) (Outcome, error)
	// StartTest spends a test ticket (single use, bound to the environment
	// and connection) and starts the identity provider sign-in in test
	// mode: its callback only reports what the provider sent (Outcome.Test)
	// and creates no session, user or link.
	StartTest(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID, ticket string) (Start, error)
	// Redeem signs in with the result a callback handed to a custom
	// sign-in UI (Return), given the verifier of the start's challenge: a
	// session, or the pending second factor.
	Redeem(ctx context.Context, result, verifier string) (authentication.Result, error)
	// Assertion parks a SAML response posted to the assertion consumer
	// service for its pending state (the RelayState) and returns the
	// one-time handle the callback takes as its code.
	Assertion(ctx context.Context, state, response string) (string, error)
	// IdPInitiated handles a SAML response posted to the assertion consumer
	// service without a pending state (the RelayState is not a state
	// handle): it finds the connection the response is addressed to,
	// verifies it completely, spends its assertion and answers where to
	// redirect the browser — the sign-in endpoint (initiate_login_uri) of
	// the connection's OAuth client. It never signs anybody in.
	IdPInitiated(ctx context.Context, response, relayState string) (string, error)
	// Lookup describes an active connection as a sign-in route (organization,
	// provider, enforcement); not found when it is not active.
	Lookup(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID) (Discovery, error)
	// SAMLMetadata is the service provider metadata of an active SAML
	// connection, to give its identity provider.
	SAMLMetadata(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID) ([]byte, error)
	// EnvironmentConnections lists the active connections that serve the
	// whole environment (social and workforce providers shown as buttons).
	EnvironmentConnections(ctx context.Context, environment identity.EnvironmentID) ([]ConnectionSummary, error)
	// Directory signs in with a password an organization's LDAP directory
	// checks (headless): a session, or the pending second factor.
	Directory(ctx context.Context, boundary authentication.Context, connection identity.ConnectionID, email, password string) (authentication.Result, error)
	// DirectoryHosted checks a directory password for the hosted pages and
	// returns the verified user; the hosted journey issues the session.
	DirectoryHosted(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID, email, password string) (authentication.Verified, error)
}

type Repository interface {
	Create(ctx context.Context, m Mutation, input Connection) error
	Update(ctx context.Context, m Mutation, input Connection) error
	Find(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID) (Connection, error)
	// FindAny returns the connection active or not (drafts, disabled): the
	// test connection flow only.
	FindAny(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID) (Connection, error)
	// SaveTest stores the hash of a test ticket for the connection until
	// expires and audits its issue with m, in one transaction.
	SaveTest(ctx context.Context, m Mutation, hash []byte, connection identity.ConnectionID, expires time.Time) error
	// UseTest spends a test ticket for the environment and connection and
	// returns who asked for it (401 when unknown, spent, expired or for
	// another connection).
	UseTest(ctx context.Context, hash []byte, environment identity.EnvironmentID, connection identity.ConnectionID) (string, error)
	// RecordTest records the connection.tested event (data.success) for
	// actor.
	RecordTest(ctx context.Context, r TestResult, actor string) error
	// PruneDrafts deletes SAML drafts older than age (with their test
	// states and tickets) and spent or long expired test tickets. Drafts
	// have no sessions, identities or sign-ins, so nothing else refers to
	// them; the deletion records no event.
	PruneDrafts(ctx context.Context, age time.Duration) error
	FindDetail(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID) (ConnectionDetail, error)
	List(ctx context.Context, environment identity.EnvironmentID, filter ConnectionFilter, page query.Pagination) (query.Paginated[ConnectionView], error)
	Identities(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID, page query.Pagination) (query.Paginated[ExternalIdentityView], error)
	// HasVerifiedDomain reports whether the organization has verified any domain.
	HasVerifiedDomain(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (bool, error)
	// OperatorGroup reports whether the group exists in the organization and
	// is managed by operators rather than a SCIM directory.
	OperatorGroup(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, group identity.GroupID) (bool, error)
	// Discover returns the SSO route for a verified domain; the zero value
	// when no organization verified it or it has no active connection.
	Discover(ctx context.Context, environment identity.EnvironmentID, domain string) (Discovery, error)
	EnvironmentConnections(ctx context.Context, environment identity.EnvironmentID) ([]ConnectionSummary, error)
	SaveState(ctx context.Context, hash []byte, s State) error
	ConsumeState(ctx context.Context, stateHash, bindingHash []byte) (State, error)
	// ReturnAllowed reports whether an active OAuth client of the
	// application lists origin in its allowed_origins.
	ReturnAllowed(ctx context.Context, environment identity.EnvironmentID, application identity.ApplicationID, origin string) (bool, error)
	// ParkResult keeps a verified headless sign-in for a custom sign-in UI
	// under handleHash for ResultTTL.
	ParkResult(ctx context.Context, handleHash []byte, r Result) error
	// TakeResult returns and deletes a parked result (401 when unknown or
	// expired).
	TakeResult(ctx context.Context, handleHash []byte) (Result, error)
	// ActiveUser returns an open transaction and the active user, locked
	// (401 when the user is gone or inactive).
	ActiveUser(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (authentication.Transaction, Account, error)
	// ParkAssertion keeps a SAML response posted for a pending state of a
	// SAML connection under handleHash until the callback takes it; it fails
	// with 401 when the state is unknown, consumed or expired.
	ParkAssertion(ctx context.Context, stateHash, handleHash []byte, response string) error
	// TakeAssertion returns and deletes the response parked for the state.
	TakeAssertion(ctx context.Context, stateHash, handleHash []byte) (string, error)
	// LoginClient returns the active OAuth client of the environment that
	// has an initiate_login_uri and belongs to an application the
	// organization can use (its resource is not grant-restricted, is owned
	// by the organization or granted to it); not found otherwise.
	LoginClient(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, client identity.ClientID) (LoginClient, error)
	// LoginClients lists the clients LoginClient returns, by application.
	LoginClients(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, page query.Pagination) (query.Paginated[LoginClientView], error)
	// AcceptInitiated spends the assertion of an IdP-initiated response
	// (401 on a replay) and records the connection.idp_initiated event for
	// the client, in one transaction.
	AcceptInitiated(ctx context.Context, c Connection, client identity.ClientID, assertion string, expires time.Time) error
	// UseAssertion records a SAML assertion ID until it expires; it fails
	// with 401 when the connection already accepted it (a replay).
	UseAssertion(ctx context.Context, connection identity.ConnectionID, assertion string, expires time.Time) error
	// Refresh updates the user linked to the profile's subject, if any, with
	// the provider's name and email (see Profile), auditing a change as
	// federation.profile_updated.
	Refresh(ctx context.Context, p Profile) error
	// LinkedUser returns an open transaction and the linked active user, or
	// (nil, zero, nil) when the subject is not linked. In that transaction
	// it first reconciles the user's membership of the groups the
	// connection maps (GroupMapping) with the provider's group values:
	// added to the mapped groups whose value is in groups, removed from the
	// other mapped ones, never touching other groups. Only an active member
	// of the connection's organization is reconciled. When that is the
	// user's home organization, claims.Attributes then fill the profile
	// attributes the user schema marks x-iamkit-idp; a value the schema
	// refuses is skipped. The changes are committed with the transaction.
	LinkedUser(ctx context.Context, connection Connection, claims Claims) (authentication.Transaction, Account, error)
	// MissingOperatorGroups returns those of groups that are not
	// operator-managed groups of the organization.
	MissingOperatorGroups(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, groups []identity.GroupID) ([]identity.GroupID, error)
	// Provision links the subject on first login, adopting the active user
	// with the email or creating one, and commits. It fails unless the email's
	// domain is verified by the organization.
	Provision(ctx context.Context, p Provisioning) error
	// Join links the subject of an environment connection on first login:
	// to the active user with the email when j.Link, else by creating one in
	// the organization when j.Signup; it fails with ErrAccountExists when the
	// email's account may not be linked. It commits.
	Join(ctx context.Context, j Joining) error
	// ActiveOrganization reports whether the organization exists and is active.
	ActiveOrganization(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (bool, error)
	// HasUser reports whether a user of the environment has the email.
	HasUser(ctx context.Context, environment identity.EnvironmentID, email string) (bool, error)
	Link(ctx context.Context, m Mutation, connection identity.ConnectionID, user identity.UserID, subject string) error
	Unlink(ctx context.Context, m Mutation, connection identity.ConnectionID, user identity.UserID) error
	Disable(ctx context.Context, m Mutation, connection identity.ConnectionID) error
	// FindDisabled returns a disabled connection; NotFound otherwise.
	FindDisabled(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID) (Connection, error)
	// Enable reactivates a disabled connection; Conflict when its
	// organization is inactive or another enforced connection is active.
	Enable(ctx context.Context, m Mutation, c Connection) error
}

// Provider talks to external identity providers: OIDC and OAuth 2.0
// (fedoidc) and SAML 2.0 (fedsaml), routed by Connection.Provider. It
// resolves the connection's client secret itself: sealed secrets are opened
// with the Cipher, legacy secret_env references must match an approved
// deployment binding.
type Provider interface {
	Approved(c Connection) bool
	// Prepare completes a connection before it is stored: for SAML it
	// fetches the metadata at Options.MetadataURL into Options.MetadataXML
	// and sets the issuer to the identity provider's entity ID and the
	// client ID to the service provider's entity ID.
	Prepare(ctx context.Context, c Connection) (Connection, error)
	Authorize(ctx context.Context, c Connection, state, nonce, verifier string) (string, error)
	// Verify checks the provider's answer: an authorization code, or for
	// SAML the base64 SAML response, which must answer the request made
	// with nonce.
	Verify(ctx context.Context, c Connection, code, nonce, verifier string) (Claims, error)
	// Metadata is the SAML service provider metadata of a SAML connection.
	Metadata(ctx context.Context, c Connection) ([]byte, error)
	// Hint reads, without verifying anything, who a base64 SAML response
	// says it is for (SAML only; others fail).
	Hint(response string) (ResponseHint, error)
	// VerifyUnsolicited checks a SAML response nobody asked for: signed by
	// the connection's identity provider, for this service provider,
	// within its validity window and without InResponseTo. Only the
	// assertion ID and expiry are returned.
	VerifyUnsolicited(ctx context.Context, c Connection, response string) (Claims, error)
	Verifier() string
	// Callback is the redirect URI operators register with providers.
	Callback() string
}

// Directory checks a password against an LDAP directory: it finds the
// user the connection's filter names for email and binds as them. A wrong
// password or unknown user is an unauthorized error; the directory owns
// its own lockout.
type Directory interface {
	Authenticate(ctx context.Context, c Connection, email, password string) (Claims, error)
}

// Cipher seals client secrets for storage at rest.
type Cipher interface {
	Seal(plain []byte) (string, error)
	Open(sealed string) ([]byte, error)
}
type Secrets interface {
	Generate(prefix string) (string, []byte, error)
	Hash(raw string) []byte
}
type Sessions interface {
	// SignIn finishes a headless single sign-on: a session, or the pending
	// second factor when multi-factor authentication applies. Only
	// organization SSO satisfies SSO enforcement for email and stands in for
	// the organization's second factor.
	SignIn(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, user identity.UserID, email string, organizationSSO bool) (authentication.Result, error)
	// SocialAllowed refuses (403 METHOD_NOT_ALLOWED) social login the
	// environment, or the boundary's organization when set, turns off. It
	// reads no account, so it runs before any is linked or created.
	SocialAllowed(ctx context.Context, boundary authentication.Context) error
}

// Actions runs the environment's hooks (action.Runner): post_federation on
// every federated sign-in, pre_registration before a first sign-in may
// create a user.
type Actions interface {
	Run(ctx context.Context, environment identity.EnvironmentID, condition string, build func() action.Input) (action.Result, error)
}

// Schemas reads the environment's user schema (user.Queries), which says
// which profile attributes a connection may map.
type Schemas interface {
	Schema(ctx context.Context, environment identity.EnvironmentID) (user.Schema, error)
}

// Quota admits a creation within the environment's limits (usage.Commands):
// limit usage.LimitUsers before a first sign-in creates a user → 422
// QUOTA_EXCEEDED.
type Quota interface {
	Admit(ctx context.Context, environment identity.EnvironmentID, limit string) error
}
