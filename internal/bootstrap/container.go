// Package bootstrap is the composition root. Only here are concrete application
// services wired to persistence, cryptography and HTTP adapters.
package bootstrap

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"github.com/Abraxas-365/iamkit/internal/iam/logstream/logstreammodule"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Abraxas-365/iamkit/internal/cache"
	"github.com/Abraxas-365/iamkit/internal/cache/cachememory"
	"github.com/Abraxas-365/iamkit/internal/cache/cacheredis"
	"github.com/Abraxas-365/iamkit/internal/iam/usage/adapters/usagememory"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/console"
	"github.com/Abraxas-365/iamkit/internal/cryptox"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/action/actionmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/apikey/apikeymodule"
	"github.com/Abraxas-365/iamkit/internal/iam/application/adapters/apphttp"
	"github.com/Abraxas-365/iamkit/internal/iam/application/appmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/auditlog/auditlogmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication/adapters/authhibp"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication/adapters/authhttp"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication/adapters/authpassword"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication/authmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/authorization"
	"github.com/Abraxas-365/iamkit/internal/iam/authorization/adapters/authzhttp"
	"github.com/Abraxas-365/iamkit/internal/iam/authorization/authzmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/event"
	"github.com/Abraxas-365/iamkit/internal/iam/event/eventmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/feature"
	"github.com/Abraxas-365/iamkit/internal/iam/feature/featuremodule"
	"github.com/Abraxas-365/iamkit/internal/iam/federation/adapters/fedldap"
	"github.com/Abraxas-365/iamkit/internal/iam/federation/fedmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/hosted/hostedmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/impersonation/impmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/invitation"
	"github.com/Abraxas-365/iamkit/internal/iam/invitation/adapters/invhttp"
	"github.com/Abraxas-365/iamkit/internal/iam/invitation/invmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/management/adapters/mgmtbcrypt"
	"github.com/Abraxas-365/iamkit/internal/iam/management/adapters/mgmthttp"
	"github.com/Abraxas-365/iamkit/internal/iam/management/adapters/mgmtpg"
	"github.com/Abraxas-365/iamkit/internal/iam/management/mgmtmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/management/mgmtsvc"
	"github.com/Abraxas-365/iamkit/internal/iam/mfa/mfamodule"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth/adapters/oauthfosite"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth/oauthmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/orgadmin/adapters/orgadminhttp"
	"github.com/Abraxas-365/iamkit/internal/iam/orgadmin/orgadminmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/organization"
	"github.com/Abraxas-365/iamkit/internal/iam/organization/adapters/orghttp"
	"github.com/Abraxas-365/iamkit/internal/iam/organization/orgmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/provisioning/provmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/risk/riskmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/samlidp/samlmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/serviceaccount/adapters/saccthttp"
	"github.com/Abraxas-365/iamkit/internal/iam/serviceaccount/sacctmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/signing/signingmodule"
	"github.com/Abraxas-365/iamkit/internal/iam/usage"
	"github.com/Abraxas-365/iamkit/internal/iam/usage/usagemodule"
	"github.com/Abraxas-365/iamkit/internal/iam/user/adapters/userhttp"
	"github.com/Abraxas-365/iamkit/internal/iam/user/adapters/userschema"
	"github.com/Abraxas-365/iamkit/internal/iam/user/usermodule"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/server"
	"github.com/Abraxas-365/iamkit/internal/server/apiauth"
	"github.com/Abraxas-365/iamkit/internal/worker"
	"github.com/XSAM/otelsql"
	"github.com/gofiber/fiber/v2"
	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
	semconv "go.opentelemetry.io/otel/semconv/v1.40.0"
)

// Option customizes New; production callers pass none.
type Option func(*options)

// invitations joins the invitation use cases the hosted accept page needs.
type invitations struct {
	invitation.Commands
	invitation.Queries
}

type options struct {
	resolver                              organization.Resolver
	sealer                                *cryptox.Sealer
	transport                             http.RoundTripper
	clientMetadata                        http.RoundTripper
	clientPending                         int
	clientUserRequests, clientOrgRequests int
	metadataCache                         cache.Store
	mail                                  authmodule.Mail
	locale                                string
	sso                                   *OperatorSSO
	breaches                              authentication.Breaches
	noBreach                              bool
	origins                               []string
	ldapDial                              fedldap.Dialer
	retention                             time.Duration
	securityRetention                     time.Duration
	auditRetention                        time.Duration
	webhooks                              http.RoundTripper
	logStreams                            http.RoundTripper
	samlLogouts                           http.RoundTripper
	actions                               http.RoundTripper
	features                              feature.Deployment
	limits                                usage.Values
	redis                                 *cacheredis.Client
	// Phase 5: bot protection and risk signals (wired by riskmodule).
	captcha          http.RoundTripper
	attemptRetention time.Duration
	// waitlistRetention keeps completed and rejected waitlist entries
	// (0: config.WaitlistRetention).
	waitlistRetention time.Duration
	geoipDB           string
	geoipHeader       string
}

// WithCaptchaTransport replaces the guarded transport CAPTCHA siteverify
// calls go through (tests and dev with a fake provider on a loopback
// address). IAMKIT_ALLOW_PRIVATE_DELIVERY does not apply to it.
func WithCaptchaTransport(t http.RoundTripper) Option {
	return func(o *options) { o.captcha = t }
}

// WithSignInAttemptRetention sets how long sign-in attempts are kept
// (IAMKIT_SIGN_IN_ATTEMPT_RETENTION, default config.SignInAttemptRetention).
func WithSignInAttemptRetention(d time.Duration) Option {
	return func(o *options) { o.attemptRetention = d }
}

// WithWaitlistRetention sets how long completed and rejected waitlist
// entries are kept (IAMKIT_WAITLIST_RETENTION, default
// config.WaitlistRetention).
func WithWaitlistRetention(d time.Duration) Option {
	return func(o *options) { o.waitlistRetention = d }
}

// WithGeoIP sets the deployment's GeoIP: a MaxMind-format database file
// (IAMKIT_GEOIP_DB) and/or a country header trusted proxies set
// (IAMKIT_GEOIP_HEADER, e.g. CF-IPCountry). Both empty = no GeoIP.
func WithGeoIP(database, header string) Option {
	return func(o *options) { o.geoipDB, o.geoipHeader = database, header }
}

// WithRedis shares rate limits, per-minute limits and hot-read caches
// (feature overrides, action bindings, OIDC discovery) between replicas
// through Redis (REDIS_URL). The caller closes the client.
func WithRedis(c *cacheredis.Client) Option { return func(o *options) { o.redis = c } }

// WithLimits sets the deployment's limit caps (IAMKIT_LIMITS).
func WithLimits(v usage.Values) Option { return func(o *options) { o.limits = v } }

// WithFeatures sets the deployment's feature flag values (IAMKIT_FEATURES).
func WithFeatures(d feature.Deployment) Option { return func(o *options) { o.features = d } }

// WithActionTransport replaces the guarded transport action targets are
// called through (tests with a loopback receiver; IAMKIT_ALLOW_PRIVATE_DELIVERY).
func WithActionTransport(t http.RoundTripper) Option {
	return func(o *options) { o.actions = t }
}

// WithWebhookTransport replaces the guarded transport event webhooks are
// sent through (tests with a loopback receiver; IAMKIT_ALLOW_PRIVATE_DELIVERY).
func WithWebhookTransport(t http.RoundTripper) Option {
	return func(o *options) { o.webhooks = t }
}

// WithLogStreamTransport replaces the guarded transport log streams (and
// their S3 client) are sent through (tests with a loopback receiver;
// IAMKIT_ALLOW_PRIVATE_DELIVERY).
func WithLogStreamTransport(t http.RoundTripper) Option {
	return func(o *options) { o.logStreams = t }
}

// WithSAMLLogoutTransport replaces the guarded transport SAML back-channel
// logout requests are sent through (tests with a loopback application;
// IAMKIT_ALLOW_PRIVATE_DELIVERY).
func WithSAMLLogoutTransport(t http.RoundTripper) Option {
	return func(o *options) { o.samlLogouts = t }
}

// WithEventRetention sets how long the event log keeps events
// (IAMKIT_EVENT_RETENTION, default config.EventRetention).
func WithEventRetention(d time.Duration) Option { return func(o *options) { o.retention = d } }

// WithSecurityEventRetention sets the ceiling for security-class events and
// for revoked consents and administrator grants
// (IAMKIT_SECURITY_EVENT_RETENTION, default config.SecurityEventRetention).
func WithSecurityEventRetention(d time.Duration) Option {
	return func(o *options) { o.securityRetention = d }
}

// WithAuditLogRetention sets how long the app audit log keeps events
// (IAMKIT_AUDIT_LOG_RETENTION, default config.AuditLogRetention).
func WithAuditLogRetention(d time.Duration) Option {
	return func(o *options) { o.auditRetention = d }
}

// WithLDAPDialer replaces how LDAP directories are dialed (tests with a
// loopback directory); production dials through the guarded dialer or
// IAMKIT_LDAP_ALLOWED_HOSTS.
func WithLDAPDialer(d fedldap.Dialer) Option { return func(o *options) { o.ldapDial = d } }

// WithWebAuthnOrigins adds origins (besides the issuer's) that may run
// security key and passkey ceremonies: custom sign-in UIs on subdomains of
// the issuer host (IAMKIT_WEBAUTHN_ORIGINS, comma-separated).
func WithWebAuthnOrigins(origins []string) Option { return func(o *options) { o.origins = origins } }

// WithBreaches replaces the Have I Been Pwned breach check (nil disables
// it), so tests never reach the internet.
func WithBreaches(b authentication.Breaches) Option {
	return func(o *options) { o.breaches, o.noBreach = b, b == nil }
}

// WithResolver replaces the system DNS resolver used for domain verification.
func WithResolver(r organization.Resolver) Option { return func(o *options) { o.resolver = r } }

// WithSealer sets the encryption for secrets at rest; without it, storing
// secrets is refused.
func WithSealer(s *cryptox.Sealer) Option { return func(o *options) { o.sealer = s } }

// WithFederationTransport replaces the guarded transport used to reach
// identity providers of sealed-secret connections and clients' jwks_uri
// (private_key_jwt), so tests can reach them on a loopback address.
func WithFederationTransport(t http.RoundTripper) Option {
	return func(o *options) { o.transport = t }
}

// WithClientMetadataMaxPending sets how many external clients waiting for
// review an environment keeps (default config.ClientMetadataMaxPending;
// tests lower it).
func WithClientMetadataMaxPending(n int) Option {
	return func(o *options) { o.clientPending = n }
}

// WithClientAccessRequestCaps sets how many requests for clients waiting for
// review a user, and an organization, may have within a day (defaults
// config.ClientAccessRequestsPerUser / PerOrg; tests lower them).
func WithClientAccessRequestCaps(user, organization int) Option {
	return func(o *options) { o.clientUserRequests, o.clientOrgRequests = user, organization }
}

// WithClientMetadataCache keeps fetched Client ID Metadata Documents in
// store instead of the shared or process cache (tests drop entries to make
// a changed document be read again).
func WithClientMetadataCache(store cache.Store) Option {
	return func(o *options) { o.metadataCache = store }
}

// WithClientMetadataTransport replaces the guarded transport that reads
// OAuth Client ID Metadata Documents and their jwks_uri (MCP clients), so
// tests can serve them from a loopback address.
func WithClientMetadataTransport(t http.RoundTripper) Option {
	return func(o *options) { o.clientMetadata = t }
}

// metadataCache keeps Client ID Metadata Documents in the shared cache, or
// in this process without Redis: unlike other cached reads they come from
// the clients' hosts, not the database, and must not be fetched per
// request.
func metadataStore(override, shared cache.Store) cache.Store {
	if override != nil {
		return override
	}
	return metadataCache(shared)
}

func metadataCache(shared cache.Store) cache.Store {
	if shared != nil {
		return shared
	}
	return cachememory.New()
}

func New(db *sqlx.DB, key *rsa.PrivateKey, issuer string, delivery authentication.Delivery, opts ...Option) *server.Server {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if o.auditRetention <= 0 {
		o.auditRetention = config.AuditLogRetention
	}
	if o.retention <= 0 {
		o.retention = config.EventRetention
	}
	if o.securityRetention <= 0 {
		o.securityRetention = config.SecurityEventRetention
	}
	if o.sealer == nil {
		o.sealer = &cryptox.Sealer{}
	}
	if o.breaches == nil && !o.noBreach {
		o.breaches = authhibp.Breaches{}
	}
	managementDeps := mgmtmodule.Deps{DB: db}
	if o.sso != nil {
		managementDeps.SSO = &mgmtmodule.SSO{Settings: o.sso.Settings, Provider: newOperatorIdP(issuer, *o.sso)}
	}
	managementModule := mgmtmodule.New(managementDeps)
	s := &server.Server{Control: managementModule.HTTP, OperatorSSO: managementModule.SSOHTTP, Health: db.PingContext}
	signingModule := signingmodule.New(signingmodule.Deps{DB: db, Key: key, Cipher: o.sealer, Sealing: o.sealer.Enabled, ActorID: server.OperatorID})
	s.SigningKeys = signingModule.HTTP
	// Built before authentication (its second factor); tokens are bound late.
	mfaModule := mfamodule.New(mfamodule.Deps{DB: db, Cipher: o.sealer, ActorID: server.OperatorID, Issuer: issuer, Origins: o.origins, Validate: func(c *fiber.Ctx, environment identity.EnvironmentID, audience string) (authentication.Token, error) {
		return s.Tokens.Validate(c, environment, audience)
	}})
	s.Factors = mfaModule.HTTP
	// Without Redis nothing is cached: every replica reads the database.
	var shared cache.Store
	var window usage.Window
	if o.redis != nil {
		shared = o.redis.Store()
		window = o.redis.Window(usagememory.New())
		s.LimitStorage = o.redis.Storage()
		s.Cache = o.redis.Ping
	}
	featureModule := featuremodule.New(featuremodule.Deps{DB: db, Deployment: o.features, Cache: shared, ActorID: server.OperatorID})
	s.Features = featureModule.HTTP
	// Limits and usage: consulted on creates, sends, API requests and
	// action calls; counters flushed by Server.Start.
	usageModule := usagemodule.New(usagemodule.Deps{DB: db, Deployment: o.limits, Window: window, ActorID: server.OperatorID, Owner: server.Owner})
	s.Limits = usageModule.HTTP
	s.Meter = usageModule.Meter
	s.FlushUsage = usageModule.Commands.Flush
	// Actions (synchronous hooks) are consulted by authentication,
	// federation, OAuth, users and organizations.
	actionModule := actionmodule.New(actionmodule.Deps{DB: db, Cipher: o.sealer, Transport: o.actions, Features: featureModule.Queries, Usage: usageModule.Commands, Cache: shared, ActorID: server.OperatorID})
	s.Actions = actionModule.HTTP
	authenticationModule := authmodule.New(authmodule.Deps{DB: db, Actions: actionModule.Runner, Usage: usageModule.Commands, Keys: signingModule.Keyring, Issuer: issuer, Delivery: delivery, OAuthTokens: oauthfosite.AccessTokens{DB: db}, IssueSession: s.IssueSession, SecondFactor: mfaModule.SecondFactor, Passkeys: mfaModule.Passkeys, Cipher: o.sealer, Breaches: o.breaches, ActorID: server.OperatorID, Mail: o.mail, Locale: o.locale, WaitlistRetention: o.waitlistRetention})
	s.Tokens = authenticationModule.Tokens
	s.WaitDeliveries = authenticationModule.WaitDeliveries
	s.Auth = authenticationModule.HTTP
	s.PasswordPolicy = authenticationModule.PasswordPoliciesHTTP
	s.SignInPolicy = authenticationModule.SignInPoliciesHTTP
	s.Signup = authenticationModule.SignupHTTP
	s.Waitlist = authenticationModule.WaitlistHTTP
	s.Delivery = authhttp.NewDeliveryHandler(authenticationModule.DeliveryService, authenticationModule.DeliveryService, server.OperatorID).
		Templates(authenticationModule.DeliveryService, authenticationModule.DeliveryService)
	s.SMS = authenticationModule.SMSHTTP
	mfaModule.Deliver(authenticationModule.DeliveryService, authenticationModule.SMS)
	userModule := usermodule.New(usermodule.Deps{DB: db, Passwords: authpassword.Hasher{}, Actions: actionModule.Runner, Quota: usageModule.Commands, ActorID: server.OperatorID, PasswordPolicy: authenticationModule.PasswordPolicies, SMS: authenticationModule.SMS})
	s.Users = userModule.HTTP
	authenticationModule.SignupProfiles(userModule.Queries)
	apiKeyModule := apikeymodule.New(apikeymodule.Deps{DB: db, Secrets: cryptox.Generator{}, ActorID: server.OperatorID})
	s.APIKeys = apiKeyModule.HTTP
	s.APIKeySelf = apiKeyModule.Self(func(c *fiber.Ctx, environment identity.EnvironmentID, audience string) (authentication.Token, error) {
		return s.Tokens.Validate(c, environment, audience)
	})
	s.UserKeys = userModule.Keys
	s.Users.SetValidate(func(c *fiber.Ctx, environment identity.EnvironmentID, audience string) (authentication.Token, error) {
		return s.Tokens.Validate(c, environment, audience)
	})
	organizationModule := orgmodule.New(orgmodule.Deps{DB: db, Actions: actionModule.Runner, Quota: usageModule.Commands, ActorID: server.OperatorID, Resolver: o.resolver})
	s.Structure = organizationModule.Structure
	s.Groups = organizationModule.Groups
	s.Domains = organizationModule.Domains
	s.Organizations = organizationModule.HTTP
	invitationModule := invmodule.New(invmodule.Deps{DB: db, Passwords: authpassword.Hasher{}, Delivery: authenticationModule.DeliveryService, Quota: usageModule.Commands, ActorID: server.OperatorID, PasswordPolicy: authenticationModule.PasswordPolicies})
	s.Invitations = invitationModule.HTTP
	authorizationModule := authzmodule.New(authzmodule.Deps{DB: db, ActorID: server.OperatorID})
	s.Grants = authorizationModule.Grants
	s.Authorization = authorizationModule.HTTP
	s.ResourceGrants = authorizationModule.ResourceGrants
	s.Descriptions = authorizationModule.Descriptions
	federationModule := fedmodule.New(fedmodule.Deps{DB: db, Issuer: issuer, Cipher: o.sealer, Keys: signingModule.Keyring, Transport: o.transport, LDAPAllowed: list(os.Getenv("IAMKIT_LDAP_ALLOWED_HOSTS")), LDAPDial: o.ldapDial, Sessions: authenticationModule.Sessions, Actions: actionModule.Runner, Quota: usageModule.Commands, Discovery: shared, ActorID: server.OperatorID, Respond: s.RespondLogin, Schemas: userModule.Queries, Validator: userModule.Validator})
	s.Federation = federationModule.HTTP
	provisioningModule := provmodule.New(provmodule.Deps{DB: db, Quota: usageModule.Commands, ActorID: server.OperatorID, Schemas: userModule.Queries, Validator: userModule.Validator})
	s.ProvisioningControl = provisioningModule.Control
	s.Provisioning = provisioningModule.HTTP
	applicationModule := appmodule.New(appmodule.Deps{DB: db, Quota: usageModule.Commands, ActorID: server.OperatorID})
	s.Applications = applicationModule.HTTP
	// Document fetches are counted per process without Redis.
	fetchWindow := window
	if fetchWindow == nil {
		fetchWindow = usagememory.New()
	}
	oauthModule := oauthmodule.New(oauthmodule.Deps{DB: db, Describer: scopeDescriber{authorizationModule.DescriptionQueries}, Passwords: authpassword.Hasher{}, Keys: signingModule.Keyring, Issuer: issuer, HMACSecret: func() string { return os.Getenv("OIDC_HMAC_SECRET") }, Transport: o.transport, ClientMetadataTransport: o.clientMetadata, Cache: metadataStore(o.metadataCache, shared), Window: fetchWindow, MaxPending: o.clientPending, MaxRequestsPerUser: o.clientUserRequests, MaxRequestsPerOrganization: o.clientOrgRequests, Features: featureModule.Queries, Tokens: s.Tokens, SecurityRetention: o.securityRetention, ActorID: server.OperatorID})
	s.OAuth = oauthModule.HTTP
	s.ClientOrigins = oauthModule.Queries
	s.LogoutDeliveries = oauthModule.Logouts
	s.ProtectedResources = oauthModule.ProtectedResources
	s.Admissions = oauthModule.Admissions
	s.Consents = oauthModule.Consents
	s.Consents.SetValidate(func(c *fiber.Ctx, environment identity.EnvironmentID, audience string) (authentication.Token, error) {
		return s.Tokens.Validate(c, environment, audience)
	})
	s.LogoutDispatcher = oauthModule.Dispatcher
	eventModule := eventmodule.New(eventmodule.Deps{DB: db, Ceilings: event.Ceilings{Security: o.securityRetention, Default: o.retention}, Owner: server.Owner, Cipher: o.sealer, Transport: o.webhooks, ActorID: server.OperatorID})
	s.Events = eventModule.HTTP
	s.EventRetention = eventModule.Retention
	s.Webhooks = eventModule.Webhooks
	s.WebhookDispatcher = eventModule.Dispatcher
	logStreamModule := logstreammodule.New(logstreammodule.Deps{DB: db, Cipher: o.sealer, Transport: o.logStreams, ActorID: server.OperatorID})
	s.LogStreams = logStreamModule.HTTP
	s.LogStreamDispatcher = logStreamModule.Dispatcher
	auditLogModule := auditlogmodule.New(auditlogmodule.Deps{DB: db, Schemas: userschema.Validator{}, Retention: o.auditRetention, Usage: usageModule.Commands, ActorID: server.OperatorID})
	s.AuditLogEvents = auditLogModule.Events
	s.AuditLogActions = auditLogModule.Actions
	s.Workers = &worker.Runner{}
	s.Workers.Add(oauthModule.Jobs...)
	s.Workers.Add(eventModule.Jobs...)
	s.Workers.Add(logStreamModule.Jobs...)
	s.Workers.Add(actionModule.Jobs...)
	s.Workers.Add(usageModule.Jobs...)
	s.Workers.Add(auditLogModule.Jobs...)
	s.Workers.Add(authenticationModule.Jobs...)
	riskModule := riskmodule.New(riskmodule.Deps{DB: db, Cipher: o.sealer, Features: featureModule.Queries, Transport: o.captcha, Issuer: issuer,
		GeoIPDB: o.geoipDB, GeoIPHeader: o.geoipHeader, Retention: o.attemptRetention, ActorID: server.OperatorID,
		Mail: authenticationModule.DeliveryService, Secret: func() string { return os.Getenv("IAMKIT_ENCRYPTION_KEY") }})
	authenticationModule.Risk(riskModule.Evaluator)
	waitDeliveries := s.WaitDeliveries
	s.WaitDeliveries = func(timeout time.Duration) bool {
		return waitDeliveries(timeout) && riskModule.WaitAlerts(timeout)
	}
	s.Security = riskModule.HTTP
	s.CaptchaPublic = riskModule.Public
	s.Workers.Add(riskModule.Jobs...)
	// W2: the headless CAPTCHA gates /login, /challenges, /signup and the LDAP login.
	authenticationModule.HTTP.Captcha(riskModule.Captchas)
	authenticationModule.SignupHTTP.Captcha(riskModule.Captchas)
	federationModule.HTTP.Captcha(riskModule.Captchas)
	samlModule := samlmodule.New(samlmodule.Deps{DB: db, Keys: signingModule.Keyring, Issuer: issuer, ActorID: server.OperatorID, Transport: o.samlLogouts})
	if on, ok := o.features[config.FeatureSAMLIdP]; !ok || on {
		s.SAML = samlModule.HTTP
		// Tests run the delivery job once with Workers.RunOnce("saml_logout_delivery").
		s.Workers.Add(samlModule.Jobs...)
	}
	hostedModule := hostedmodule.New(hostedmodule.Deps{DB: db, Authorizations: tickets{oauth: oauthModule.Flows, saml: samlModule.Flows}, Authenticator: authenticationModule.Authenticator, Challenges: authenticationModule.Commands, Federation: federationModule.Flows, Invitations: invitations{invitationModule.Commands, invitationModule.Queries}, SecondFactor: mfaModule.Logins, SignInPolicies: authenticationModule.SignInPolicies, Signups: authenticationModule.Signups, Passkeys: authenticationModule.Passkeys, Features: featureModule.Queries, Captcha: hostedCaptcha{riskModule.Captchas, riskModule.Captcha}, Describer: scopeDescriber{authorizationModule.DescriptionQueries}, Devices: oauthModule.Devices, Risk: riskModule.Evaluator, Issuer: issuer, Locale: o.locale, Finish: finisher(oauthModule.HTTP.Finish, samlModule.HTTP), ActorID: server.OperatorID})
	s.Hosted = hostedModule.HTTP
	samlModule.HTTP.PostForm(hostedModule.HTTP.PostForm)
	federationModule.HTTP.Continue(hostedModule.HTTP.Federated)
	oauthModule.HTTP.SignedOut(hostedModule.HTTP.SignedOut)
	oauthModule.HTTP.Refusals(hostedModule.HTTP.Refusal)
	hostedModule.HTTP.Consents(oauthModule.HTTP.Consent)
	// SAML single logout (SP side): end_session continues at the identity
	// provider that opened the session; its answers come back to /slo.
	federationModule.HTTP.Logout(federationModule.Logout, hostedModule.HTTP.PostForm)
	federationModule.HTTP.SignedOut(hostedModule.HTTP.SignedOut)
	federationModule.HTTP.TestResult(hostedModule.HTTP.TestResult)
	federationModule.HTTP.TestStart(hostedModule.HTTP.TestStart)
	oauthModule.HTTP.Upstream(upstreamLogout{federationModule.Logout})
	oauthModule.HTTP.PostForm(hostedModule.HTTP.PostForm)
	s.Workers.Add(federationModule.Jobs...)
	oauthModule.HTTP.ProfileClaims(userModule.Queries)
	oauthModule.HTTP.Actions(actionModule.Runner)
	oauthModule.HTTP.Usage(usageModule.Commands)
	// Device authorization grant: devices poll /oauth/token, users approve
	// at /hosted/device through the ordinary hosted login.
	hostedModule.HTTP.Devices(oauthModule.Devices)
	oauthModule.HTTP.Devices(oauthModule.Devices, hostedModule.HTTP.DeviceApproved)
	// Rendered emails wear the environment's hosted login branding.
	authenticationModule.Brand(branding{hostedModule.Queries})
	serviceAccountModule := sacctmodule.New(sacctmodule.Deps{DB: db, ActorID: server.OperatorID, Owner: server.Owner})
	s.ServiceAccounts = serviceAccountModule.HTTP
	s.Activity = managementModule.Activity
	impersonationModule := impmodule.New(impmodule.Deps{DB: db, Tokens: s.Tokens.Issue, Operator: mgmthttp.Principal})
	s.Impersonation = impersonationModule.HTTP

	// /api/v1/* route group — JWT auth with scoped permissions.
	s.API = apiauth.New(authenticationModule.Validator)
	actor := apiauth.ActorID
	orgAdmin := orgadminmodule.New(orgadminmodule.Deps{
		DB: db, Caller: orgAdminCaller, Issuer: issuer, ActorID: server.OperatorID,
		Users: userModule.Commands, UserQueries: userModule.Queries,
		Organizations: organizationModule.Commands, OrganizationViews: organizationModule.Queries,
		Domains: organizationModule.DomainCommands, DomainViews: organizationModule.DomainQueries, GroupViews: organizationModule.GroupQueries,
		Grants: authorizationModule.GrantCommands, GrantViews: authorizationModule.GrantQueries,
		ResourceViews: authorizationModule.ResourceQueries, ResourceGrants: authorizationModule.ResourceGrantCommands,
		ResourceGrantViews: authorizationModule.ResourceGrantQueries,
		Invitations:        invitationModule.Commands, InvitationViews: invitationModule.Queries,
		Connections: federationModule.Commands, ConnectionViews: federationModule.Queries,
		Branding: hostedModule.Commands, BrandingViews: hostedModule.Queries,
		PasswordPolicies: authenticationModule.PasswordPolicyCommands, PasswordPolicyViews: authenticationModule.PasswordPolicies,
		Directories: provisioningModule.ControlCommands, DirectoryViews: provisioningModule.ControlQueries,
		AuditLogs: auditLogModule.EventQueries, LogStreams: logStreamModule.Commands, LogStreamViews: logStreamModule.Queries,
		APIKeys: apiKeyModule.Commands, APIKeyViews: apiKeyModule.Queries,
		SetupSecrets: cryptox.Generator{},
	})
	s.API.WithSetup(orgAdmin.SetupLinkQueries)
	apiUsers := userhttp.New(userModule.Commands, userModule.Queries, actor)
	apiUsers.GuardImports(func(c *fiber.Ctx) error { return apiauth.Require(c, authorization.PermUsersImport) })
	s.APIHandlers = server.APIHandlerSet{
		Users:           apiUsers,
		APIKeys:         apiKeyModule.HTTP.WithActor(actor),
		UserKeys:        userhttp.NewKeys(userModule.KeyCommands, userModule.KeyQueries, actor),
		Organizations:   orghttp.New(organizationModule.Commands, organizationModule.Queries, actor),
		Structure:       orghttp.NewStructure(organizationModule.StructureCommands, organizationModule.StructureQueries, actor),
		Groups:          orghttp.NewGroups(organizationModule.GroupCommands, organizationModule.GroupQueries, actor),
		Domains:         orghttp.NewDomains(organizationModule.DomainCommands, organizationModule.DomainQueries, actor),
		Invitations:     invhttp.New(invitationModule.Commands, invitationModule.Queries, actor),
		Applications:    apphttp.New(applicationModule.Commands, applicationModule.Queries, actor),
		Authorization:   authzhttp.New(authorizationModule.ResourceCommands, authorizationModule.ResourceQueries, actor),
		Grants:          authzhttp.NewGrants(authorizationModule.GrantCommands, authorizationModule.GrantQueries, actor),
		ResourceGrants:  authzhttp.NewResourceGrants(authorizationModule.ResourceGrantCommands, authorizationModule.ResourceGrantQueries, actor),
		Descriptions:    authorizationModule.Descriptions.WithActor(actor),
		ServiceAccounts: saccthttp.New(serviceAccountModule.Commands, serviceAccountModule.Queries, actor, nil),
		Factors:         mfaModule.HTTP.WithActor(actor),
		Delivery: authhttp.NewDeliveryHandler(authenticationModule.DeliveryService, authenticationModule.DeliveryService, actor).
			Templates(authenticationModule.DeliveryService, authenticationModule.DeliveryService),
		SMS:      authhttp.NewSMSHandler(authenticationModule.SMS, authenticationModule.SMSQueries, actor),
		OrgAdmin: orgAdmin.HTTP, SetupLinks: orgadminhttp.NewSetupLinks(orgAdmin.SetupLinkCommands, orgAdmin.SetupLinkQueries, actor),
		Events:             eventModule.HTTP,
		EventRetention:     eventModule.Retention.WithActor(actor),
		AuditLogEvents:     auditLogModule.Events,
		AuditLogActions:    auditLogModule.Actions.WithActor(actor),
		Webhooks:           eventModule.Webhooks.WithActor(actor),
		LogStreams:         logStreamModule.HTTP.WithActor(actor),
		Usage:              usageModule.HTTP,
		Security:           riskModule.HTTP.WithActor(actor),
		Waitlist:           authenticationModule.WaitlistHTTP.WithActor(actor),
		ProtectedResources: oauthModule.ProtectedResources.WithActor(actor),
		Admissions:         oauthModule.Admissions.WithActor(actor),
		Consents:           oauthModule.Consents.WithActor(actor),
	}
	s.OrgAdminPortal = orgAdmin.PortalHTTP
	s.SetupLinks = orgAdmin.SetupLinkHTTP
	return s
}

// orgAdminCaller is the end user behind an /api/v1 token. Impersonated
// tokens administer nothing: the audit trail would name the user.
func orgAdminCaller(c *fiber.Ctx) orgadminhttp.Caller {
	// A setup link's bearer is no user: its permissions are its intents'.
	if g, ok := apiauth.Setup(c); ok {
		return orgadminhttp.Caller{Organization: g.Organization, Permissions: g.Permissions(), Setup: g.Link}
	}
	t := apiauth.Token(c)
	if t.Impersonated() {
		return orgadminhttp.Caller{}
	}
	return orgadminhttp.Caller{User: t.Subject, Organization: t.OrganizationID, Permissions: t.Permissions}
}
func Management(db *sqlx.DB) *mgmtsvc.Service {
	repo := mgmtpg.New(db)
	return mgmtsvc.New(repo, repo, cryptox.Generator{}, nil)
}

// ManagementWithPasswords returns a management service that can also set
// passwords. Used by the auto-bootstrap flow where IAMKIT_BOOTSTRAP_PASSWORD
// is set.
func ManagementWithPasswords(db *sqlx.DB) *mgmtsvc.Service {
	repo := mgmtpg.New(db)
	return mgmtsvc.New(repo, repo, cryptox.Generator{}, mgmtbcrypt.Hasher{})
}

// OpenDatabase connects to DATABASE_URL through an OpenTelemetry-wrapped
// driver: queries become spans (statement text only — values are bound
// parameters) and pool statistics become metrics, both no-ops until
// telemetry.Setup installs providers.
func OpenDatabase() (*sqlx.DB, error) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return nil, errx.Validation("DATABASE_URL is required")
	}
	system := otelsql.WithAttributes(semconv.DBSystemNamePostgreSQL)
	raw, err := otelsql.Open("postgres", dsn, system, otelsql.WithSpanOptions(otelsql.SpanOptions{OmitConnResetSession: true, OmitRows: true}))
	if err != nil {
		return nil, errx.Wrap(err, "database connection failed", errx.TypeInternal)
	}
	db := sqlx.NewDb(raw, "postgres")
	if err = db.Ping(); err != nil {
		db.Close()
		return nil, errx.Wrap(err, "database connection failed", errx.TypeInternal)
	}
	if _, err = otelsql.RegisterDBStatsMetrics(raw, system); err != nil {
		db.Close()
		return nil, errx.Wrap(err, "database metrics failed", errx.TypeInternal)
	}
	return db, nil
}
func FromEnvironment(db *sqlx.DB) (*server.Server, error) {
	issuer := os.Getenv("JWT_ISSUER")
	if err := identity.ValidateIssuer(issuer); err != nil {
		return nil, errx.Wrap(err, "invalid JWT_ISSUER", errx.TypeValidation)
	}
	u, _ := url.Parse(issuer) // validated above
	data, err := os.ReadFile(os.Getenv("JWT_PRIVATE_KEY_PATH"))
	if err != nil {
		return nil, errx.Wrap(err, "read signing key failed", errx.TypeInternal)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errx.Validation("invalid signing key PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
		if e != nil {
			return nil, errx.Wrap(e, "invalid signing key", errx.TypeValidation)
		}
		var ok bool
		key, ok = parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errx.Validation("RSA signing key required")
		}
	}
	if key.N.BitLen() < 2048 {
		return nil, errx.Validation("RSA key must be at least 2048 bits")
	}
	locale, err := localeFromEnv()
	if err != nil {
		return nil, err
	}
	delivery, mail, err := mailFromEnv()
	if err != nil {
		return nil, err
	}
	sealer, err := cryptox.Parse(os.Getenv("IAMKIT_ENCRYPTION_KEY"), os.Getenv("IAMKIT_ENCRYPTION_KEYS_OLD"))
	if err != nil {
		return nil, err
	}
	sso, err := operatorSSOFromEnv()
	if err != nil {
		return nil, err
	}
	if len(sso.Settings.Providers) > 0 && u.Scheme != "https" {
		// Identity providers only redirect to HTTPS callbacks.
		return nil, errx.Validation("operator SSO requires an HTTPS JWT_ISSUER")
	}
	retention := config.EventRetention
	if v := os.Getenv("IAMKIT_EVENT_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Hour {
			return nil, errx.Validation("IAMKIT_EVENT_RETENTION must be a duration of at least 1h (e.g. 2160h)")
		}
		retention = d
	}
	securityRetention := config.SecurityEventRetention
	if v := os.Getenv("IAMKIT_SECURITY_EVENT_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < config.MinSecurityEventRetention {
			return nil, errx.Validation("IAMKIT_SECURITY_EVENT_RETENTION must be a duration of at least 24h (e.g. 8760h)")
		}
		securityRetention = d
	}
	auditRetention := config.AuditLogRetention
	if v := os.Getenv("IAMKIT_AUDIT_LOG_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 24*time.Hour {
			return nil, errx.Validation("IAMKIT_AUDIT_LOG_RETENTION must be a duration of at least 24h (e.g. 8760h)")
		}
		auditRetention = d
	}
	attemptRetention := config.SignInAttemptRetention
	if v := os.Getenv("IAMKIT_SIGN_IN_ATTEMPT_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 24*time.Hour {
			return nil, errx.Validation("IAMKIT_SIGN_IN_ATTEMPT_RETENTION must be a duration of at least 24h (e.g. 720h)")
		}
		attemptRetention = d
	}
	waitlistRetention := config.WaitlistRetention
	if v := os.Getenv("IAMKIT_WAITLIST_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 24*time.Hour {
			return nil, errx.Validation("IAMKIT_WAITLIST_RETENTION must be a duration of at least 24h (e.g. 8760h)")
		}
		waitlistRetention = d
	}
	features, unknown, err := feature.ParseDeployment(os.Getenv("IAMKIT_FEATURES"))
	if err != nil {
		return nil, err
	}
	if len(unknown) > 0 {
		slog.Warn("IAMKIT_FEATURES names unknown features (ignored)", "names", unknown)
	}
	limits, err := usage.ParseDeployment(os.Getenv("IAMKIT_LIMITS"))
	if err != nil {
		return nil, err
	}
	proxies, err := trustedProxies(os.Getenv("IAMKIT_TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}
	geoHeader := strings.TrimSpace(os.Getenv("IAMKIT_GEOIP_HEADER"))
	if geoHeader != "" && len(proxies) == 0 {
		// A country header is only believed from a trusted proxy.
		return nil, errx.Validation("IAMKIT_GEOIP_HEADER needs IAMKIT_TRUSTED_PROXIES")
	}
	opts := []Option{WithSealer(sealer), WithMail(mail), WithDefaultLocale(locale), WithOperatorSSO(sso), WithWebAuthnOrigins(list(os.Getenv("IAMKIT_WEBAUTHN_ORIGINS"))), WithEventRetention(retention), WithSecurityEventRetention(securityRetention), WithAuditLogRetention(auditRetention), WithFeatures(features), WithLimits(limits),
		WithSignInAttemptRetention(attemptRetention), WithWaitlistRetention(waitlistRetention), WithGeoIP(strings.TrimSpace(os.Getenv("IAMKIT_GEOIP_DB")), geoHeader)}
	if warning, err := checkReplicas(os.Getenv("IAMKIT_REPLICAS"), os.Getenv("REDIS_URL") != ""); err != nil {
		return nil, err
	} else if warning != "" {
		slog.Warn(warning)
	}
	var redis *cacheredis.Client
	if v := os.Getenv("REDIS_URL"); v != "" {
		if redis, err = cacheredis.Open(context.Background(), v); err != nil {
			return nil, err
		}
		opts = append(opts, WithRedis(redis))
	}
	if mail.WebhookClient != nil {
		opts = append(opts, privateDelivery(mail.WebhookClient)...)
	}
	s := New(db, key, strings.TrimSuffix(issuer, "/"), delivery, opts...)
	if redis != nil {
		s.CloseCache = redis.Close
	}
	s.AllowedOrigins = os.Getenv("CORS_ALLOWED_ORIGINS")
	s.TrustedProxies = proxies
	s.GeoIPHeader = geoHeader
	if v := os.Getenv("RATE_LIMIT_PER_MINUTE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			s.RateLimitPerMinute = n
		}
	}
	s.Console, s.DefaultLocale = console.Assets(), locale
	if v := os.Getenv("IAMKIT_WORKERS"); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			return nil, errx.Validation("IAMKIT_WORKERS must be true or false")
		}
		s.Workers.Disabled = !on
	}
	return s, nil
}

// checkReplicas guards a deployment of several replicas without the shared
// store. Per-IP and per-minute limits, the metadata documents cache, the
// key-set refetch throttle and the fetch budget of Client ID Metadata
// Documents are per process without Redis, so N replicas multiply every
// limit by N. IAMKIT_REPLICAS (the number of replicas the operator runs; the
// Helm chart sets it from replicaCount / the HPA ceiling) makes that a
// start-up error instead of a silent weakening; unset, the server cannot
// know and warns.
func checkReplicas(value string, redis bool) (warning string, err error) {
	if value == "" {
		if redis {
			return "", nil
		}
		return "REDIS_URL is not set: rate limits, usage windows and the client metadata caches and throttles are per process. Running more than one replica multiplies every limit; set REDIS_URL (and IAMKIT_REPLICAS to the replica count) before scaling out", nil
	}
	n, convErr := strconv.Atoi(strings.TrimSpace(value))
	if convErr != nil || n < 1 {
		return "", errx.Validation("IAMKIT_REPLICAS must be a whole number of replicas, 1 or more")
	}
	if n > 1 && !redis {
		return "", errx.Validation("IAMKIT_REPLICAS=" + strconv.Itoa(n) + " needs REDIS_URL: without a shared Redis every replica keeps its own rate limits, caches and throttles")
	}
	return "", nil
}

func GenerateKey() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) }
