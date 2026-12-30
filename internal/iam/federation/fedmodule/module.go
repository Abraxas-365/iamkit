// Package fedmodule assembles federation use cases and HTTP adapter.
package fedmodule

import (
	"context"
	"time"

	"github.com/Abraxas-365/iamkit/internal/cache"
	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/worker"
	"net/http"

	"github.com/Abraxas-365/iamkit/internal/cryptox"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/federation"
	"github.com/Abraxas-365/iamkit/internal/iam/federation/adapters/fedhttp"
	"github.com/Abraxas-365/iamkit/internal/iam/federation/adapters/fedldap"
	"github.com/Abraxas-365/iamkit/internal/iam/federation/adapters/fedoidc"
	"github.com/Abraxas-365/iamkit/internal/iam/federation/adapters/fedpg"
	"github.com/Abraxas-365/iamkit/internal/iam/federation/adapters/fedsaml"
	"github.com/Abraxas-365/iamkit/internal/iam/federation/fedsvc"
	"github.com/Abraxas-365/iamkit/internal/iam/signing"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
	"github.com/gofiber/fiber/v2"
	"github.com/jmoiron/sqlx"
)

type Deps struct {
	DB     *sqlx.DB
	Issuer string
	Cipher federation.Cipher
	// Keys signs SAML requests and decrypts SAML assertions (the
	// environment's active signing key).
	Keys signing.Keyring
	// Transport, when set, replaces the guarded transport for sealed-secret
	// connections (tests with a loopback provider).
	Transport http.RoundTripper
	// LDAPAllowed lists directory hosts (host or host:port) reachable on
	// private networks (IAMKIT_LDAP_ALLOWED_HOSTS); LDAPDial, when set,
	// replaces the dialer for every directory (tests).
	LDAPAllowed []string
	LDAPDial    fedldap.Dialer
	Sessions    federation.Sessions
	// Schemas reads the user schema and Validator checks the profile values
	// identity providers send against it (nil: no profile sync).
	Schemas   federation.Schemas
	Validator user.SchemaValidator
	// Actions runs post_federation / pre_registration hooks (nil: none).
	Actions federation.Actions
	// Quota enforces the users limit on account-creating sign-ins (nil: none).
	Quota federation.Quota
	// Discovery keeps OIDC discovery documents (REDIS_URL; nil: none).
	Discovery cache.Store
	ActorID   func(*fiber.Ctx) string
	// Respond answers a headless login: tokens or the mfa_required body.
	Respond func(*fiber.Ctx, authentication.Result) error
}
type Module struct {
	Commands federation.Commands
	Queries  federation.Queries
	Flows    federation.Flows
	// Logout is SAML single logout (SP side): /slo and end_session.
	Logout federation.LogoutFlows
	HTTP   *fedhttp.Handler
	// Jobs prune pending SAML logouts.
	Jobs []worker.Job
}

func New(deps Deps) Module {
	saml := fedsaml.New(deps.Issuer, deps.Keys, deps.Transport)
	provider := router{
		oidc: fedoidc.Provider{Issuer: deps.Issuer, Cipher: deps.Cipher, Guarded: deps.Transport, Discovery: deps.Discovery},
		saml: saml,
	}
	directory := fedldap.New(deps.Cipher, deps.LDAPAllowed, deps.LDAPDial)
	repository := fedpg.New(deps.DB, deps.Validator)
	service := fedsvc.New(repository, provider, directory, deps.Cipher, cryptox.Generator{}, deps.Sessions, deps.Issuer)
	service.SetLogout(saml, repository)
	if deps.Schemas != nil {
		service.SetSchemas(deps.Schemas)
	}
	if deps.Actions != nil {
		service.SetActions(deps.Actions)
	}
	if deps.Quota != nil {
		service.SetQuota(deps.Quota)
	}
	return Module{Commands: service, Queries: service, Flows: service, Logout: service, HTTP: fedhttp.New(service, service, service, deps.ActorID, deps.Respond), Jobs: []worker.Job{
		{Name: "federation_logout_prune", Interval: time.Hour, Run: func(ctx context.Context) (bool, error) { return false, repository.PruneLogouts(ctx) }},
		{Name: "federation_draft_prune", Interval: time.Hour, Run: func(ctx context.Context) (bool, error) {
			return false, repository.PruneDrafts(ctx, config.SAMLDraftTTL)
		}},
	}}
}
