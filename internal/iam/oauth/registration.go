package oauth

import (
	"encoding/json"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// ClientFilter narrows the client list; zero fields match everything.
type ClientFilter struct {
	Application identity.ApplicationID
}

type ClientView struct {
	ID              identity.ClientID      `json:"id"`
	Application     identity.ApplicationID `json:"application_id"`
	ApplicationName string                 `json:"application_name"`
	Resource        identity.ResourceID    `json:"resource_id"`
	ResourceName    string                 `json:"resource_name"`
	Redirects       []string               `json:"redirect_uris"`
	// PostLogoutRedirects are the registered post_logout_redirect_uri values.
	PostLogoutRedirects []string `json:"post_logout_redirect_uris"`
	Public              bool     `json:"public"`
	HostedLogin         bool     `json:"hosted_login"`
	Active              bool     `json:"active"`
	AccessTokenFormat   string   `json:"access_token_format"`
	// BackchannelLogoutURI receives logout tokens (empty: none).
	BackchannelLogoutURI             string `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required"`
	// InitiateLoginURI is the client's sign-in endpoint for third-party
	// initiated logins (IdP-initiated SAML): IAMKit redirects there with
	// iss, connection_id and organization_id (empty: none).
	InitiateLoginURI string `json:"initiate_login_uri"`
	// DeviceUI is where users approve the client's device authorizations:
	// hosted (IAMKit's /hosted/device) or custom (DeviceVerificationURI).
	DeviceUI              string `json:"device_ui"`
	DeviceVerificationURI string `json:"device_verification_uri"`
	// GrantTypes are the grants the client may use at the token endpoint.
	GrantTypes []string `json:"grant_types"`
	// AllowedOrigins may call the browser-facing endpoints with CORS
	// (custom sign-in UIs, single-page applications).
	AllowedOrigins []string `json:"allowed_origins"`
	// System names a client IAMKit registers itself ("org_admin": the
	// hosted organization admin portal); operators cannot change those.
	System string `json:"system,omitempty"`
	// ConsentPolicy is ConsentRequired (users consent to what the client
	// asks at a protected resource) or ConsentSkip (first-party); always
	// required for a client made from a preset template (Preset).
	ConsentPolicy string `json:"consent_policy"`
	Preset        string `json:"preset,omitempty"`
	// Warnings are accepted settings to review (http loopback redirects).
	Warnings []ClientWarning `json:"warnings"`
	identity.ClientAuth
}

// Warned fills Warnings from the redirect URIs.
func (v ClientView) Warned() ClientView {
	v.Warnings = Warnings(v.Redirects, v.PostLogoutRedirects)
	return v
}

type Registration struct {
	Application identity.ApplicationID `json:"application_id"`
	Resource    identity.ResourceID    `json:"resource_id"`
	Redirects   []string               `json:"redirect_uris"`
	// PostLogoutRedirects are optional; an empty list allows no redirect
	// after /oauth/end_session (IAMKit shows a signed-out page).
	PostLogoutRedirects []string `json:"post_logout_redirect_uris"`
	Public              bool     `json:"public"`
	HostedLogin         bool     `json:"hosted_login"`
	// AccessTokenFormat is jwt (default) or opaque.
	AccessTokenFormat string `json:"access_token_format"`
	// BackchannelLogoutURI, when set, receives a logout token whenever a
	// session this client was authorized for ends.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required"`
	// InitiateLoginURI is the sign-in endpoint IdP-initiated SAML logins
	// are sent to (https, or http on loopback; empty: none).
	InitiateLoginURI string `json:"initiate_login_uri"`
	// DeviceUI is hosted (default) or custom: the client's own device
	// approval page, DeviceVerificationURI (required then). The device
	// grant needs hosted_login or device_ui custom.
	DeviceUI              string `json:"device_ui"`
	DeviceVerificationURI string `json:"device_verification_uri"`
	// GrantTypes default to authorization_code and refresh_token; the
	// device grant needs hosted_login or device_ui custom. A client without authorization_code
	// needs no redirect URIs.
	GrantTypes []string `json:"grant_types"`
	// AllowedOrigins are browser origins (scheme://host[:port]) allowed to
	// call /identity/v1 and the browser-facing /oauth endpoints with CORS.
	AllowedOrigins []string `json:"allowed_origins"`
	// ConsentPolicy defaults to ConsentSkip: an operator-registered client
	// is first-party unless it asks its users (ConsentRequired).
	ConsentPolicy string `json:"consent_policy"`
	// Preset and LoopbackAnyPort mark a client made from a template preset
	// (never read from a request body).
	Preset          string `json:"-"`
	LoopbackAnyPort bool   `json:"-"`
	// ClientAuth defaults to none (public) or client_secret_basic.
	identity.ClientAuth
}

// ClientUpdate changes the settings of an existing client; nil fields
// stay unchanged.
type ClientUpdate struct {
	HostedLogin         *bool     `json:"hosted_login"`
	Redirects           *[]string `json:"redirect_uris"`
	PostLogoutRedirects *[]string `json:"post_logout_redirect_uris"`
	AccessTokenFormat   *string   `json:"access_token_format"`
	// BackchannelLogoutURI "" turns back-channel logout off.
	BackchannelLogoutURI             *string `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired *bool   `json:"backchannel_logout_session_required"`
	// InitiateLoginURI "" turns third-party initiated login off.
	InitiateLoginURI *string `json:"initiate_login_uri"`
	// DeviceUI switches between IAMKit's device approval page (hosted) and
	// the client's own (custom, which needs a DeviceVerificationURI saved
	// or given); DeviceVerificationURI "" clears the saved URI.
	DeviceUI              *string `json:"device_ui"`
	DeviceVerificationURI *string `json:"device_verification_uri"`
	// GrantTypes replaces the client's grants (checked with its hosted
	// login setting and redirect URIs by the service).
	GrantTypes *[]string `json:"grant_types"`
	// AllowedOrigins replaces the client's allowed origins.
	AllowedOrigins *[]string `json:"allowed_origins"`
	// ConsentPolicy changes whether users consent (never skip for a client
	// made from a preset template).
	ConsentPolicy *string `json:"consent_policy"`
	// Client authentication: a changed method replaces the keys (jwks and
	// jwks_uri are cleared unless given).
	AuthMethod *string          `json:"token_endpoint_auth_method"`
	SigningAlg *string          `json:"token_endpoint_auth_signing_alg"`
	JWKS       *json.RawMessage `json:"jwks"`
	JWKSURI    *string          `json:"jwks_uri"`
}

// Authentication reports whether the update touches client authentication.
func (u ClientUpdate) Authentication() bool {
	return u.AuthMethod != nil || u.SigningAlg != nil || u.JWKS != nil || u.JWKSURI != nil
}

// Apply merges the authentication fields onto current.
func (u ClientUpdate) Apply(current identity.ClientAuth) identity.ClientAuth {
	next := current
	if u.AuthMethod != nil && *u.AuthMethod != current.Method {
		next.Method, next.JWKS, next.JWKSURI = *u.AuthMethod, nil, ""
	}
	if u.SigningAlg != nil {
		next.SigningAlg = *u.SigningAlg
	}
	if u.JWKS != nil {
		next.JWKS = *u.JWKS
		if string(next.JWKS) == "null" {
			next.JWKS = nil
		}
		if u.JWKSURI == nil {
			next.JWKSURI = ""
		}
	}
	if u.JWKSURI != nil {
		next.JWKSURI = *u.JWKSURI
		if u.JWKS == nil && next.JWKSURI != "" {
			next.JWKS = nil
		}
	}
	return next
}

func (u ClientUpdate) Validate() error {
	if u.HostedLogin == nil && u.Redirects == nil && u.PostLogoutRedirects == nil && u.AccessTokenFormat == nil && u.BackchannelLogoutURI == nil && u.BackchannelLogoutSessionRequired == nil && u.InitiateLoginURI == nil && u.DeviceUI == nil && u.DeviceVerificationURI == nil && u.GrantTypes == nil && u.AllowedOrigins == nil && u.ConsentPolicy == nil && !u.Authentication() {
		return errx.Validation("hosted_login, redirect_uris, post_logout_redirect_uris, access_token_format, backchannel_logout_uri, initiate_login_uri, device_ui, device_verification_uri, grant_types, allowed_origins, consent_policy or token_endpoint_auth_method is required")
	}
	if u.ConsentPolicy != nil {
		if err := ValidateConsentPolicy(*u.ConsentPolicy); err != nil {
			return err
		}
	}
	if u.BackchannelLogoutURI != nil {
		if err := ValidateBackchannelURI(*u.BackchannelLogoutURI); err != nil {
			return err
		}
	}
	if u.InitiateLoginURI != nil {
		if err := ValidateInitiateLoginURI(*u.InitiateLoginURI); err != nil {
			return err
		}
	}
	if u.DeviceUI != nil {
		if err := ValidateDeviceUI(*u.DeviceUI); err != nil {
			return err
		}
	}
	if u.DeviceVerificationURI != nil {
		if err := ValidateDeviceVerificationURI(*u.DeviceVerificationURI); err != nil {
			return err
		}
	}
	if u.AccessTokenFormat != nil {
		if err := ValidateTokenFormat(*u.AccessTokenFormat); err != nil {
			return err
		}
	}
	if u.AllowedOrigins != nil {
		if _, err := Origins(*u.AllowedOrigins); err != nil {
			return err
		}
	}
	return nil
}

// Grants are the registration's grant types, the defaults when none.
func (r Registration) Grants() []string {
	if len(r.GrantTypes) == 0 {
		return DefaultGrantTypes
	}
	return r.GrantTypes
}

// ValidateClientShape checks the settings that depend on each other: the
// grant types against hosted login and the device approval page (the
// device grant needs one of them), and redirect URIs for the
// authorization code grant.
func ValidateClientShape(grants []string, hostedLogin bool, deviceUI string, redirects []string) error {
	if err := ValidateGrantTypes(grants, hostedLogin || deviceUI == DeviceUICustom); err != nil {
		return err
	}
	for _, g := range grants {
		if g == GrantAuthorizationCode && len(redirects) == 0 {
			return errx.Validation("at least one redirect URI is required")
		}
	}
	return nil
}

func (r Registration) Validate() error {
	if r.Application.IsZero() {
		return errx.Validation("application_id must be a valid UUID")
	}
	if r.Resource.IsZero() {
		return errx.Validation("resource_id must be a valid UUID")
	}
	if r.GrantTypes != nil && len(r.GrantTypes) == 0 {
		return errx.Validation("grant_types must not be empty")
	}
	if err := ValidateClientShape(r.Grants(), r.HostedLogin, r.DeviceUI, r.Redirects); err != nil {
		return err
	}
	if err := ValidateExchangeClient(r.Grants(), r.Public); err != nil {
		return err
	}
	if r.AccessTokenFormat != "" {
		if err := ValidateTokenFormat(r.AccessTokenFormat); err != nil {
			return err
		}
	}
	if err := ValidateBackchannelURI(r.BackchannelLogoutURI); err != nil {
		return err
	}
	if err := ValidateInitiateLoginURI(r.InitiateLoginURI); err != nil {
		return err
	}
	if err := ValidateDeviceSettings(r.DeviceUI, r.DeviceVerificationURI); err != nil {
		return err
	}
	if _, err := Origins(r.AllowedOrigins); err != nil {
		return err
	}
	if r.ConsentPolicy != "" {
		if err := CheckConsentPolicy(r.ConsentPolicy, SourceRegistered, r.Preset); err != nil {
			return err
		}
	}
	return r.ClientAuth.WithDefaults(r.Public).Validate(r.Public)
}

type Mutation struct {
	Environment identity.EnvironmentID
	Actor       string
	Action      string
	Target      string
}
type Ticket struct {
	// Client is the client's row; zero for the ticket of an external client
	// not persisted yet (anonymous authorizations of clients IT has not
	// approved write no row): External names it then, at Protected.
	Client    identity.ClientID            `db:"client_id"`
	External  *string                      `db:"external_id"`
	Protected identity.ProtectedResourceID `db:"protected_resource_id"`
	Binding   []byte                       `db:"binding_hash"`
	Form      string                       `db:"request_form"`
	Requested time.Time                    `db:"requested_at"`
	// Device is the hash of the device code a device ticket approves (nil
	// for authorize requests).
	Device []byte `db:"device_hash"`
	// ConsentSession and ConsentScopes are set while the authorization
	// waits for the user's consent (D30): the signed-in session it will be
	// issued for and the scopes the user is asked about.
	ConsentSession *identity.SessionID `db:"consent_session_id"`
	ConsentScopes  []string            `db:"-"`
	// ConsentHosted: the hosted pages signed ConsentSession in for this
	// authorization (rejecting ends it).
	ConsentHosted bool `db:"consent_session_hosted"`
}

// AwaitingConsent reports whether the authorization waits for consent.
func (t Ticket) AwaitingConsent() bool { return t.ConsentSession != nil && len(t.ConsentScopes) > 0 }

// Pending is an unfinished authorization: its active client and the
// original authorize request form.
type Pending struct {
	Client *Client
	Form   string
	// Ticket is the row read (without a lock): Complete spends it.
	Ticket Ticket
}

// AdmissionState is the admission of an external client's row as a
// transaction reads it (Authorization.Admission).
type AdmissionState struct {
	Admission string
	Expires   *time.Time
	// Disabled: the protected resource no longer takes clients of the
	// row's source (allow_client_metadata or allow_dynamic_registration
	// off).
	Disabled bool
}

// Admitted reports whether the state lets the client finish an
// authorization at now (Client.Admitted; the source only has to be
// external).
func (a AdmissionState) Admitted(now time.Time) bool {
	return Client{Source: SourceCIMD, Admission: a.Admission, AdmissionExpiresAt: a.Expires, Disabled: a.Disabled}.Admitted(now)
}

// Login is the session a hosted login completes an authorization with.
type Login struct {
	User         identity.UserID
	Organization identity.OrganizationID
	Session      identity.SessionID
	Permissions  []string
}

// SessionInfo is what tokens take from the end-user session: its lifetime,
// when it was authenticated and how (amr claim).
type SessionInfo struct {
	Expires       time.Time
	Authenticated time.Time
	// Started is when the session was created (a resource grant's lifetime
	// counts from it).
	Started time.Time
	AMR     []string
	// User and Organization own the session.
	User         identity.UserID
	Organization identity.OrganizationID
}
