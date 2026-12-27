package hosted

import (
	"time"

	"github.com/Abraxas-365/iamkit/internal/i18n"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/federation"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// Authorization describes a pending OAuth authorization to a custom
// sign-in UI (GET /identity/v1/authorize/:ticket): what hosted pages would
// render for it. Branding follows the same layering as the hosted pages;
// Methods are the client's options within the environment's sign-in
// policy (organizations narrow further when chosen).
type Authorization struct {
	Client      identity.ClientID      `json:"client_id"`
	Environment identity.EnvironmentID `json:"environment_id"`
	Application identity.ApplicationID `json:"application_id"`
	Resource    identity.ResourceID    `json:"resource_id"`
	Audience    string                 `json:"audience"`
	Scopes      []string               `json:"scopes"`
	// Organization is the authorize request's organization hint
	// (organization_id or the urn:iamkit:org:id: scope): the sign-in must
	// complete in it.
	Organization *identity.OrganizationID `json:"organization_id,omitempty"`
	// Connection is the authorize request's connection_id hint when this
	// client may sign in with it (an active, offered connection): start it
	// with the federation flow instead of asking for an identifier.
	Connection *identity.ConnectionID `json:"connection_id,omitempty"`
	// LoginHint is the request's login_hint, to prefill the identifier.
	LoginHint string `json:"login_hint,omitempty"`
	// Locale is the language to show: the request's ui_locales, the
	// branding's language, else the browser's, within Languages.
	Locale string `json:"locale"`
	// Languages are the enabled languages (every available one when the
	// environment lists none).
	Languages []string `json:"languages"`
	Branding  Branding `json:"branding"`
	Methods   Methods  `json:"methods"`
	// Connections are the environment connections offered as buttons.
	Connections []federation.ConnectionSummary `json:"connections"`
	// Texts are the custom sign-in texts for Locale (hosted.* keys; the
	// catalog's words otherwise).
	Texts i18n.Texts `json:"texts"`
	// Captcha is the CAPTCHA the headless sign-in steps need (render the
	// provider's widget with SiteKey and send its answer as captcha_token);
	// absent when the environment has none for custom UIs.
	Captcha *CaptchaInfo `json:"captcha,omitempty"`
	// ConsentRequired: the user signed in and the authorization waits for
	// their consent (Consent says to what). Where consent_ui is custom the
	// UI posts the decision to /identity/v1/authorize/:ticket/consent;
	// otherwise it sends the browser to IAMKit's consent page.
	ConsentRequired bool         `json:"consent_required"`
	Consent         *ConsentInfo `json:"consent,omitempty"`
	// Device is set when the ticket approves a device authorization (RFC
	// 8628) for a client with device_ui custom: the page shows what the
	// code asks, signs the user in and completes the ticket at
	// POST /oauth/authorize/complete, or denies it at
	// POST /identity/v1/device/deny.
	Device *DeviceInfo `json:"device,omitempty"`
}

// DeviceInfo is what a custom device approval page shows about the device
// authorization a ticket approves. The device code never appears here.
type DeviceInfo struct {
	// UserCode is the code the user typed, formatted for display.
	UserCode string `json:"user_code"`
	// Application is the application's name; Client the client's identity
	// as a consent page shows it (logo, verified name).
	Application string                `json:"application_name"`
	Client      oauth.ConnectedClient `json:"client"`
	// Scopes are the scopes the device asked for (the OpenID ones), named
	// as consent pages name them.
	Scopes    []oauth.ScopeInfo `json:"scopes"`
	ExpiresAt time.Time         `json:"expires_at"`
	ExpiresIn int               `json:"expires_in"`
}

// DeviceLookupResult is the answer of POST /identity/v1/device/lookup: a
// ticket (under the browser binding cookie set with the answer) and the
// authorization to sign in to, like GET /identity/v1/authorize/:ticket.
type DeviceLookupResult struct {
	Ticket string `json:"authorization_ticket"`
	Authorization
}

// DeviceLookup is a custom approval page's lookup of a typed user code.
type DeviceLookup struct {
	UserCode string
	// CaptchaToken answers the environment's CAPTCHA for custom UIs, asked
	// once the code names a live device authorization.
	CaptchaToken   string
	AcceptLanguage string
}

// ConsentInfo is what a consent page asks (oauth.ConsentPrompt, without
// what only the server needs).
type ConsentInfo struct {
	Client       oauth.ConnectedClient        `json:"client"`
	Protected    identity.ProtectedResourceID `json:"protected_resource_id"`
	Resource     string                       `json:"resource"`
	ResourceName string                       `json:"resource_name"`
	Organization identity.OrganizationID      `json:"organization_id"`
	// Scopes are the scopes to agree to that the user holds; UnheldScopes
	// the others to agree to, which the user does not hold yet (granted
	// only once they do: show them apart, collapsed); AgreedScopes the
	// asked scopes already agreed to.
	// Each is worded with the resource's permission descriptions in the
	// reader's language (D40): display_name is the scope's name when
	// nothing describes it.
	Scopes       []oauth.ScopeInfo `json:"scopes"`
	UnheldScopes []oauth.ScopeInfo `json:"unheld_scopes"`
	AgreedScopes []oauth.ScopeInfo `json:"agreed_scopes"`
	// UI is the environment's consent_ui: "custom" lets this UI decide;
	// "hosted" means IAMKit's consent page (HostedURL) decides.
	UI        string `json:"ui"`
	HostedURL string `json:"hosted_url"`
}

// NewConsentInfo describes prompt; hostedURL is IAMKit's consent page for
// the ticket and words the descriptions of its permission scopes by name
// (nil: none described).
func NewConsentInfo(prompt oauth.ConsentPrompt, hostedURL string, words map[string]oauth.ScopeText) *ConsentInfo {
	return &ConsentInfo{Client: prompt.Client, Protected: prompt.Protected, Resource: prompt.Resource, ResourceName: prompt.ResourceName, Organization: prompt.Organization,
		Scopes: oauth.NewScopeInfos(prompt.Pending, words), UnheldScopes: oauth.NewScopeInfos(prompt.Unheld, words), AgreedScopes: oauth.NewScopeInfos(prompt.Agreed, words), UI: prompt.UI, HostedURL: hostedURL}
}

// ConsentPage is what IAMKit's consent page renders: the prompt, branded
// like the sign-in pages (environment ← client ← the organization the user
// signed in to) in Language, with the custom texts of Texts.
type ConsentPage struct {
	Prompt   oauth.ConsentPrompt
	Settings Settings
	Language string
	// Words are the permission descriptions of the prompt's scopes in
	// Language, by scope name (D40).
	Words map[string]oauth.ScopeText
	Texts TextScope
	// Account is who consents (a failed read leaves it empty).
	Account authentication.Profile
}

// CaptchaInfo is the widget a custom sign-in UI renders.
type CaptchaInfo struct {
	Provider string `json:"provider"`
	SiteKey  string `json:"site_key"`
}

// Branding is the look of a sign-in for a custom UI.
type Branding struct {
	DisplayName string `json:"display_name"`
	LogoURL     string `json:"logo_url"`
	AccentColor string `json:"accent_color"`
	Theme       Theme  `json:"theme"`
	Legal       Legal  `json:"legal"`
}

// Methods are the sign-in methods offered.
type Methods struct {
	Password        bool `json:"password"`
	EmailCode       bool `json:"email_code"`
	OrganizationSSO bool `json:"organization_sso"`
	Passkey         bool `json:"passkey"`
	Signup          bool `json:"signup"`
	PasswordReset   bool `json:"password_reset"`
	// Terms asks sign-up to accept the terms (Branding.Legal.TermsURL).
	Terms bool `json:"terms"`
}

// MethodsOf are the methods options offer.
func MethodsOf(options SignIn) Methods {
	return Methods{Password: options.Password, EmailCode: options.EmailCode, OrganizationSSO: options.OrganizationSSO,
		Passkey: options.Passkey, Signup: options.Signup, PasswordReset: options.PasswordReset, Terms: options.Terms}
}

// BrandingOf is the custom-UI view of settings.
func BrandingOf(settings Settings) Branding {
	out := Branding{DisplayName: settings.DisplayName, LogoURL: settings.LogoURL, AccentColor: settings.AccentColor, Theme: settings.Theme}
	if settings.Legal != nil {
		out.Legal = *settings.Legal
	}
	return out
}
