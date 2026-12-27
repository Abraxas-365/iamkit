package hosted

import (
	"context"
	"time"

	"github.com/Abraxas-365/iamkit/internal/i18n"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/federation"
	"github.com/Abraxas-365/iamkit/internal/iam/invitation"
	"github.com/Abraxas-365/iamkit/internal/iam/mfa"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
)

// Commands manage the branding of the hosted pages: the environment
// default and optional per-client styles.
type Commands interface {
	SaveSettings(ctx context.Context, m Mutation, input Settings) (Settings, error)
	// SaveClientSettings replaces the style of one OAuth client.
	SaveClientSettings(ctx context.Context, m Mutation, client identity.ClientID, input Settings) (Settings, error)
	// DeleteClientSettings returns the client to the environment default.
	DeleteClientSettings(ctx context.Context, m Mutation, client identity.ClientID) error
	// SaveSignIn replaces which sign-in methods a client offers.
	SaveSignIn(ctx context.Context, m Mutation, client identity.ClientID, input SignIn) (SignIn, error)
	// DeleteSignIn returns the client to offering every method.
	DeleteSignIn(ctx context.Context, m Mutation, client identity.ClientID) error
	// SaveOrganizationSettings replaces an organization's branding
	// overrides (nil fields inherit).
	SaveOrganizationSettings(ctx context.Context, m Mutation, organization identity.OrganizationID, input OrganizationSettings) (OrganizationSettings, error)
	// DeleteOrganizationSettings returns the organization to the client or
	// environment branding.
	DeleteOrganizationSettings(ctx context.Context, m Mutation, organization identity.OrganizationID) error
}

type Queries interface {
	Settings(ctx context.Context, environment identity.EnvironmentID) (Settings, error)
	// ClientSettings is the client's own style; not found when it uses the
	// environment default.
	ClientSettings(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (Settings, error)
	ListClientSettings(ctx context.Context, environment identity.EnvironmentID, page query.Pagination) (query.Paginated[Settings], error)
	// Draft validates and normalizes a style without saving it (previews).
	Draft(ctx context.Context, environment identity.EnvironmentID, input Settings) (Settings, error)
	// SignIn is the sign-in methods the client offers (every method when
	// it has no options of its own).
	SignIn(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (SignIn, error)
	// Offers is what the client's pages (zero client: a SAML sign-in)
	// really offer: its sign-in options within the environment's sign-in
	// policy, with sign-up, passkeys, password reset and terms resolved.
	Offers(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (SignIn, error)
	// ListSignIn lists the clients with sign-in options of their own.
	ListSignIn(ctx context.Context, environment identity.EnvironmentID, page query.Pagination) (query.Paginated[SignIn], error)
	// OrganizationSettings is the organization's overrides (Custom false and
	// every field nil when it has none).
	OrganizationSettings(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (OrganizationSettings, error)
	// Branded is the branding a sign-in to client (zero: none, e.g. SAML or
	// emails) in organization (zero: none) shows: the environment default ←
	// the client style ← the organization's overrides.
	Branded(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID, organization identity.OrganizationID) (Settings, error)
	// DraftOrganization validates unsaved organization overrides and lays
	// them over the environment default (previews).
	DraftOrganization(ctx context.Context, environment identity.EnvironmentID, input OrganizationSettings) (Settings, error)
}

// TextQueries read the custom texts of the hosted pages.
type TextQueries interface {
	// Texts is the custom texts of a scope in locale (Messages empty when
	// it has none).
	Texts(ctx context.Context, environment identity.EnvironmentID, scope TextScope, locale string) (Texts, error)
	// ListTexts lists the scopes and languages with custom texts.
	ListTexts(ctx context.Context, environment identity.EnvironmentID, page query.Pagination) (query.Paginated[Texts], error)
	// Wording is the custom texts a page in locale shows for the scope's
	// client and organization (zero: none): environment ← client ←
	// organization.
	Wording(ctx context.Context, environment identity.EnvironmentID, scope TextScope, locale string) (i18n.Texts, error)
	// DraftWording validates unsaved texts and lays them over the wording
	// their scope's pages show in their language (previews).
	DraftWording(ctx context.Context, environment identity.EnvironmentID, input Texts) (i18n.Texts, error)
}

// TextCommands customize the texts of the hosted pages.
type TextCommands interface {
	// SaveTexts replaces the custom texts of input's scope and language.
	SaveTexts(ctx context.Context, m Mutation, input Texts) (Texts, error)
	// DeleteTexts returns a scope's language to the inherited texts.
	DeleteTexts(ctx context.Context, m Mutation, scope TextScope, locale string) error
}

// Flow is the hosted sign-in journey. Every step re-checks the pending
// authorization (ticket, browser binding, active hosted client).
type Flow interface {
	Page(ctx context.Context, r Request, email string) (Page, error)
	// Authorization describes a pending authorization of a client without
	// hosted login to its own sign-in UI; hosted-login tickets are refused.
	// acceptLanguage is the browser's, to pick the language like the
	// hosted pages do.
	Authorization(ctx context.Context, r Request, acceptLanguage string) (Authorization, error)
	// DeviceLookup opens the ticket a custom device approval page signs in
	// on for the typed user code and describes it (the answer's Ticket and
	// the returned browser binding): oauth.ErrDeviceCodeInvalid for a code
	// that is unknown, expired or decided, oauth.ErrDeviceUIHosted (with
	// the hosted page's URL) for a client approved on the hosted page,
	// risk.ErrCaptchaRequired while the environment's CAPTCHA is unsolved.
	DeviceLookup(ctx context.Context, lookup DeviceLookup) (DeviceLookupResult, string, error)
	// DeviceDeny refuses the device authorization of a ticket (under its
	// browser binding) and spends the ticket.
	DeviceDeny(ctx context.Context, r Request) error
	// ConsentPage is the hosted consent page of an authorization waiting
	// for consent (any client: a custom UI that does not ask for consent
	// falls back to it).
	// acceptLanguage is the browser's, to word the permissions in the
	// language the page is shown in.
	ConsentPage(ctx context.Context, r Request, acceptLanguage string) (ConsentPage, error)
	// Identify routes an email (by its domain) or a username (always to
	// the password page).
	Identify(ctx context.Context, r Request, login string) (Route, error)
	// Hinted starts the connection the authorize request named
	// (connection_id) when this client may use it: the Route redirects to
	// its identity provider. A hint that cannot be honoured (unknown,
	// inactive, a password directory, not offered or of another
	// organization than the organization hint) gives the zero Route: the
	// normal sign-in is shown.
	Hinted(ctx context.Context, r Request) (Route, error)
	Password(ctx context.Context, r Request, email, password string) (Result, error)
	SendCode(ctx context.Context, r Request, email string) (identity.ChallengeID, error)
	VerifyCode(ctx context.Context, r Request, challenge identity.ChallengeID, code string) (Result, error)
	SendReset(ctx context.Context, r Request, email string) (identity.ChallengeID, error)
	Reset(ctx context.Context, r Request, challenge identity.ChallengeID, code, password string) error
	// Signup emails a code to confirm the address of a new account, or
	// (the environment's waitlist) adds the address to the waitlist:
	// Status tells which. waitlist is the approval token of the sign-up
	// link ("" without one).
	Signup(ctx context.Context, r Request, email, name, password, waitlist string, acceptTerms bool) (authentication.SignupResult, error)
	// WaitlistEmail is the address an approval token was issued to, to
	// prefill the sign-up page; any refusal is an error.
	WaitlistEmail(ctx context.Context, r Request, waitlist string) (string, error)
	// CompleteSignup creates the account once the code is right and signs
	// it in like any verified login. A new account without access to the
	// application answers ErrSignedUpNoAccess.
	CompleteSignup(ctx context.Context, r Request, signup identity.ChallengeID, code string) (Result, error)
	SSO(ctx context.Context, r Request, connection identity.ConnectionID) (federation.Start, error)
	// Directory signs in with a password the organization's LDAP directory
	// (Route.Method "ldap") checks; it continues like single sign-on.
	Directory(ctx context.Context, r Request, connection identity.ConnectionID, email, password string) (Result, error)
	// Federated continues after a hosted single sign-on callback.
	Federated(ctx context.Context, r Request, verified authentication.Verified) (Result, error)
	Choose(ctx context.Context, r Request, organization identity.OrganizationID) (Result, error)
	// SecondFactor checks a second-factor or recovery code (or the first
	// code of a new factor) for the parked login.
	SecondFactor(ctx context.Context, r Request, proof authentication.Proof) (Result, error)
	// SecurityKey starts the security key prompt of the parked login.
	SecurityKey(ctx context.Context, r Request) (authentication.WebAuthnOptions, error)
	// PasskeyOptions starts a passkey sign-in when the client offers it.
	PasskeyOptions(ctx context.Context, r Request) (authentication.WebAuthnOptions, error)
	// Passkey signs in with the browser's passkey assertion; a passkey is
	// multi-factor already, so no second factor follows.
	Passkey(ctx context.Context, r Request, session string, credential []byte) (Result, error)
	// SendFactorCode emails or texts a code for the parked login's second
	// factor (factor is email or sms); an enrolling login may email one to
	// add its email address as a factor.
	SendFactorCode(ctx context.Context, r Request, factor string) (Result, error)
	// Enrollment returns what the parked login may add: an authenticator
	// (Result.Enroll) and/or its email address (Result.EnrollEmail).
	Enrollment(ctx context.Context, r Request) (Result, error)
	// Continue finishes after the recovery codes were shown.
	Continue(ctx context.Context, r Request) (Result, error)
	// ChangePassword replaces the parked login's expired password.
	ChangePassword(ctx context.Context, r Request, password string) (Result, error)
}

// SecondFactor is the part of the mfa module the hosted pages use. amr are
// the login's method references so far.
type SecondFactor interface {
	Requirement(ctx context.Context, boundary authentication.Context, user identity.UserID, federated bool, amr []string) (authentication.Requirement, error)
	Verify(ctx context.Context, boundary authentication.Context, user identity.UserID, amr []string, proof authentication.Proof, enroll bool) (mfa.Verification, error)
	AssertFor(ctx context.Context, boundary authentication.Context, user identity.UserID, amr []string) (authentication.WebAuthnOptions, error)
	Send(ctx context.Context, boundary authentication.Context, user identity.UserID, amr []string, factor string, enroll bool) (authentication.CodeSent, error)
	Enrolling(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (authentication.Enrollment, error)
	// SendRisk emails the code of a risk challenge to the user's verified
	// address; VerifyRisk checks it (neither enrolls a factor).
	SendRisk(ctx context.Context, boundary authentication.Context, user identity.UserID) (authentication.CodeSent, error)
	VerifyRisk(ctx context.Context, boundary authentication.Context, user identity.UserID, proof authentication.Proof) error
}

// PermissionDescriber words the permissions of a catalog resource for a
// reader who prefers locales (best first): authorization.DescriptionQueries,
// adapted in bootstrap. Only described permissions are returned (D40).
type PermissionDescriber interface {
	DescribeScopes(ctx context.Context, environment identity.EnvironmentID, resource identity.ResourceID, scopes []string, locales ...string) (map[string]oauth.ScopeText, error)
}

// Captcha is the part of the risk module the hosted pages use: what the
// widget needs, verifying an answer, and the pass a solved CAPTCHA leaves
// on the authorization ticket (hash) for the next pages.
type Captcha interface {
	PublicCaptcha(ctx context.Context, environment identity.EnvironmentID, surface string) (risk.PublicCaptcha, error)
	CheckCaptcha(ctx context.Context, check risk.CaptchaCheck) (string, error)
	GrantPass(ctx context.Context, environment identity.EnvironmentID, ticket []byte) error
	// UsePass spends one use of the ticket's pass for a credential post
	// (false: none left, the widget must be solved again).
	UsePass(ctx context.Context, environment identity.EnvironmentID, ticket []byte) (bool, error)
	Passed(ctx context.Context, environment identity.EnvironmentID, ticket []byte) (bool, error)
}

// Risk is risk evaluation for the hosted journey (risk.Evaluator).
type Risk interface {
	Screen(ctx context.Context, signal risk.Signal) error
	Assess(ctx context.Context, signal risk.Signal) risk.Decision
	Record(ctx context.Context, signal risk.Signal, outcome string, decision risk.Decision)
}

// Features reads IAMKit's feature flags (feature.Queries).
type Features interface {
	Enabled(ctx context.Context, environment identity.EnvironmentID, name string) (bool, error)
}

// Passkeys start passkey sign-ins (authentication.PasskeyCommands).
type Passkeys interface {
	BeginPasskey(ctx context.Context, environment identity.EnvironmentID) (authentication.WebAuthnOptions, error)
}

// Devices is the user side of the device authorization grant
// (oauth.Devices): /hosted/device looks up a typed user code, then starts
// the ordinary hosted login on a ticket that approves the device.
type Devices interface {
	DeviceRequest(ctx context.Context, userCode string) (oauth.DeviceRequest, error)
	// StartDevice returns the authorization ticket and its browser binding.
	StartDevice(ctx context.Context, userCode string) (string, string, error)
	DenyDevice(ctx context.Context, userCode string) error
	// The custom approval page's side (device_ui custom).
	oauth.DeviceApprovals
}

// Invitations is the invitation use cases the hosted accept page uses.
type Invitations interface {
	Preview(ctx context.Context, token string) (invitation.Preview, error)
	Accept(ctx context.Context, input invitation.Acceptance) (invitation.Accepted, error)
}

// Secrets hashes authorization tickets for storage.
type Secrets interface {
	Hash(raw string) []byte
}

// Authorizations is the part of the OAuth flows the hosted pages use.
type Authorizations interface {
	Pending(ctx context.Context, ticket, binding string) (oauth.Pending, error)
	// ConsentPrompt is what an authorization waiting for consent asks
	// (oauth.ErrConsentNotPending otherwise).
	ConsentPrompt(ctx context.Context, ticket, binding string) (oauth.ConsentPrompt, error)
}

// Challenges is the part of the authentication commands the hosted pages use.
type Challenges interface {
	InitiateChallenge(ctx context.Context, environment identity.EnvironmentID, email, purpose, locale string) (identity.ChallengeID, error)
	VerifyChallenge(ctx context.Context, boundary authentication.Context, challenge identity.ChallengeID, code, purpose, password string) (authentication.Result, error)
}

// Signups is self-registration (authentication.SignupCommands).
type Signups interface {
	Signup(ctx context.Context, input authentication.Signup) (authentication.SignupResult, error)
	CompleteSignup(ctx context.Context, environment identity.EnvironmentID, signup identity.ChallengeID, code string) (authentication.SignedUp, error)
	WaitlistEmail(ctx context.Context, environment identity.EnvironmentID, token string) (string, error)
}

// Federation is the part of the federation flows the hosted pages use.
type Federation interface {
	Discover(ctx context.Context, environment identity.EnvironmentID, email string) (federation.Discovery, error)
	EnvironmentConnections(ctx context.Context, environment identity.EnvironmentID) ([]federation.ConnectionSummary, error)
	StartHosted(ctx context.Context, target authentication.Target, connection identity.ConnectionID, continuation string, ask federation.Ask) (federation.Start, error)
	// Lookup describes an active connection (not found otherwise).
	Lookup(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID) (federation.Discovery, error)
	DirectoryHosted(ctx context.Context, environment identity.EnvironmentID, connection identity.ConnectionID, email, password string) (authentication.Verified, error)
}

type Repository interface {
	// Settings returns the environment's branding, or defaults.
	Settings(ctx context.Context, environment identity.EnvironmentID) (Settings, error)
	SaveSettings(ctx context.Context, m Mutation, input Settings) (Settings, error)
	// ClientSettings returns a client's own style; not found when it has none.
	ClientSettings(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (Settings, error)
	ListClientSettings(ctx context.Context, environment identity.EnvironmentID, page query.Pagination) (query.Paginated[Settings], error)
	// SaveClientSettings and DeleteClientSettings audit m in the same
	// transaction; an unknown client of the environment is not found.
	SaveClientSettings(ctx context.Context, m Mutation, client identity.ClientID, input Settings) (Settings, error)
	DeleteClientSettings(ctx context.Context, m Mutation, client identity.ClientID) error
	// SignIn returns a client's sign-in options; ok is false when it has
	// none of its own.
	SignIn(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (SignIn, bool, error)
	ListSignIn(ctx context.Context, environment identity.EnvironmentID, page query.Pagination) (query.Paginated[SignIn], error)
	// SaveSignIn and DeleteSignIn audit m in the same transaction; an
	// unknown client of the environment is not found.
	SaveSignIn(ctx context.Context, m Mutation, client identity.ClientID, input SignIn) (SignIn, error)
	DeleteSignIn(ctx context.Context, m Mutation, client identity.ClientID) error
	// OrganizationSettings returns an organization's branding overrides; not
	// found when it has none (or is not in the environment).
	OrganizationSettings(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (OrganizationSettings, error)
	// SaveOrganizationSettings and DeleteOrganizationSettings audit m in the
	// same transaction; an unknown organization of the environment is not
	// found.
	SaveOrganizationSettings(ctx context.Context, m Mutation, organization identity.OrganizationID, input OrganizationSettings) (OrganizationSettings, error)
	DeleteOrganizationSettings(ctx context.Context, m Mutation, organization identity.OrganizationID) error
	// DomainOrganization is the active organization that verified the
	// email domain (zero when none).
	DomainOrganization(ctx context.Context, environment identity.EnvironmentID, domain string) (identity.OrganizationID, error)
	// SaveLogin parks the verified user of an authorization between steps,
	// replacing an earlier one for the ticket (without lowering the attempts
	// the same user already spent).
	SaveLogin(ctx context.Context, ticketHash []byte, environment identity.EnvironmentID, login Login, expires time.Time) error
	// Login returns the unexpired parked login of an authorization.
	Login(ctx context.Context, ticketHash []byte, environment identity.EnvironmentID) (Login, error)
	// Attempt reserves one second-factor try, atomically, while fewer than
	// limit were made, returning the tries used with it; false once they
	// ran out.
	Attempt(ctx context.Context, ticketHash []byte, limit int) (used int, ok bool, err error)
	DeleteLogin(ctx context.Context, ticketHash []byte) error
	// Texts returns a scope's custom texts in locale; not found when it
	// has none.
	Texts(ctx context.Context, environment identity.EnvironmentID, scope TextScope, locale string) (Texts, error)
	ListTexts(ctx context.Context, environment identity.EnvironmentID, page query.Pagination) (query.Paginated[Texts], error)
	// ScopeTexts returns the custom texts in locale of every scope listed
	// (zero client/organization skipped), in no particular order.
	ScopeTexts(ctx context.Context, environment identity.EnvironmentID, scope TextScope, locale string) ([]Texts, error)
	// SaveTexts and DeleteTexts audit m in the same transaction; an
	// unknown client or organization of the environment is not found.
	SaveTexts(ctx context.Context, m Mutation, input Texts) (Texts, error)
	DeleteTexts(ctx context.Context, m Mutation, scope TextScope, locale string) error
	// Owner is not found unless the scope's client or organization (when
	// set) belongs to the environment.
	Owner(ctx context.Context, environment identity.EnvironmentID, scope TextScope) error
}
