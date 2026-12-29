// Package hostedsvc implements the hosted sign-in journey and its branding.
package hostedsvc

import (
	"context"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/i18n"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/federation"
	"github.com/Abraxas-365/iamkit/internal/iam/hosted"
	"github.com/Abraxas-365/iamkit/internal/iam/mfa"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
)

type Service struct {
	repository     hosted.Repository
	secrets        hosted.Secrets
	authorizations hosted.Authorizations
	authenticator  authentication.Authenticator
	challenges     hosted.Challenges
	federation     hosted.Federation
	second         hosted.SecondFactor
	signIns        authentication.SignInPolicyQueries
	signups        hosted.Signups
	passkeys       hosted.Passkeys
	features       hosted.Features
	captcha        hosted.Captcha
	describer      hosted.PermissionDescriber
	devices        oauth.DeviceApprovals
	risk           hosted.Risk
	// issuer is IAMKit's public URL (the hosted consent page's base).
	issuer string
	// locale is the deployment's default language ("" = English).
	locale string
	now    func() time.Time
}

// New builds the hosted flow; second may be nil (no multi-factor step).
func New(repository hosted.Repository, secrets hosted.Secrets, authorizations hosted.Authorizations, authenticator authentication.Authenticator, challenges hosted.Challenges, federation hosted.Federation, second hosted.SecondFactor) *Service {
	return &Service{repository: repository, secrets: secrets, authorizations: authorizations, authenticator: authenticator, challenges: challenges, federation: federation, second: second, now: time.Now}
}

// SetIssuer sets IAMKit's public URL, the base of the hosted consent page
// custom UIs are sent to.
func (s *Service) SetIssuer(issuer string) { s.issuer = issuer }

// SetLocale sets the deployment's default language, used when neither the
// configuration nor the browser names an enabled one.
func (s *Service) SetLocale(code string) { s.locale = code }

// SetSignInPolicies narrows the pages to the environment's sign-in policy
// (without it every method the client offers is shown).
func (s *Service) SetSignInPolicies(p authentication.SignInPolicyQueries) { s.signIns = p }

// SetPasskeys offers passkey sign-in (without it the pages never do).
func (s *Service) SetPasskeys(passkeys hosted.Passkeys) { s.passkeys = passkeys }

// SetSignups offers self-registration (without it the pages never do).
func (s *Service) SetSignups(signups hosted.Signups) { s.signups = signups }

// SetFeatures reads feature flags (without it every flag is on: all
// languages are offered).
func (s *Service) SetFeatures(features hosted.Features) { s.features = features }

// SetCaptcha lets Authorization tell custom sign-in UIs which CAPTCHA the
// headless steps need (without it none is announced).
func (s *Service) SetCaptcha(captcha hosted.Captcha) { s.captcha = captcha }

// SetDescriber words consent scopes with permission descriptions (without
// it the pages show the permission names).
func (s *Service) SetDescriber(d hosted.PermissionDescriber) { s.describer = d }

// SetDevices serves custom device approval pages (without it the lookup
// refuses: no client of the server approves devices on its own page).
func (s *Service) SetDevices(d oauth.DeviceApprovals) { s.devices = d }

// words describes the permission scopes of an authorization of resource for
// a reader preferring locales. A failure only logs: the page then shows the
// names.
func (s *Service) words(ctx context.Context, environment identity.EnvironmentID, resource identity.ResourceID, locales []string, scopes ...[]string) map[string]oauth.ScopeText {
	if s.describer == nil || resource.IsZero() {
		return nil
	}
	var names []string
	for _, group := range scopes {
		for _, n := range group {
			if !slices.Contains(oauth.ConsentableOIDCScopes, n) && !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	out, err := s.describer.DescribeScopes(ctx, environment, resource, names, locales...)
	if err != nil {
		slog.WarnContext(ctx, "permission descriptions unavailable; the page shows permission names", "err", err)
		return nil
	}
	return out
}

// SetRisk applies risk evaluation (restrictions, detections, the attempt
// log, challenges) to the pages (without it none of it runs).
func (s *Service) SetRisk(r hosted.Risk) { s.risk = r }

// options are the client's sign-in options within the environment's
// sign-in policy: what its pages offer. A SAML sign-in has no OAuth client
// (zero ID) and offers every method the policy allows.
func (s *Service) options(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (hosted.SignIn, error) {
	options := hosted.DefaultSignIn(environment, client)
	var err error
	if !client.IsZero() {
		saved, ok, err := s.repository.SignIn(ctx, environment, client)
		if err != nil {
			return options, err
		}
		if ok {
			options = saved
		}
	}
	policy := authentication.DefaultSignInPolicy()
	if s.signIns != nil {
		if policy, err = s.signIns.SignInPolicy(ctx, environment); err != nil {
			return options, err
		}
	}
	options = options.Within(policy)
	options.Signup = options.Signup && s.signups != nil
	options.Passkey = options.Passkey && s.passkeys != nil
	return options, nil
}

// Offers is what the client's pages offer (previews show the same).
func (s *Service) Offers(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (hosted.SignIn, error) {
	if environment.IsZero() {
		return hosted.SignIn{}, errx.Validation("environment_id is required")
	}
	return s.options(ctx, environment, client)
}

var (
	_ hosted.Flow     = (*Service)(nil)
	_ hosted.Commands = (*Service)(nil)
	_ hosted.Queries  = (*Service)(nil)
)

// pending checks the authorization and that its client uses hosted login.
func (s *Service) pending(ctx context.Context, r hosted.Request) (authentication.Target, error) {
	client, err := s.client(ctx, r)
	if err != nil {
		return authentication.Target{}, err
	}
	return authentication.Target{Environment: client.Environment, Application: client.Application, Resource: client.Resource}, nil
}

func (s *Service) client(ctx context.Context, r hosted.Request) (*oauth.Client, error) {
	p, err := s.pendingHosted(ctx, r)
	return p.Client, err
}

// pendingHosted is the pending authorization of a hosted login client.
func (s *Service) pendingHosted(ctx context.Context, r hosted.Request) (oauth.Pending, error) {
	p, err := s.authorizations.Pending(ctx, r.Ticket, r.Binding)
	if err != nil {
		return oauth.Pending{}, err
	}
	if !p.Client.HostedLogin {
		return oauth.Pending{}, errx.Forbidden("client does not use hosted login")
	}
	// A device a client's own page approves is not signed in on the hosted
	// pages: its ticket is the custom page's.
	if p.Ticket.Device != nil && p.Client.CustomDeviceUI() {
		return oauth.Pending{}, errx.Forbidden("this device is approved on the client's own page")
	}
	return p, nil
}

// uiLocales is the ui_locales parameter of the authorization request, the
// languages the application asked for ("" when none).
func uiLocales(p oauth.Pending) string {
	form, err := url.ParseQuery(p.Form)
	if err != nil {
		return ""
	}
	return form.Get("ui_locales")
}

// Page brands the journey: the environment default ← the client's own
// style ← the organization's overrides, when the organization is known
// (the authorization's hint, the parked login's choice, or the verified
// domain of email, the address typed so far).
func (s *Service) Page(ctx context.Context, r hosted.Request, email string) (hosted.Page, error) {
	p, err := s.pendingHosted(ctx, r)
	if err != nil {
		return hosted.Page{}, err
	}
	client := p.Client
	organization, err := s.brandOrganization(ctx, r, client.Environment, oauth.FormOrganization(p.Form), email)
	if err != nil {
		return hosted.Page{}, err
	}
	settings, err := s.Branded(ctx, client.Environment, client.ID, organization)
	if err != nil {
		return hosted.Page{}, err
	}
	options, err := s.options(ctx, client.Environment, client.ID)
	if err != nil {
		return hosted.Page{}, err
	}
	connections, err := s.federation.EnvironmentConnections(ctx, client.Environment)
	if err != nil {
		return hosted.Page{}, err
	}
	return hosted.Page{Environment: client.Environment, Settings: settings, SignIn: options, Connections: options.Offered(connections), Language: settings.Preferred(uiLocales(p)), Texts: hosted.TextScope{Client: client.ID, Organization: organization}}, nil
}

// Authorization describes a pending authorization to the client's own
// sign-in UI like Page does to the hosted pages: the same branding,
// options, connections and custom texts.
func (s *Service) Authorization(ctx context.Context, r hosted.Request, acceptLanguage string) (hosted.Authorization, error) {
	p, err := s.authorizations.Pending(ctx, r.Ticket, r.Binding)
	if err != nil {
		return hosted.Authorization{}, err
	}
	client := p.Client
	// The ticket of a device a client's own page approves is described
	// whether or not the client also has hosted login.
	var device *oauth.DeviceRequest
	if p.Ticket.Device != nil && client.CustomDeviceUI() && s.devices != nil {
		request, err := s.devices.TicketDevice(ctx, r.Ticket, r.Binding)
		if err != nil {
			return hosted.Authorization{}, err
		}
		device = &request
	}
	if (client.HostedLogin && device == nil) || client.ID.IsZero() {
		return hosted.Authorization{}, errx.Forbidden("client uses hosted login")
	}
	return s.describe(ctx, r, p, device, acceptLanguage)
}

// describe is the sign-in description of a pending authorization (or, with
// device, of the device authorization its ticket approves).
func (s *Service) describe(ctx context.Context, r hosted.Request, p oauth.Pending, device *oauth.DeviceRequest, acceptLanguage string) (hosted.Authorization, error) {
	client := p.Client
	form, _ := url.ParseQuery(p.Form)
	hint := oauth.FormOrganization(p.Form)
	settings, err := s.Branded(ctx, client.Environment, client.ID, hint)
	if err != nil {
		return hosted.Authorization{}, err
	}
	options, err := s.options(ctx, client.Environment, client.ID)
	if err != nil {
		return hosted.Authorization{}, err
	}
	connections, err := s.federation.EnvironmentConnections(ctx, client.Environment)
	if err != nil {
		return hosted.Authorization{}, err
	}
	languages := settings.Languages
	if len(languages) == 0 {
		languages = i18n.Codes()
	}
	out := hosted.Authorization{Client: client.ID, Environment: client.Environment, Application: client.Application, Resource: client.Resource,
		Audience: client.Audience, Scopes: strings.Fields(form.Get("scope")), LoginHint: form.Get("login_hint"),
		Locale: settings.Negotiate(settings.Preferred(form.Get("ui_locales")), acceptLanguage, s.locale), Languages: languages, Branding: hosted.BrandingOf(settings),
		Methods: hosted.MethodsOf(options), Connections: options.Offered(connections), Texts: i18n.Texts{}}
	if device != nil {
		out.Scopes = device.Scopes
		words := s.words(ctx, client.Environment, client.Resource, []string{acceptLanguage}, device.Scopes)
		out.Device = &hosted.DeviceInfo{Application: device.Application, Client: device.Shown, Scopes: oauth.NewScopeInfos(device.Scopes, words),
			ExpiresAt: device.Expires, ExpiresIn: max(0, int(device.Expires.Sub(s.now())/time.Second))}
	}
	if out.Scopes == nil {
		out.Scopes = []string{}
	}
	if !hint.IsZero() {
		out.Organization = &hint
	}
	if id := s.hintedConnection(ctx, p, options); !id.IsZero() {
		out.Connection = &id
	}
	texts, err := s.Wording(ctx, client.Environment, hosted.TextScope{Client: client.ID, Organization: hint}, out.Locale)
	if err != nil {
		return hosted.Authorization{}, err
	}
	if texts != nil {
		out.Texts = texts
	}
	if s.captcha != nil {
		if pub, err := s.captcha.PublicCaptcha(ctx, client.Environment, risk.SurfaceHeadless); err == nil && pub.Enabled {
			out.Captcha = &hosted.CaptchaInfo{Provider: pub.Provider, SiteKey: pub.SiteKey}
		}
	}
	if p.Ticket.AwaitingConsent() {
		prompt, err := s.authorizations.ConsentPrompt(ctx, r.Ticket, r.Binding)
		if err != nil {
			return hosted.Authorization{}, err
		}
		out.ConsentRequired, out.Consent = true, hosted.NewConsentInfo(prompt, s.consentURL(r.Ticket),
			s.words(ctx, prompt.Environment, prompt.ResourceID, []string{uiLocales(p), acceptLanguage}, prompt.Pending, prompt.Unheld, prompt.Agreed))
	}
	return out, nil
}

// consentURL is IAMKit's consent page for a ticket.
func (s *Service) consentURL(ticket string) string {
	return strings.TrimSuffix(s.issuer, "/") + "/hosted/consent?" + url.Values{"ticket": {ticket}}.Encode()
}

// ConsentPage brands the consent page of an authorization waiting for
// consent like its sign-in pages, in the organization the user signed in
// to; any client (hosted login or not) consents here.
func (s *Service) ConsentPage(ctx context.Context, r hosted.Request, acceptLanguage string) (hosted.ConsentPage, error) {
	p, err := s.authorizations.Pending(ctx, r.Ticket, r.Binding)
	if err != nil {
		return hosted.ConsentPage{}, err
	}
	prompt, err := s.authorizations.ConsentPrompt(ctx, r.Ticket, r.Binding)
	if err != nil {
		return hosted.ConsentPage{}, err
	}
	settings, err := s.Branded(ctx, prompt.Environment, prompt.Client.ID, prompt.Organization)
	if err != nil {
		return hosted.ConsentPage{}, err
	}
	// The page shows who consents; a failed read only hides it.
	account, _ := s.authenticator.Account(ctx, prompt.Environment, prompt.User)
	language := settings.Preferred(uiLocales(p))
	// The page is shown in the negotiated language (the handler negotiates
	// the same way); its permissions are worded in the reader's tags first.
	shown := settings.Negotiate(language, acceptLanguage, s.locale)
	words := s.words(ctx, prompt.Environment, prompt.ResourceID, []string{shown}, prompt.Pending, prompt.Unheld, prompt.Agreed)
	return hosted.ConsentPage{Prompt: prompt, Settings: settings, Language: language, Words: words, Texts: hosted.TextScope{Client: prompt.Client.ID, Organization: prompt.Organization}, Account: account}, nil
}

// offered checks the pending authorization and that its client offers the
// method.
func (s *Service) offered(ctx context.Context, r hosted.Request, method func(hosted.SignIn) bool) (authentication.Target, hosted.SignIn, error) {
	target, options, _, err := s.offering(ctx, r, method)
	return target, options, err
}

// offering is offered with the pending authorization.
func (s *Service) offering(ctx context.Context, r hosted.Request, method func(hosted.SignIn) bool) (authentication.Target, hosted.SignIn, oauth.Pending, error) {
	p, err := s.pendingHosted(ctx, r)
	if err != nil {
		return authentication.Target{}, hosted.SignIn{}, oauth.Pending{}, err
	}
	client := p.Client
	options, err := s.options(ctx, client.Environment, client.ID)
	if err != nil {
		return authentication.Target{}, hosted.SignIn{}, oauth.Pending{}, err
	}
	if !method(options) {
		return authentication.Target{}, hosted.SignIn{}, oauth.Pending{}, hosted.ErrMethodUnavailable()
	}
	return authentication.Target{Environment: client.Environment, Application: client.Application, Resource: client.Resource}, options, p, nil
}

func password(o hosted.SignIn) bool      { return o.Password }
func passwordReset(o hosted.SignIn) bool { return o.PasswordReset }
func emailCode(o hosted.SignIn) bool     { return o.EmailCode }
func emailForm(o hosted.SignIn) bool     { return o.EmailForm() }
func signup(o hosted.SignIn) bool        { return o.Signup }
func passkey(o hosted.SignIn) bool       { return o.Passkey }

// PasskeyOptions starts a passkey sign-in on the first page.
func (s *Service) PasskeyOptions(ctx context.Context, r hosted.Request) (authentication.WebAuthnOptions, error) {
	target, _, err := s.offered(ctx, r, passkey)
	if err != nil {
		return authentication.WebAuthnOptions{}, err
	}
	return s.passkeys.BeginPasskey(ctx, target.Environment)
}

// Passkey continues after a passkey: it verified the user on the key, so
// the login counts as multi-factor.
func (s *Service) Passkey(ctx context.Context, r hosted.Request, session string, credential []byte) (hosted.Result, error) {
	target, _, err := s.offered(ctx, r, passkey)
	if err != nil {
		return hosted.Result{}, err
	}
	if err = s.screen(ctx, target, "", authentication.MethodPasskey); err != nil {
		return hosted.Result{}, err
	}
	verified, err := s.authenticator.VerifyPasskey(ctx, target.Environment, session, credential)
	if err != nil {
		s.failed(ctx, target, "", authentication.MethodPasskey, err)
		return hosted.Result{}, err
	}
	return s.result(ctx, r, target, verified)
}

// Signup emails a code confirming the address of a new account. Which
// methods the account may use is the authentication module's decision; the
// page only offers what the client shows.
func (s *Service) Signup(ctx context.Context, r hosted.Request, email, name, password, waitlist string, acceptTerms bool) (authentication.SignupResult, error) {
	target, options, p, err := s.offering(ctx, r, signup)
	if err != nil {
		return authentication.SignupResult{}, err
	}
	switch {
	case password != "" && !options.Password:
		return authentication.SignupResult{}, hosted.ErrMethodUnavailable()
	case password == "" && !options.EmailCode:
		return authentication.SignupResult{}, hosted.Problem(errx.Validation, hosted.CodePasswordRequired, "password is required")
	}
	return s.signups.Signup(ctx, authentication.Signup{Environment: target.Environment, Email: email, Name: name, Password: password, Locale: uiLocales(p), AcceptTerms: acceptTerms, WaitlistToken: waitlist})
}

// WaitlistEmail is the address an approval token was issued to; the sign-up
// page prefills it. Every refusal is the same error, so the page reveals
// nothing about tokens.
func (s *Service) WaitlistEmail(ctx context.Context, r hosted.Request, waitlist string) (string, error) {
	target, _, err := s.offered(ctx, r, signup)
	if err != nil {
		return "", err
	}
	return s.signups.WaitlistEmail(ctx, target.Environment, waitlist)
}

// CompleteSignup creates the account and continues as a verified login with
// the method it signs in with. The new account belongs to the sign-up
// organization only; whether that gives it access to the application is up
// to the organization's grants.
func (s *Service) CompleteSignup(ctx context.Context, r hosted.Request, challenge identity.ChallengeID, code string) (hosted.Result, error) {
	target, _, err := s.offered(ctx, r, signup)
	if err != nil {
		return hosted.Result{}, err
	}
	created, err := s.signups.CompleteSignup(ctx, target.Environment, challenge, code)
	if err != nil {
		return hosted.Result{}, err
	}
	result, err := s.result(ctx, r, target, created.Verified())
	var e *errx.Error
	if errx.As(err, &e) && e.Code == hosted.CodeNoAccess {
		return hosted.Result{}, hosted.ErrSignedUpNoAccess()
	}
	return result, err
}

// hintedConnection is the connection the authorize request named when this
// client may start it for the pending authorization, else zero: unknown or
// inactive connections, password directories (LDAP needs the credentials
// form), environment connections the client does not show, organization
// connections when the client offers no organization SSO, and organization
// connections of another organization than the organization hint are all
// ignored — the user then sees the ordinary sign-in rather than an error, so
// a stale or foreign link never reveals which connections exist.
func (s *Service) hintedConnection(ctx context.Context, p oauth.Pending, options hosted.SignIn) identity.ConnectionID {
	id := oauth.FormConnection(p.Form)
	if id.IsZero() {
		return id
	}
	d, err := s.federation.Lookup(ctx, p.Client.Environment, id)
	if err != nil || d.Provider == federation.ProviderLDAP {
		return identity.ConnectionID{}
	}
	if d.Organization == nil {
		if !options.Shows(id) {
			return identity.ConnectionID{}
		}
		return id
	}
	if !options.OrganizationSSO {
		return identity.ConnectionID{}
	}
	if hint := oauth.FormOrganization(p.Form); !hint.IsZero() && hint != *d.Organization {
		return identity.ConnectionID{}
	}
	return id
}

// upstreamAsk is what a hosted federation start asks of the identity
// provider (OIDC, Google and Microsoft connections only; the others ignore
// it): prompt=login when the authorization requires a fresh sign-in
// (prompt=login or max_age=0), so the provider does not reuse its own
// session silently, select_account as requested, and the RP's max_age. The
// callback then checks the provider's auth_time against it.
func upstreamAsk(p oauth.Pending) federation.Ask {
	interaction := oauth.FormInteraction(p.Form)
	var values []string
	if interaction.Reauthenticate() {
		values = append(values, oauth.PromptLogin)
	}
	if interaction.SelectAccount {
		values = append(values, oauth.PromptSelectAccount)
	}
	return federation.Ask{Prompt: strings.Join(values, " "), MaxAge: interaction.MaxAge}
}

// Hinted starts the authorize request's connection hint, if usable.
func (s *Service) Hinted(ctx context.Context, r hosted.Request) (hosted.Route, error) {
	target, options, p, err := s.offering(ctx, r, func(hosted.SignIn) bool { return true })
	if err != nil {
		return hosted.Route{}, err
	}
	id := s.hintedConnection(ctx, p, options)
	if id.IsZero() {
		return hosted.Route{}, nil
	}
	start, err := s.federation.StartHosted(ctx, target, id, r.Ticket, upstreamAsk(p))
	if err != nil {
		// The hint is only a shortcut: fall back to the normal sign-in.
		return hosted.Route{}, nil
	}
	return hosted.Route{Method: federation.MethodSSO, Redirect: start.URL, Binding: start.Binding, Connection: &id}, nil
}

// Identify routes the email: enforced organization SSO starts at once;
// otherwise password, offering the organization's SSO when it has one.
//
// A client that does not offer organization SSO never routes to it: an
// organization that enforces SSO then cannot sign in to it at all, which
// the page says rather than letting a password attempt fail. A client that
// offers only organization SSO accepts only emails that have it.
func (s *Service) Identify(ctx context.Context, r hosted.Request, email string) (hosted.Route, error) {
	target, options, p, err := s.offering(ctx, r, emailForm)
	if err != nil {
		return hosted.Route{}, err
	}
	if !strings.Contains(email, "@") {
		// A username: no domain to route by, and the answer must not reveal
		// whether it exists. SSO enforcement applies once the password
		// matched (authentication) and again at Issue.
		if _, err = identity.Username(email); err != nil || email == "" {
			return hosted.Route{}, hosted.Problem(errx.Validation, hosted.CodeLoginInvalid, "enter a valid email address or username")
		}
		if !options.Password && !options.EmailCode {
			return hosted.Route{}, hosted.Problem(errx.Forbidden, hosted.CodeSSOOnly, "this application only offers single sign-on: enter your email address")
		}
		return hosted.Route{Method: federation.MethodPassword}, nil
	}
	d, err := s.federation.Discover(ctx, target.Environment, email)
	if err != nil {
		return hosted.Route{}, err
	}
	sso := d.Method == federation.MethodSSO && d.Connection != nil
	switch {
	case sso && d.Required && !options.OrganizationSSO:
		return hosted.Route{}, hosted.Problem(errx.Forbidden, hosted.CodeSSONotOffered, "your organization requires single sign-on, which this application does not offer")
	case !options.Password && !options.EmailCode && (!sso || !options.OrganizationSSO):
		return hosted.Route{}, hosted.Problem(errx.Forbidden, hosted.CodeSSOEmail, "this email cannot sign in to this application with single sign-on")
	case !sso || !options.OrganizationSSO:
		return hosted.Route{Method: federation.MethodPassword}, nil
	case d.Provider == federation.ProviderLDAP:
		// The directory checks the password here: no redirect.
		return hosted.Route{Method: federation.ProviderLDAP, Connection: d.Connection}, nil
	case !d.Required && (options.Password || options.EmailCode):
		return hosted.Route{Method: federation.MethodPassword, Connection: d.Connection}, nil
	}
	start, err := s.federation.StartHosted(ctx, target, *d.Connection, r.Ticket, upstreamAsk(p))
	if err != nil {
		return hosted.Route{}, err
	}
	return hosted.Route{Method: federation.MethodSSO, Redirect: start.URL, Binding: start.Binding, Connection: d.Connection}, nil
}

func (s *Service) Password(ctx context.Context, r hosted.Request, email, secret string) (hosted.Result, error) {
	target, _, err := s.offered(ctx, r, password)
	if err != nil {
		return hosted.Result{}, err
	}
	if err = s.screen(ctx, target, email, authentication.MethodPassword); err != nil {
		return hosted.Result{}, err
	}
	verified, err := s.authenticator.VerifyPassword(ctx, target.Environment, email, secret)
	if err != nil {
		s.failed(ctx, target, email, authentication.MethodPassword, err)
		return hosted.Result{}, err
	}
	return s.result(ctx, r, target, verified)
}

func (s *Service) SendCode(ctx context.Context, r hosted.Request, email string) (identity.ChallengeID, error) {
	target, _, p, err := s.offering(ctx, r, emailCode)
	if err != nil {
		return identity.ChallengeID{}, err
	}
	if err = s.screen(ctx, target, email, authentication.MethodCode); err != nil {
		return identity.ChallengeID{}, err
	}
	return s.challenges.InitiateChallenge(ctx, target.Environment, email, "login", uiLocales(p))
}

func (s *Service) VerifyCode(ctx context.Context, r hosted.Request, challenge identity.ChallengeID, code string) (hosted.Result, error) {
	target, _, err := s.offered(ctx, r, emailCode)
	if err != nil {
		return hosted.Result{}, err
	}
	if err = s.screen(ctx, target, "", authentication.MethodCode); err != nil {
		return hosted.Result{}, err
	}
	verified, err := s.authenticator.VerifyCode(ctx, target.Environment, challenge, code)
	if err != nil {
		s.failed(ctx, target, "", authentication.MethodCode, err)
		return hosted.Result{}, err
	}
	return s.result(ctx, r, target, verified)
}

func (s *Service) SendReset(ctx context.Context, r hosted.Request, email string) (identity.ChallengeID, error) {
	target, _, p, err := s.offering(ctx, r, passwordReset)
	if err != nil {
		return identity.ChallengeID{}, err
	}
	return s.challenges.InitiateChallenge(ctx, target.Environment, email, "password_reset", uiLocales(p))
}

func (s *Service) Reset(ctx context.Context, r hosted.Request, challenge identity.ChallengeID, code, secret string) error {
	target, _, err := s.offered(ctx, r, passwordReset)
	if err != nil {
		return err
	}
	_, err = s.challenges.VerifyChallenge(ctx, authentication.Context{EnvironmentID: target.Environment}, challenge, code, "password_reset", secret)
	return err
}

// SSO starts an offered environment connection, or the organization
// connection the email form routed to when the client offers organization
// SSO (StartHosted checks it is active in the environment).
func (s *Service) SSO(ctx context.Context, r hosted.Request, connection identity.ConnectionID) (federation.Start, error) {
	target, options, p, err := s.offering(ctx, r, func(hosted.SignIn) bool { return true })
	if err != nil {
		return federation.Start{}, err
	}
	environment, err := s.federation.EnvironmentConnections(ctx, target.Environment)
	if err != nil {
		return federation.Start{}, err
	}
	shared := slices.ContainsFunc(environment, func(c federation.ConnectionSummary) bool { return c.ID == connection })
	if shared && !options.Shows(connection) || !shared && !options.OrganizationSSO {
		return federation.Start{}, hosted.ErrMethodUnavailable()
	}
	return s.federation.StartHosted(ctx, target, connection, r.Ticket, upstreamAsk(p))
}

func (s *Service) Directory(ctx context.Context, r hosted.Request, connection identity.ConnectionID, email, password string) (hosted.Result, error) {
	target, _, err := s.offered(ctx, r, func(o hosted.SignIn) bool { return o.OrganizationSSO })
	if err != nil {
		return hosted.Result{}, err
	}
	if err = s.screen(ctx, target, email, authentication.MethodSSO); err != nil {
		return hosted.Result{}, err
	}
	verified, err := s.federation.DirectoryHosted(ctx, target.Environment, connection, email, password)
	if err != nil {
		s.failed(ctx, target, email, authentication.MethodSSO, err)
		return hosted.Result{}, err
	}
	return s.result(ctx, r, target, verified)
}

func (s *Service) Federated(ctx context.Context, r hosted.Request, verified authentication.Verified) (hosted.Result, error) {
	target, err := s.pending(ctx, r)
	if err != nil {
		return hosted.Result{}, err
	}
	if err = s.screen(ctx, target, verified.Email, authentication.MethodSSO); err != nil {
		return hosted.Result{}, err
	}
	return s.result(ctx, r, target, verified)
}

// result continues after a first factor.
func (s *Service) result(ctx context.Context, r hosted.Request, target authentication.Target, verified authentication.Verified) (hosted.Result, error) {
	return s.step(ctx, r, target, hosted.Login{Verified: verified})
}

// step moves a verified login forward: a user who has an authenticator
// proves it before choosing among several organizations; once the
// organization is known, its policy may require a second factor (or
// enrollment); then the session is issued. Between steps the login is
// parked under the authorization ticket.
func (s *Service) step(ctx context.Context, r hosted.Request, target authentication.Target, login hosted.Login) (hosted.Result, error) {
	verified := login.Verified
	organizations, err := s.authenticator.Organizations(ctx, target, verified)
	if err != nil {
		return hosted.Result{}, err
	}
	if !verified.Organization.IsZero() {
		// Organization SSO signs in to its own organization only.
		organizations = only(organizations, verified.Organization)
	}
	if !login.Chosen.IsZero() {
		organizations = only(organizations, login.Chosen)
	}
	// An authorization that named its organization signs in there only.
	pending, err := s.pendingHosted(ctx, r)
	if err != nil {
		return hosted.Result{}, err
	}
	hint := oauth.FormOrganization(pending.Form)
	if !hint.IsZero() {
		organizations = only(organizations, hint)
	}
	if len(organizations) == 0 {
		return hosted.Result{}, hosted.ErrNoAccess()
	}
	proven := authentication.HasMFA(verified.AMR)
	// prompt=select_account shows the chooser even for a single organization,
	// unless the request or the single sign-on connection already fixed it.
	choose := oauth.FormInteraction(pending.Form).SelectAccount && hint.IsZero() && verified.Organization.IsZero() && login.Chosen.IsZero()
	if len(organizations) > 1 || choose {
		if s.second != nil && !proven && !verified.Federated() {
			// Before the choice, the environment's rules apply: a user with a
			// factor the environment accepts proves it once for every
			// organization.
			req, err := s.second.Requirement(ctx, target.Boundary(identity.OrganizationID{}), verified.User, false, verified.Methods())
			if err != nil {
				return hosted.Result{}, err
			}
			if req.Needed && !req.Enroll {
				return hosted.Result{SecondFactor: true, Factors: req.Factors}, s.park(ctx, r, target, login)
			}
		}
		// The chooser shows who is signing in; a failed read only hides it.
		account, _ := s.authenticator.Account(ctx, target.Environment, verified.User)
		return hosted.Result{Organizations: organizations, Account: account}, s.park(ctx, r, target, login)
	}
	organization := organizations[0].ID
	login.Chosen = organization
	if login.RiskChallenge {
		// Parked until the emailed code: nothing else moves on.
		return hosted.Result{SecondFactor: true, Factors: []string{mfa.KindEmail}, RiskChallenge: true}, nil
	}
	var req authentication.Requirement
	if s.second != nil && !proven {
		if req, err = s.second.Requirement(ctx, target.Boundary(organization), verified.User, verified.FederatedFor(organization), verified.Methods()); err != nil {
			return hosted.Result{}, err
		}
	}
	rctx, sig, decision, out, done, err := s.assess(ctx, r, target, login, organization, proven || req.Needed)
	if done || err != nil {
		return out, err
	}
	if s.second != nil && !proven {
		if req.Needed {
			if err = s.park(ctx, r, target, login); err != nil {
				return hosted.Result{}, err
			}
			if !req.Enroll {
				return hosted.Result{SecondFactor: true, Factors: req.Factors}, nil
			}
			return s.enrollment(ctx, target, verified.User, req)
		}
	}
	if verified.PasswordExpired {
		// Last, after any second factor: a password alone never sets a new one.
		return hosted.Result{PasswordChange: true}, s.park(ctx, r, target, login)
	}
	issued, err := s.authenticator.Issue(rctx, target.Boundary(organization), verified)
	if err != nil && challengeAsked(err) {
		// A pre_sign_in action asked for a challenge.
		if out, ok, cerr := s.challenge(ctx, r, target, login, sig, decision); cerr != nil || ok {
			return out, cerr
		}
		decision.SatisfiedBy = "unverifiable"
		issued, err = s.authenticator.Issue(risk.WithDecision(hostedCtx(ctx), decision), target.Boundary(organization), verified)
	}
	if err != nil {
		return hosted.Result{}, err
	}
	s.record(ctx, sig, risk.OutcomeSuccess, decision)
	if err = s.repository.DeleteLogin(ctx, s.secrets.Hash(r.Ticket)); err != nil {
		return hosted.Result{}, err
	}
	return hosted.Result{Login: &oauth.Login{User: issued.User, Organization: issued.Context.OrganizationID, Session: issued.Session, Permissions: issued.Access.Permissions}}, nil
}

func (s *Service) park(ctx context.Context, r hosted.Request, target authentication.Target, login hosted.Login) error {
	return s.repository.SaveLogin(ctx, s.secrets.Hash(r.Ticket), target.Environment, login, s.now().Add(config.OAuthAuthorizationTicketTTL))
}

// parked loads the login parked under the authorization.
func (s *Service) parked(ctx context.Context, r hosted.Request) (authentication.Target, hosted.Login, error) {
	target, err := s.pending(ctx, r)
	if err != nil {
		return target, hosted.Login{}, err
	}
	login, err := s.repository.Login(ctx, s.secrets.Hash(r.Ticket), target.Environment)
	return target, login, err
}

func (s *Service) Choose(ctx context.Context, r hosted.Request, organization identity.OrganizationID) (hosted.Result, error) {
	if organization.IsZero() {
		return hosted.Result{}, hosted.Problem(errx.Validation, hosted.CodeChooseOrganization, "choose an organization")
	}
	target, login, err := s.parked(ctx, r)
	if err != nil {
		return hosted.Result{}, err
	}
	if !login.Chosen.IsZero() && login.Chosen != organization {
		return hosted.Result{}, hosted.Problem(errx.Validation, hosted.CodeOrganizationChosen, "the organization was already chosen")
	}
	login.Chosen = organization
	return s.step(ctx, r, target, login)
}

// boundary is where the parked login's second factor is checked: the chosen
// organization, or before the choice the environment alone.
func boundary(target authentication.Target, login hosted.Login) authentication.Context {
	return target.Boundary(login.Chosen)
}

// requirement is the parked login's second-factor requirement.
func (s *Service) requirement(ctx context.Context, target authentication.Target, login hosted.Login) (authentication.Requirement, error) {
	federated := !login.Chosen.IsZero() && login.Verified.FederatedFor(login.Chosen)
	return s.second.Requirement(ctx, boundary(target, login), login.Verified.User, federated, login.Verified.Methods())
}

// enrollment is the page of a login that must add a factor: an
// authenticator app when allowed, and the offer of an emailed code.
func (s *Service) enrollment(ctx context.Context, target authentication.Target, user identity.UserID, req authentication.Requirement) (hosted.Result, error) {
	out := hosted.Result{EnrollEmail: slices.Contains(req.Factors, mfa.KindEmail)}
	if slices.Contains(req.Factors, mfa.KindTOTP) {
		enrollment, err := s.second.Enrolling(ctx, target.Environment, user)
		if err != nil {
			return hosted.Result{}, err
		}
		out.Enroll = &enrollment
	}
	if out.Enroll == nil && !out.EnrollEmail {
		e := errx.Forbidden("no second factor this sign-in may add is allowed; contact your administrator")
		e.Code = "FACTOR_NOT_ALLOWED"
		return hosted.Result{}, e
	}
	return out, nil
}

// SecurityKey starts the security key prompt of the parked login.
func (s *Service) SecurityKey(ctx context.Context, r hosted.Request) (authentication.WebAuthnOptions, error) {
	if s.second == nil {
		return authentication.WebAuthnOptions{}, errx.NotFound("multi-factor authentication is not enabled")
	}
	target, login, err := s.parked(ctx, r)
	if err != nil {
		return authentication.WebAuthnOptions{}, err
	}
	if login.RiskChallenge {
		return authentication.WebAuthnOptions{}, errx.Forbidden("a security key does not answer this verification")
	}
	return s.second.AssertFor(ctx, boundary(target, login), login.Verified.User, login.Verified.Methods())
}

func (s *Service) SecondFactor(ctx context.Context, r hosted.Request, proof authentication.Proof) (hosted.Result, error) {
	if s.second == nil {
		return hosted.Result{}, errx.NotFound("multi-factor authentication is not enabled")
	}
	target, login, err := s.parked(ctx, r)
	if err != nil {
		return hosted.Result{}, err
	}
	hash := s.secrets.Hash(r.Ticket)
	if authentication.HasMFA(login.Verified.AMR) {
		return s.step(ctx, r, target, login)
	}
	var req authentication.Requirement
	if !login.RiskChallenge {
		if req, err = s.requirement(ctx, target, login); err != nil {
			return hosted.Result{}, err
		}
	}
	// The try is reserved before the code is checked so parallel posts
	// cannot share one count.
	used, allowed, err := s.repository.Attempt(ctx, hash, config.MFAAttempts)
	if err != nil {
		return hosted.Result{}, err
	}
	if !allowed {
		if err = s.repository.DeleteLogin(ctx, hash); err != nil {
			return hosted.Result{}, err
		}
		return hosted.Result{}, hosted.ErrLoginExpired()
	}
	var v mfa.Verification
	if login.RiskChallenge {
		err = s.second.VerifyRisk(ctx, boundary(target, login), login.Verified.User, proof)
	} else {
		v, err = s.second.Verify(ctx, boundary(target, login), login.Verified.User, login.Verified.Methods(), proof, req.Enroll)
	}
	if err != nil {
		if mfa.IsInvalidCode(err) {
			if used >= config.MFAAttempts {
				// That was the last try: drop the login now rather than
				// offer a code field no code can pass.
				if err = s.repository.DeleteLogin(ctx, hash); err != nil {
					return hosted.Result{}, err
				}
				return hosted.Result{}, hosted.ErrAttemptsUsed()
			}
			return hosted.Result{}, hosted.ErrWrongCode(config.MFAAttempts - used)
		}
		return hosted.Result{}, err
	}
	if login.RiskChallenge {
		// The inbox is proven ("otp" without "mfa"): the sign-in goes on
		// and the challenge is not asked again.
		login.RiskChallenge = false
		login.Verified.AMR = append(login.Verified.AMR, "otp")
		return s.step(ctx, r, target, login)
	}
	login.Verified.AMR = append(login.Verified.AMR, mfa.AMR(v.Proof)...)
	if len(v.RecoveryCodes) > 0 {
		// Shown once; the user continues from that page.
		return hosted.Result{RecoveryCodes: v.RecoveryCodes}, s.park(ctx, r, target, login)
	}
	return s.step(ctx, r, target, login)
}

func (s *Service) SendFactorCode(ctx context.Context, r hosted.Request, factor string) (hosted.Result, error) {
	if s.second == nil {
		return hosted.Result{}, errx.NotFound("multi-factor authentication is not enabled")
	}
	target, login, err := s.parked(ctx, r)
	if err != nil {
		return hosted.Result{}, err
	}
	if login.RiskChallenge {
		if factor != mfa.KindEmail {
			return hosted.Result{}, errx.Forbidden("only an emailed code answers this verification")
		}
		sent, err := s.second.SendRisk(ctx, boundary(target, login), login.Verified.User)
		if err != nil {
			return hosted.Result{}, err
		}
		return hosted.Result{SecondFactor: true, Factors: []string{mfa.KindEmail}, RiskChallenge: true, Sent: &sent}, nil
	}
	if authentication.HasMFA(login.Verified.AMR) {
		return s.step(ctx, r, target, login)
	}
	req, err := s.requirement(ctx, target, login)
	if err != nil {
		return hosted.Result{}, err
	}
	if !req.Needed {
		return s.step(ctx, r, target, login)
	}
	sent, err := s.second.Send(ctx, boundary(target, login), login.Verified.User, login.Verified.Methods(), factor, req.Enroll)
	if err != nil {
		return hosted.Result{}, err
	}
	// The code page: an enrolling login types the code on it too.
	return hosted.Result{SecondFactor: true, Factors: req.Factors, Sent: &sent}, nil
}

func (s *Service) Enrollment(ctx context.Context, r hosted.Request) (hosted.Result, error) {
	if s.second == nil {
		return hosted.Result{}, errx.NotFound("multi-factor authentication is not enabled")
	}
	target, login, err := s.parked(ctx, r)
	if err != nil {
		return hosted.Result{}, err
	}
	if login.RiskChallenge {
		return hosted.Result{}, errx.Forbidden("answer the emailed code first")
	}
	req, err := s.requirement(ctx, target, login)
	if err != nil {
		return hosted.Result{}, err
	}
	if !req.Enroll {
		return hosted.Result{}, errx.Business("this sign-in does not need to add a second factor")
	}
	return s.enrollment(ctx, target, login.Verified.User, req)
}

func (s *Service) Continue(ctx context.Context, r hosted.Request) (hosted.Result, error) {
	target, login, err := s.parked(ctx, r)
	if err != nil {
		return hosted.Result{}, err
	}
	return s.step(ctx, r, target, login)
}

// ChangePassword replaces the parked login's expired password. step only
// asks once the organization is chosen and any second factor passed; a
// direct post is held to the same.
func (s *Service) ChangePassword(ctx context.Context, r hosted.Request, secret string) (hosted.Result, error) {
	target, login, err := s.parked(ctx, r)
	if err != nil {
		return hosted.Result{}, err
	}
	if !login.Verified.PasswordExpired || login.Chosen.IsZero() {
		return hosted.Result{}, errx.Validation("no password change is pending")
	}
	if login.RiskChallenge {
		return hosted.Result{}, errx.Forbidden("answer the emailed code first")
	}
	if s.second != nil && !authentication.HasMFA(login.Verified.AMR) {
		req, err := s.requirement(ctx, target, login)
		if err != nil {
			return hosted.Result{}, err
		}
		if req.Needed {
			return hosted.Result{}, hosted.Problem(errx.Forbidden, hosted.CodeFactorRequired, "a second factor is required")
		}
	}
	login.Verified, err = s.authenticator.ChangePassword(ctx, target.Environment, login.Verified, secret)
	if err != nil {
		return hosted.Result{}, err
	}
	return s.step(ctx, r, target, login)
}

func unauthorized(err error) bool {
	var e *errx.Error
	return errx.As(err, &e) && e.HTTPStatus == 401
}

func only(organizations []authentication.Organization, id identity.OrganizationID) []authentication.Organization {
	for _, o := range organizations {
		if o.ID == id {
			return []authentication.Organization{o}
		}
	}
	return nil
}

func (s *Service) Settings(ctx context.Context, environment identity.EnvironmentID) (hosted.Settings, error) {
	if environment.IsZero() {
		return hosted.Settings{}, errx.Validation("environment_id is required")
	}
	out, err := s.repository.Settings(ctx, environment)
	if err != nil {
		return hosted.Settings{}, err
	}
	return out, filled(&out)
}

func (s *Service) SaveSettings(ctx context.Context, m hosted.Mutation, input hosted.Settings) (hosted.Settings, error) {
	if err := input.Validate(); err != nil {
		return hosted.Settings{}, err
	}
	input.Environment, input.Client = m.Environment, nil
	if input.Locale == nil || input.Languages == nil {
		// Omitted fields keep the stored ones: check the result.
		stored, err := s.repository.Settings(ctx, m.Environment)
		if err != nil {
			return hosted.Settings{}, err
		}
		locale, languages := input.Locale, input.Languages
		if locale == nil {
			locale = stored.Locale
		}
		if languages == nil {
			languages = stored.Languages
		}
		if err = enabled(languages, locale); err != nil {
			return hosted.Settings{}, err
		}
	}
	out, err := s.repository.SaveSettings(ctx, m, input)
	if err != nil {
		return hosted.Settings{}, err
	}
	return out, filled(&out)
}

// enabled checks a default language is one of the enabled languages.
func enabled(languages []string, locale *string) error {
	if locale == nil || *locale == "" || len(languages) == 0 || slices.Contains(languages, *locale) {
		return nil
	}
	return errx.Validation("locale must be one of languages")
}

// environmentLanguage checks locale is one of the environment's languages.
func (s *Service) environmentLanguage(ctx context.Context, environment identity.EnvironmentID, locale *string) error {
	if locale == nil || *locale == "" {
		return nil
	}
	stored, err := s.repository.Settings(ctx, environment)
	if err != nil {
		return err
	}
	return enabled(stored.Languages, locale)
}

func (s *Service) ClientSettings(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (hosted.Settings, error) {
	if environment.IsZero() || client.IsZero() {
		return hosted.Settings{}, errx.Validation("environment_id and client_id are required")
	}
	out, err := s.repository.ClientSettings(ctx, environment, client)
	if err != nil {
		return hosted.Settings{}, err
	}
	return out, filled(&out)
}

func (s *Service) ListClientSettings(ctx context.Context, environment identity.EnvironmentID, page query.Pagination) (query.Paginated[hosted.Settings], error) {
	if environment.IsZero() {
		return query.Paginated[hosted.Settings]{}, errx.Validation("environment_id is required")
	}
	out, err := s.repository.ListClientSettings(ctx, environment, page)
	if err != nil {
		return query.Paginated[hosted.Settings]{}, err
	}
	for i := range out.Items {
		if err = filled(&out.Items[i]); err != nil {
			return query.Paginated[hosted.Settings]{}, err
		}
	}
	return out, nil
}

func (s *Service) SaveClientSettings(ctx context.Context, m hosted.Mutation, client identity.ClientID, input hosted.Settings) (hosted.Settings, error) {
	if client.IsZero() {
		return hosted.Settings{}, errx.Validation("client_id is required")
	}
	if err := input.Validate(); err != nil {
		return hosted.Settings{}, err
	}
	// The enabled languages are the environment's; a client may choose its
	// own default among them ("" = the environment's).
	input.Environment, input.Client, input.Languages = m.Environment, &client, nil
	if err := s.environmentLanguage(ctx, m.Environment, input.Locale); err != nil {
		return hosted.Settings{}, err
	}
	out, err := s.repository.SaveClientSettings(ctx, m, client, input)
	if err != nil {
		return hosted.Settings{}, err
	}
	return out, filled(&out)
}

func (s *Service) DeleteClientSettings(ctx context.Context, m hosted.Mutation, client identity.ClientID) error {
	if client.IsZero() {
		return errx.Validation("client_id is required")
	}
	return s.repository.DeleteClientSettings(ctx, m, client)
}

// Draft normalizes an unsaved style for a preview.
func (s *Service) Draft(_ context.Context, environment identity.EnvironmentID, input hosted.Settings) (hosted.Settings, error) {
	if err := input.Validate(); err != nil {
		return hosted.Settings{}, err
	}
	input.Environment = environment
	return input, nil
}

// SignIn is the client's sign-in options, or every method.
func (s *Service) SignIn(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (hosted.SignIn, error) {
	if environment.IsZero() || client.IsZero() {
		return hosted.SignIn{}, errx.Validation("environment_id and client_id are required")
	}
	out, ok, err := s.repository.SignIn(ctx, environment, client)
	if err != nil {
		return hosted.SignIn{}, err
	}
	if !ok {
		// Defaults only for a client of the environment: another's is 404.
		if err = s.repository.Owner(ctx, environment, hosted.TextScope{Client: client}); err != nil {
			return hosted.SignIn{}, err
		}
		return hosted.DefaultSignIn(environment, client), nil
	}
	return out, nil
}

func (s *Service) ListSignIn(ctx context.Context, environment identity.EnvironmentID, page query.Pagination) (query.Paginated[hosted.SignIn], error) {
	if environment.IsZero() {
		return query.Paginated[hosted.SignIn]{}, errx.Validation("environment_id is required")
	}
	return s.repository.ListSignIn(ctx, environment, page)
}

// SaveSignIn stores a client's sign-in options. Listed connections must be
// active environment connections; one disabled later simply stops showing.
func (s *Service) SaveSignIn(ctx context.Context, m hosted.Mutation, client identity.ClientID, input hosted.SignIn) (hosted.SignIn, error) {
	if client.IsZero() {
		return hosted.SignIn{}, errx.Validation("client_id is required")
	}
	input.Normalize()
	if err := input.Validate(); err != nil {
		return hosted.SignIn{}, err
	}
	if len(input.Connections) > 0 {
		environment, err := s.federation.EnvironmentConnections(ctx, m.Environment)
		if err != nil {
			return hosted.SignIn{}, err
		}
		for _, id := range input.Connections {
			if !slices.ContainsFunc(environment, func(c federation.ConnectionSummary) bool { return c.ID == id }) {
				return hosted.SignIn{}, errx.Validation("connection_ids must be active environment connections")
			}
		}
	}
	input.Environment, input.Client = m.Environment, client
	return s.repository.SaveSignIn(ctx, m, client, input)
}

func (s *Service) DeleteSignIn(ctx context.Context, m hosted.Mutation, client identity.ClientID) error {
	if client.IsZero() {
		return errx.Validation("client_id is required")
	}
	return s.repository.DeleteSignIn(ctx, m, client)
}

// style is the client's own style, or the environment default.
func (s *Service) style(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID) (hosted.Settings, error) {
	if client.IsZero() {
		out, err := s.repository.Settings(ctx, environment)
		if err != nil {
			return hosted.Settings{}, err
		}
		return out, filled(&out)
	}
	out, err := s.repository.ClientSettings(ctx, environment, client)
	var e *errx.Error
	if errx.As(err, &e) && e.Type == errx.TypeNotFound {
		out, err = s.repository.Settings(ctx, environment)
	} else if err == nil {
		// The languages are the environment's; the client's own language,
		// when it has one, replaces the default.
		var base hosted.Settings
		if base, err = s.repository.Settings(ctx, environment); err == nil {
			out.Languages = base.Languages
			if out.Locale == nil || *out.Locale == "" {
				out.Locale = base.Locale
			}
			if out.Legal != nil && base.Legal != nil {
				legal := out.Legal.Over(*base.Legal)
				out.Legal = &legal
			}
		}
	}
	if err != nil {
		return hosted.Settings{}, err
	}
	return out, filled(&out)
}

// filled completes stored branding with the defaults of unset values
// (rows saved before the theme existed have an empty one). Stored
// languages no longer available are kept as they are: readers resolve them
// with i18n.Match (the default applies) and the console asks for others.
func filled(s *hosted.Settings) error {
	locale, languages := s.Locale, s.Languages
	s.Locale, s.Languages = nil, nil
	err := s.Validate()
	s.Locale, s.Languages = locale, languages
	if err != nil {
		return errx.Wrap(err, "stored hosted branding is invalid", errx.TypeInternal)
	}
	return nil
}
