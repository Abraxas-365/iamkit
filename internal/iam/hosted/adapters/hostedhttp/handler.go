// Package hostedhttp serves the hosted sign-in pages as server-rendered HTML
// and the management API for their branding. Only pages offering a
// security key or passkey carry a script (webauthn.js, nonce-bound).
package hostedhttp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"log/slog"
	"slices"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/i18n"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/federation"
	"github.com/Abraxas-365/iamkit/internal/iam/hosted"
	"github.com/Abraxas-365/iamkit/internal/iam/invitation"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/gofiber/fiber/v2"
	"rsc.io/qr"
)

//go:embed templates/*.html
var files embed.FS

// script runs security key and passkey ceremonies on the pages that offer
// them; it is inlined with the response's nonce.
//
//go:embed templates/webauthn.js
var script string

var pages = func() map[string]*template.Template {
	out := map[string]*template.Template{}
	for _, name := range []string{"identify", "password", "directory", "code", "reset", "organization", "mfa", "enroll", "recovery", "expired", "invite", "message", "client", "test", "test-start", "signup", "signup-code", "waitlisted", "device", "device-confirm", "consent", "post"} {
		t := template.Must(template.ParseFS(files, "templates/*.html"))
		template.Must(t.New("content").Parse(`{{template "` + name + `/content" .}}`))
		out[name] = t
	}
	return out
}()

// Finisher completes the OAuth authorization with a hosted session and
// redirects the browser to the client.
type Finisher func(c *fiber.Ctx, ticket string, login oauth.Login) error

const (
	authorizationCookie = "__Host-iamkit-authorization"
	federationCookie    = "__Host-iamkit-federation"
	hintedCookie        = "__Host-iamkit-hinted"
	defaultAccent       = "#2563eb"
)

type Handler struct {
	flow        hosted.Flow
	commands    hosted.Commands
	queries     hosted.Queries
	invitations hosted.Invitations
	finish      Finisher
	actor       func(*fiber.Ctx) string
	devices     hosted.Devices
	captcha     hosted.Captcha
	// locale is the deployment's default language ("" = English).
	locale string
	// consent records consent decisions (nil: no consent pages).
	consent Consenter
	// texts are the custom sign-in texts (nil: the catalog's words).
	texts struct {
		commands hosted.TextCommands
		queries  hosted.TextQueries
	}
}

func New(flow hosted.Flow, commands hosted.Commands, queries hosted.Queries, invitations hosted.Invitations, finish Finisher, actor func(*fiber.Ctx) string) *Handler {
	return &Handler{flow: flow, commands: commands, queries: queries, invitations: invitations, finish: finish, actor: actor}
}

// Locale sets the deployment's default language: pages use it when neither
// the configuration nor the browser names an enabled one.
func (h *Handler) Locale(code string) { h.locale = code }

// Texts serves the custom sign-in texts and words the pages with them.
func (h *Handler) Texts(commands hosted.TextCommands, queries hosted.TextQueries) {
	h.texts.commands, h.texts.queries = commands, queries
}

// word sets v's custom texts for scope in v's language; a failed read
// keeps the catalog's words (logged) instead of failing the page.
func (h *Handler) word(c *fiber.Ctx, v *view, environment identity.EnvironmentID, scope hosted.TextScope) {
	if h.texts.queries == nil || environment.IsZero() {
		return
	}
	texts, err := h.texts.queries.Wording(c.UserContext(), environment, scope, v.Lang)
	if err != nil {
		slog.Warn("hosted login: custom texts unavailable", "path", c.Path(), "err", err)
		return
	}
	v.Texts = texts
}

// RegisterManagement serves the branding under /environments/:environment:
// the environment default, per-client styles, and previews.
func (h *Handler) RegisterManagement(e fiber.Router) {
	e.Get("/login-settings", h.settings)
	e.Put("/login-settings", h.saveSettings)
	e.Get("/login-settings/clients", h.clientStyles)
	e.Get("/login-settings/clients/:client", h.clientStyle)
	e.Put("/login-settings/clients/:client", h.saveClientStyle)
	e.Delete("/login-settings/clients/:client", h.deleteClientStyle)
	e.Get("/login-settings/sign-in", h.signIns)
	e.Get("/login-settings/clients/:client/sign-in", h.signIn)
	e.Put("/login-settings/clients/:client/sign-in", h.saveSignIn)
	e.Delete("/login-settings/clients/:client/sign-in", h.deleteSignIn)
	e.Get("/login-settings/organizations/:organization", h.organizationStyle)
	e.Put("/login-settings/organizations/:organization", h.saveOrganizationStyle)
	e.Delete("/login-settings/organizations/:organization", h.deleteOrganizationStyle)
	e.Get("/login-settings/preview", h.savedPreview)
	// A draft preview changes nothing; POST only carries the draft body.
	e.Post("/login-settings/preview", h.draftPreview)
	e.Get("/login-settings/locales", locales)
	h.registerTexts(e)
}

// locales lists the languages emails can be written in.
func locales(c *fiber.Ctx) error { return c.JSON(fiber.Map{"items": i18n.Locales()}) }

// Pages are the hosted page handlers; the server mounts them with its rate
// limits and security headers.
func (h *Handler) Pages() map[string]fiber.Handler {
	pages := map[string]fiber.Handler{
		"GET /hosted/login":                  h.login,
		"POST /hosted/login/identify":        h.identify,
		"POST /hosted/login/password":        h.password,
		"POST /hosted/login/code":            h.sendCode,
		"POST /hosted/login/code/verify":     h.verifyCode,
		"POST /hosted/login/reset":           h.sendReset,
		"POST /hosted/login/reset/verify":    h.reset,
		"GET /hosted/signup":                 h.signupPage,
		"POST /hosted/signup":                h.signup,
		"POST /hosted/signup/verify":         h.completeSignup,
		"POST /hosted/login/directory":       h.directory,
		"POST /hosted/login/sso":             h.sso,
		"POST /hosted/login/organization":    h.organization,
		"POST /hosted/login/mfa":             h.secondFactor,
		"POST /hosted/login/mfa/webauthn":    h.securityKey,
		"POST /hosted/login/passkey":         h.passkey,
		"POST /hosted/login/passkey/options": h.passkeyOptions,
		"POST /hosted/login/mfa/send":        h.sendFactorCode,
		"POST /hosted/login/mfa/continue":    h.continueLogin,
		"POST /hosted/login/password/new":    h.changePassword,
		"GET /hosted/invite":                 h.invite,
		"GET /hosted/fonts/:file":            h.font,
		"POST /hosted/invite":                h.accept,
	}
	h.devicePages(pages)
	h.consentPages(pages)
	return pages
}

// view is the data every page renders with.
type view struct {
	// Lang is the page language (an i18n code); T translates into it,
	// with the operator's custom Texts first.
	Lang                                  string
	Texts                                 i18n.Texts
	Nonce, Title, Subtitle, Error, Notice string
	Brand                                 brand
	Ticket, Email                         string
	// Name is the name typed on the sign-up page.
	Name string
	// Waitlist is the approval token of a sign-up link, carried through the
	// sign-up form (never shown).
	Waitlist    string
	Connection  *identity.ConnectionID
	Connections []federation.ConnectionSummary
	// SignIn is which methods the client offers; zero on pages that do
	// not depend on it.
	SignIn        hosted.SignIn
	Challenge     identity.ChallengeID
	Organizations []authentication.Organization
	// Account is who chooses an organization (name, email, avatar).
	Account authentication.Profile
	Token   string
	Invite  *invitation.Preview
	// Second-factor pages: the authenticator to add (QR as a PNG data URI)
	// and recovery codes shown once.
	Secret        string
	QR            template.URL
	RecoveryCodes []string
	// UserCode and Device: the device approval pages.
	UserCode string
	Device   *oauth.DeviceRequest
	// Factors are the second factors the login accepts (email and sms
	// offer to send a code); EnrollEmail offers enrolling the email address.
	Factors     []string
	EnrollEmail bool
	// RiskChallenge: the MFA page asks for the code emailed because the
	// sign-in looked unusual (email code only).
	RiskChallenge bool
	// Post is the form the "post" page submits to another site (a SAML
	// response to the service provider's ACS).
	Post *PostForm
	// Application is the external client a refusal page describes;
	// NextStep tells its user what to do about it.
	Application *ClientApplication
	NextStep    string
	// Consent is what the consent page asks.
	Consent *ConsentView
	// Test is the test connection result the "test" page shows.
	Test *federation.TestResult
	// TestStart is the test connection link the "test-start" page posts.
	TestStart *federation.TestLink
	// Preview renders a sample for the console's script-less frame: what
	// the page script reveals in a browser with WebAuthn is shown.
	Preview bool
	// Captcha is the widget the page renders (nil: none).
	Captcha *widget
	// Environment, device, pub, passed and unavailable are the journey's
	// risk state (see arm): not rendered.
	Environment identity.EnvironmentID
	device      string
	pub         *risk.PublicCaptcha
	passed      bool
	unavailable bool
	// captchaErr: the CAPTCHA configuration could not be read (credential
	// posts are refused, never let through unchecked).
	captchaErr error
}

// PostForm is a cross-site form post: the action and hidden fields.
type PostForm struct {
	Action string
	Fields [][2]string
}

// Script is whether the page runs a security key or passkey ceremony.
func (v view) Script() bool {
	if v.Preview {
		return false
	}
	return v.Offers("webauthn") || (v.SignIn.Passkey && v.Token == "" && v.Invite == nil)
}

// WebAuthnJS is the ceremony script.
func (v view) WebAuthnJS() template.JS { return template.JS(script) }

// Offers reports whether the login accepts the factor kind.
func (v view) Offers(kind string) bool { return slices.Contains(v.Factors, kind) }

// FactorList is Factors for a hidden field (display hint only: the server
// re-checks every factor it is asked to use).
func (v view) FactorList() string { return strings.Join(v.Factors, ",") }

// T is the page text for key in the page language.
func (v view) T(key string, args ...any) string { return v.Texts.T(v.Lang, key, args...) }

// Dir is the page language's writing direction (ltr or rtl).
func (v view) Dir() string { return i18n.Dir(v.Lang) }

// N is the plural page text for key and count n.
func (v view) N(key string, n int, vars i18n.Vars) string { return v.Texts.N(v.Lang, key, n, vars) }

// V is the page text for key with named placeholders.
func (v view) V(key string, vars i18n.Vars) string { return v.Texts.V(v.Lang, key, vars) }

// language is the language of a page without branding: the browser's, else
// the deployment's default.
func (h *Handler) language(c *fiber.Ctx) string {
	return i18n.Resolve(c.Get(fiber.HeaderAcceptLanguage), h.locale)
}

// render writes the page with a per-response nonce for its inline style.
func render(c *fiber.Ctx, status int, page string, v view) error {
	out, err := document(page, &v)
	if err != nil {
		return err
	}
	// data: images are the server-rendered enrollment QR code; pages with a
	// security key or passkey run the nonce-bound script, which fetches
	// ceremony options from these pages' own origin; the post page's script
	// only submits its form (form-action is left open for it: the action is
	// a registered ACS URL).
	scripts := ""
	if v.Script() {
		scripts = "; script-src 'nonce-" + v.Nonce + "'; connect-src 'self'"
	} else if v.Post != nil {
		scripts = "; script-src 'nonce-" + v.Nonce + "'"
	}
	// A page with a CAPTCHA widget admits its provider's hosts.
	styles := "'nonce-" + v.Nonce + "'"
	if w := v.Captcha; w != nil {
		scripts = w.policy(v.Nonce, v.Script())
		if w.styles != "" {
			styles += " " + w.styles
		}
	}
	// Fonts load only when the theme sets one: IAMKit's own ('self') or a
	// custom https file.
	if v.Brand.FontSrc != "" {
		scripts += "; font-src " + v.Brand.FontSrc
	}
	c.Set("Content-Security-Policy", "default-src 'none'; style-src "+styles+"; img-src https: data:; base-uri 'none'; frame-ancestors 'none'"+scripts)
	c.Set("Cache-Control", "no-store")
	c.Set("Content-Type", fiber.MIMETextHTMLCharsetUTF8)
	return c.Status(status).Send(out)
}

// document renders a page with a fresh nonce (stored in v).
func document(page string, v *view) ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errx.Wrap(err, "generate nonce", errx.TypeInternal)
	}
	v.Nonce = base64.StdEncoding.EncodeToString(nonce)
	if v.Lang == "" {
		v.Lang = i18n.Default
	}
	if v.Brand.Vars == "" {
		v.Brand = brandOf(hosted.Settings{}, "")
	}
	var out bytes.Buffer
	if err := pages[page].ExecuteTemplate(&out, "layout", v); err != nil {
		return nil, errx.Wrap(err, "render hosted page", errx.TypeInternal)
	}
	return out.Bytes(), nil
}

// message renders an error or information page.
func message(c *fiber.Ctx, lang string, status int, title, text string) error {
	return render(c, status, "message", view{Lang: lang, Title: title, Error: text})
}

// problemCodes translates, by code, the errors people can fix themselves;
// problemMessages covers those other modules raise without a code (their
// codes are part of the headless API). Other client errors keep their
// message.
var (
	problemCodes = map[string]string{
		hosted.CodeLoginInvalid:       "hosted.error.login",
		hosted.CodeSSOOnly:            "hosted.error.login_sso",
		hosted.CodeSSONotOffered:      "hosted.error.sso_not_offered",
		hosted.CodeSSOEmail:           "hosted.error.sso_email",
		hosted.CodePasswordRequired:   "hosted.error.password_required",
		hosted.CodeChooseOrganization: "hosted.error.choose_organization",
		hosted.CodeOrganizationChosen: "hosted.error.organization_chosen",
		hosted.CodeFactorRequired:     "hosted.error.factor_required",
		hosted.CodeNoAccess:           "hosted.error.no_access",
		federation.CodeLoginRequired:  "hosted.error.login_required",
		"FACTOR_NOT_ALLOWED":          "hosted.error.factor_not_allowed",
		"LOGIN_EXPIRED":               "hosted.error.login_expired",
		hosted.CodeAttemptsUsed:       "hosted.error.attempts_used",
		"SIGN_IN_METHOD_UNAVAILABLE":  "hosted.error.method_unavailable",
		"METHOD_NOT_ALLOWED":          "hosted.error.method_unavailable",
		"INVALID_CODE":                "hosted.error.mfa_code",
		"MFA_LOCKED":                  "hosted.error.too_many",
		"PASSWORD_CHANGE_REQUIRED":    "hosted.subtitle.password_expired",
		"TOO_MANY_REQUESTS":           "hosted.error.too_many",
		risk.CodeCaptchaRequired:      "hosted.error.captcha",
		"ACCOUNT_EXISTS":              "hosted.error.account_exists",
		"SIGNUP_DISABLED":             "hosted.error.signup_disabled",
		"TERMS_REQUIRED":              "hosted.error.terms_required",
		"SIGNED_UP_NO_ACCESS":         "hosted.error.signed_up_no_access",
		"WAITLIST_TOKEN_INVALID":      "hosted.error.waitlist_token",
		// A usage limit of the environment (users, emails, SMS): the
		// operator's message names the limit, which end users cannot act on.
		"QUOTA_EXCEEDED": "hosted.error.generic",
	}
	problemMessages = map[string]string{
		"invalid credentials or access token":      "hosted.error.credentials",
		"invalid challenge":                        "hosted.error.code",
		"the security key could not be verified":   "hosted.error.key",
		"password must be 12-72 characters long":   "hosted.error.password_length",
		"12-72 byte password required":             "hosted.error.password_length",
		"password is required":                     "hosted.error.password_required",
		"email must be a valid address":            "hosted.error.email",
		"provider did not supply a valid email":    "hosted.error.provider_email",
		"provider email is not verified":           "hosted.error.provider_email",
		"invalid or expired invitation":            "hosted.invitation.invalid",
		"name is required":                         "hosted.error.name_required",
		"name must be at most 200 characters long": "hosted.error.name_length",
		"name must be at most 200 characters":      "hosted.error.name_length",
	}
)

// failed renders a page for an error in lang: client errors show their
// message, an unreachable identity provider gets its own explanation, and
// anything else is logged and shown generically.
func failed(c *fiber.Ctx, v view, err error) (int, string) {
	var e *errx.Error
	if errx.As(err, &e) && e.HTTPStatus >= 400 && e.HTTPStatus < 500 {
		if e.Code == authentication.CodePasswordPolicy {
			return e.HTTPStatus, passwordProblem(v, e)
		}
		if e.Code == hosted.CodeWrongCode {
			remaining, _ := e.Details["remaining"].(int)
			return e.HTTPStatus, v.T("hosted.error.mfa_code") + " " + v.N("hosted.notice.attempts_left", remaining, nil)
		}
		if key, ok := problemCodes[e.Code]; ok {
			return e.HTTPStatus, v.T(key)
		}
		if key, ok := problemMessages[e.Message]; ok {
			return e.HTTPStatus, v.T(key)
		}
		return e.HTTPStatus, e.Message
	}
	if e != nil && e.Code == "PROVIDER_UNAVAILABLE" {
		slog.Warn("hosted login: identity provider unavailable", "path", c.Path(), "err", err)
		return fiber.StatusBadGateway, v.T("hosted.error.provider_unavailable")
	}
	if e != nil && e.Code == "ACTION_FAILED" {
		// An interrupting action target failed (its calls log says why).
		slog.Warn("hosted login: an action failed", "path", c.Path())
		return fiber.StatusBadGateway, v.T("hosted.error.generic")
	}
	slog.Error("hosted login", "path", c.Path(), "err", err)
	return fiber.StatusInternalServerError, v.T("hosted.error.generic")
}

// passwordProblem says which password rule a new password broke.
func passwordProblem(v view, e *errx.Error) string {
	rule, _ := e.Details["rule"].(string)
	if rule == authentication.RuleLength {
		minimum, _ := e.Details["min_length"].(int)
		return v.V("hosted.error.password_between", i18n.Vars{"min": minimum, "max": config.PasswordMaxLength})
	}
	return v.T("hosted.error.password_" + rule)
}

func (h *Handler) request(c *fiber.Ctx) hosted.Request {
	ticket := c.FormValue("ticket")
	if ticket == "" {
		ticket = c.Query("ticket")
	}
	return hosted.Request{Ticket: ticket, Binding: c.Cookies(authorizationCookie)}
}

// base loads the pending authorization's branding for a page; a dead
// authorization ends the journey with an error page.
func (h *Handler) base(c *fiber.Ctx, r hosted.Request) (view, bool, error) {
	page, err := h.flow.Page(c.UserContext(), r, c.FormValue("email"))
	if err != nil {
		lang := h.language(c)
		status, text := failed(c, view{Lang: lang}, err)
		if status == fiber.StatusUnauthorized {
			text = i18n.T(lang, "hosted.expired")
		}
		return view{}, false, message(c, lang, status, i18n.T(lang, "hosted.title.expired"), text)
	}
	v := view{Lang: page.Settings.Negotiate(page.Language, c.Get(fiber.HeaderAcceptLanguage), h.locale), Brand: brandOf(page.Settings, ""), Ticket: r.Ticket, Connections: page.Connections, SignIn: page.SignIn}
	h.word(c, &v, page.Settings.Environment, page.Texts)
	h.arm(c, &v, page.Environment, r.Ticket)
	return v, true, nil
}

// rebrand dresses the next page in the brand of the organization the step
// just settled on (a choice, or the only organization, parked as Chosen):
// base branded the request before the step ran. A failed read keeps the
// brand the request had.
func (h *Handler) rebrand(c *fiber.Ctx, v *view) {
	page, err := h.flow.Page(c.UserContext(), h.request(c), c.FormValue("email"))
	if err != nil {
		return
	}
	v.Brand = brandOf(page.Settings, "")
	h.word(c, v, page.Settings.Environment, page.Texts)
}

func (h *Handler) login(c *fiber.Ctx) error {
	v, ok, err := h.base(c, h.request(c))
	if !ok {
		return err
	}
	// An authorize request that names a connection skips the identifier
	// step, once: the back and start-over links return here, and a failed
	// identity provider must not trap the user (a cookie remembers that the
	// ticket's hint was applied). An unusable hint shows the normal sign-in.
	r := h.request(c)
	if !h.hintApplied(c, r.Ticket) {
		if route, err := h.flow.Hinted(c.UserContext(), r); err == nil && route.Redirect != "" {
			c.Cookie(&fiber.Cookie{Name: hintedCookie, Value: hintMark(r.Ticket), Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: int(config.OAuthAuthorizationTicketTTL.Seconds())})
			return h.federate(c, route.Redirect, route.Binding)
		}
	}
	v.Title = v.T("hosted.title.sign_in")
	v.show(risk.CaptchaLogin)
	return render(c, fiber.StatusOK, "identify", v)
}

// hintMark identifies a ticket in the hinted cookie without carrying it.
func hintMark(ticket string) string {
	sum := sha256.Sum256([]byte(ticket))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// hintApplied reports whether the browser already followed this ticket's
// connection hint.
func (h *Handler) hintApplied(c *fiber.Ctx, ticket string) bool {
	return ticket != "" && c.Cookies(hintedCookie) == hintMark(ticket)
}

func (h *Handler) identify(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title, v.Email = v.T("hosted.title.sign_in"), c.FormValue("email")
	if err := h.solve(c, &v, r.Ticket, risk.CaptchaLogin); err != nil {
		return h.identifyAgain(c, v, err)
	}
	route, err := h.flow.Identify(c.UserContext(), r, v.Email)
	if err != nil {
		status, text := failed(c, v, err)
		v.Error = text
		v.show(risk.CaptchaLogin)
		return render(c, status, "identify", v)
	}
	if route.Redirect != "" {
		return h.federate(c, route.Redirect, route.Binding)
	}
	v.Connection = route.Connection
	if route.Method == federation.ProviderLDAP {
		return render(c, fiber.StatusOK, "directory", v)
	}
	return render(c, fiber.StatusOK, "password", v)
}

// directory checks the password with the organization's LDAP directory.
func (h *Handler) directory(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title, v.Email = v.T("hosted.title.sign_in"), c.FormValue("email")
	connection, _ := identity.ParseConnectionID(c.FormValue("connection_id"))
	v.Connection = &connection
	if err := h.needPass(c, &v, r.Ticket); err != nil {
		return h.identifyAgain(c, v, err)
	}
	result, err := h.flow.Directory(c.UserContext(), r, connection, v.Email, c.FormValue("password"))
	if err != nil {
		return h.retry(c, v, "directory", err)
	}
	return h.result(c, v, result)
}

func (h *Handler) password(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title, v.Email = v.T("hosted.title.sign_in"), c.FormValue("email")
	if err := h.needPass(c, &v, r.Ticket); err != nil {
		return h.identifyAgain(c, v, err)
	}
	result, err := h.flow.Password(c.UserContext(), r, v.Email, c.FormValue("password"))
	if err != nil {
		return h.retry(c, v, "password", err)
	}
	return h.result(c, v, result)
}

func (h *Handler) sendCode(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title, v.Email = v.T("hosted.title.check_email"), c.FormValue("email")
	if err := h.needPass(c, &v, r.Ticket); err != nil {
		return h.identifyAgain(c, v, err)
	}
	v.Challenge, err = h.flow.SendCode(c.UserContext(), r, v.Email)
	if err != nil {
		return h.retry(c, v, "password", err)
	}
	v.Notice = v.T("hosted.notice.code_sent", sentTo(v))
	return render(c, fiber.StatusOK, "code", v)
}

func (h *Handler) verifyCode(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title = v.T("hosted.title.check_email")
	if err := h.needPass(c, &v, r.Ticket); err != nil {
		return h.identifyAgain(c, v, err)
	}
	v.Challenge, _ = identity.ParseChallengeID(c.FormValue("challenge_id"))
	result, err := h.flow.VerifyCode(c.UserContext(), r, v.Challenge, c.FormValue("code"))
	if err != nil {
		return h.retry(c, v, "code", err)
	}
	return h.result(c, v, result)
}

// sentTo names where a code went: the typed email, or for a username the
// account's email without revealing it.
func sentTo(v view) string {
	if strings.Contains(v.Email, "@") {
		return v.Email
	}
	return v.T("hosted.notice.account_email")
}

func (h *Handler) sendReset(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title, v.Email = v.T("hosted.title.reset"), c.FormValue("email")
	if err := h.needPass(c, &v, r.Ticket); err != nil {
		return h.identifyAgain(c, v, err)
	}
	v.Challenge, err = h.flow.SendReset(c.UserContext(), r, v.Email)
	if err != nil {
		return h.retry(c, v, "password", err)
	}
	v.Notice = v.T("hosted.notice.reset_sent", sentTo(v))
	return render(c, fiber.StatusOK, "reset", v)
}

func (h *Handler) reset(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title, v.Email = v.T("hosted.title.reset"), c.FormValue("email")
	if err := h.needPass(c, &v, r.Ticket); err != nil {
		return h.identifyAgain(c, v, err)
	}
	v.Challenge, _ = identity.ParseChallengeID(c.FormValue("challenge_id"))
	if err = h.flow.Reset(c.UserContext(), r, v.Challenge, c.FormValue("code"), c.FormValue("password")); err != nil {
		return h.retry(c, v, "reset", err)
	}
	v.Title, v.Notice = v.T("hosted.title.sign_in"), v.T("hosted.notice.password_changed")
	return render(c, fiber.StatusOK, "password", v)
}

func (h *Handler) sso(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	connection, _ := identity.ParseConnectionID(c.FormValue("connection_id"))
	start, err := h.flow.SSO(c.UserContext(), r, connection)
	if err != nil {
		v.Title = v.T("hosted.title.sign_in")
		return h.retry(c, v, "identify", err)
	}
	return h.federate(c, start.URL, start.Binding)
}

// Federated resumes a hosted login after the federation callback. The
// authorization binding cookie came back with the callback (SameSite=Lax
// top-level navigation).
func (h *Handler) Federated(c *fiber.Ctx, out federation.Outcome, callbackErr error) error {
	r := hosted.Request{Ticket: out.Continuation, Binding: c.Cookies(authorizationCookie)}
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title = v.T("hosted.title.sign_in")
	if callbackErr != nil {
		return h.retry(c, v, "identify", callbackErr)
	}
	result, err := h.flow.Federated(c.UserContext(), r, out.Verified)
	if err != nil {
		return h.retry(c, v, "identify", err)
	}
	return h.result(c, v, result)
}

func (h *Handler) organization(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	organization, _ := identity.ParseOrganizationID(c.FormValue("organization_id"))
	result, err := h.flow.Choose(c.UserContext(), r, organization)
	if err != nil {
		v.Title = v.T("hosted.title.sign_in")
		return h.retry(c, v, "identify", err)
	}
	return h.result(c, v, result)
}

func (h *Handler) secondFactor(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	enrolling := c.FormValue("enrolling") == "true"
	proof := authentication.Proof{Code: c.FormValue("code"), Session: c.FormValue("webauthn_session")}
	if raw := c.FormValue("credential"); raw != "" {
		proof.Credential = json.RawMessage(raw)
	}
	result, err := h.flow.SecondFactor(c.UserContext(), r, proof)
	if err != nil {
		if enrolling && !hosted.Restart(err) {
			return h.enrollPage(c, r, v, err)
		}
		v.Title, v.Subtitle = v.T("hosted.title.mfa"), v.T("hosted.subtitle.mfa")
		v.Factors = factorList(c.FormValue("factors"))
		if c.FormValue("risk") == "true" {
			v.RiskChallenge = true
			v.Title, v.Subtitle = v.T("hosted.title.risk_challenge"), v.T("hosted.subtitle.risk_challenge")
		}
		return h.retry(c, v, "mfa", err)
	}
	return h.result(c, v, result)
}

// factorList reads the factors hidden field back (display only).
func factorList(raw string) []string {
	out := []string{}
	for _, k := range strings.Split(raw, ",") {
		if slices.Contains([]string{"totp", "webauthn", "email", "sms", "recovery"}, k) {
			out = append(out, k)
		}
	}
	return out
}

// securityKey answers the options of the parked login's security key
// prompt (JSON, for webauthn.js).
func (h *Handler) securityKey(c *fiber.Ctx) error {
	out, err := h.flow.SecurityKey(c.UserContext(), h.request(c))
	return h.ceremony(c, out, err)
}

// passkeyOptions answers the options of a passkey sign-in (JSON).
func (h *Handler) passkeyOptions(c *fiber.Ctx) error {
	out, err := h.flow.PasskeyOptions(c.UserContext(), h.request(c))
	return h.ceremony(c, out, err)
}

// ceremony writes ceremony options, or the error in the page language.
func (h *Handler) ceremony(c *fiber.Ctx, out authentication.WebAuthnOptions, err error) error {
	c.Set("Cache-Control", "no-store")
	if err != nil {
		status, text := failed(c, view{Lang: h.language(c)}, err)
		return c.Status(status).JSON(fiber.Map{"error": text})
	}
	return c.JSON(out)
}

// passkey signs in with the browser's passkey assertion.
func (h *Handler) passkey(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	v.Title = v.T("hosted.title.sign_in")
	result, err := h.flow.Passkey(c.UserContext(), r, c.FormValue("webauthn_session"), []byte(c.FormValue("credential")))
	if err != nil {
		return h.retry(c, v, "identify", err)
	}
	return h.result(c, v, result)
}

// sendFactorCode emails or texts a second-factor code, then shows the code
// page with where it went.
func (h *Handler) sendFactorCode(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	result, err := h.flow.SendFactorCode(c.UserContext(), r, c.FormValue("factor"))
	if err != nil {
		if c.FormValue("enrolling") == "true" && !hosted.Restart(err) {
			return h.enrollPage(c, r, v, err)
		}
		v.Title, v.Subtitle = v.T("hosted.title.mfa"), v.T("hosted.subtitle.mfa")
		v.Factors = factorList(c.FormValue("factors"))
		if c.FormValue("risk") == "true" {
			v.RiskChallenge = true
			v.Title, v.Subtitle = v.T("hosted.title.risk_challenge"), v.T("hosted.subtitle.risk_challenge")
		}
		return h.retry(c, v, "mfa", err)
	}
	return h.result(c, v, result)
}

func (h *Handler) enrollPage(c *fiber.Ctx, r hosted.Request, v view, problem error) error {
	enrollment, err := h.flow.Enrollment(c.UserContext(), r)
	if err != nil {
		v.Title = v.T("hosted.title.sign_in")
		return h.retry(c, v, "identify", err)
	}
	status := fiber.StatusOK
	if problem != nil {
		status, v.Error = failed(c, v, problem)
	}
	return h.renderEnroll(c, status, v, enrollment)
}

// renderEnroll shows how the login adds a second factor: an authenticator
// (QR code and key) and/or a code emailed to the address.
func (h *Handler) renderEnroll(c *fiber.Ctx, status int, v view, result hosted.Result) error {
	v.Title, v.EnrollEmail = v.T("hosted.title.enroll"), result.EnrollEmail
	switch {
	case result.Enroll != nil && result.EnrollEmail:
		v.Subtitle = v.T("hosted.subtitle.enroll_choice")
	case result.Enroll != nil:
		v.Subtitle = v.T("hosted.subtitle.enroll")
	default:
		v.Subtitle = v.T("hosted.subtitle.enroll_email")
	}
	if e := result.Enroll; e != nil {
		v.Secret = e.Secret
		if code, err := qr.Encode(e.URI, qr.M); err == nil {
			code.Scale = 4
			v.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()))
		}
	}
	return render(c, status, "enroll", v)
}

func (h *Handler) continueLogin(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	result, err := h.flow.Continue(c.UserContext(), r)
	if err != nil {
		v.Title = v.T("hosted.title.sign_in")
		return h.retry(c, v, "identify", err)
	}
	return h.result(c, v, result)
}

func (h *Handler) changePassword(c *fiber.Ctx) error {
	r := h.request(c)
	v, ok, err := h.base(c, r)
	if !ok {
		return err
	}
	result, err := h.flow.ChangePassword(c.UserContext(), r, c.FormValue("password"))
	if err != nil {
		v.Title, v.Subtitle = v.T("hosted.title.password_expired"), v.T("hosted.subtitle.password_expired")
		return h.retry(c, v, "expired", err)
	}
	return h.result(c, v, result)
}

// result shows the next step or finishes the authorization.
func (h *Handler) result(c *fiber.Ctx, v view, result hosted.Result) error {
	if result.Login == nil {
		h.rebrand(c, &v)
	}
	switch {
	case result.Login != nil:
		err := h.finish(c, v.Ticket, *result.Login)
		if oauth.IsClientRefusal(err) {
			return h.Refusal(c, err)
		}
		return err
	case result.SecondFactor:
		v.Title, v.Subtitle, v.Factors, v.RiskChallenge = v.T("hosted.title.mfa"), v.T("hosted.subtitle.mfa"), result.Factors, result.RiskChallenge
		if result.RiskChallenge {
			v.Title, v.Subtitle = v.T("hosted.title.risk_challenge"), v.T("hosted.subtitle.risk_challenge")
		}
		if s := result.Sent; s != nil {
			v.Notice = v.T("hosted.notice.factor_sent_"+s.Factor, s.Destination)
			if !result.RiskChallenge {
				v.Subtitle = v.T("hosted.subtitle.mfa_code")
			}
		}
		return render(c, fiber.StatusOK, "mfa", v)
	case result.Enroll != nil || result.EnrollEmail:
		return h.renderEnroll(c, fiber.StatusOK, v, result)
	case len(result.RecoveryCodes) > 0:
		v.Title, v.Subtitle, v.RecoveryCodes = v.T("hosted.title.recovery"), v.T("hosted.subtitle.recovery"), result.RecoveryCodes
		return render(c, fiber.StatusOK, "recovery", v)
	case result.PasswordChange:
		v.Title, v.Subtitle = v.T("hosted.title.password_expired"), v.T("hosted.subtitle.password_expired")
		return render(c, fiber.StatusOK, "expired", v)
	}
	v.Title, v.Subtitle, v.Organizations, v.Account = v.T("hosted.title.organization"), v.T("hosted.subtitle.organization"), result.Organizations, result.Account
	return render(c, fiber.StatusOK, "organization", v)
}

// retry shows the page again with the error; single sign-on requirements
// send the user back to the email step, which routes them to SSO.
func (h *Handler) retry(c *fiber.Ctx, v view, page string, err error) error {
	status, text := failed(c, v, err)
	var e *errx.Error
	if errx.As(err, &e) && e.Code == "SSO_REQUIRED" {
		page, text = "identify", v.T("hosted.error.sso_required")
	}
	if hosted.Restart(err) {
		// The parked login is gone (expired or out of attempts): start over.
		page, v.Title, v.Subtitle = "identify", v.T("hosted.title.sign_in"), ""
	}
	v.Error = text
	if page == "identify" {
		v.show(risk.CaptchaLogin)
	}
	return render(c, status, page, v)
}

// identifyAgain returns to the identify page, with the widget when the
// ticket has no pass, for a CAPTCHA that was missing or wrong.
func (h *Handler) identifyAgain(c *fiber.Ctx, v view, err error) error {
	v.Title, v.Subtitle = v.T("hosted.title.sign_in"), ""
	status, text := failed(c, v, err)
	v.Error = text
	v.show(risk.CaptchaLogin)
	return render(c, status, "identify", v)
}

// federate sends the browser to the identity provider with the federation
// binding cookie (the same cookie the headless start sets).
func (h *Handler) federate(c *fiber.Ctx, address, binding string) error {
	c.Cookie(&fiber.Cookie{Name: federationCookie, Value: binding, Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: int(config.FederationStateTTL.Seconds())})
	c.Set("Cache-Control", "no-store")
	return c.Redirect(address, fiber.StatusSeeOther)
}

func (h *Handler) invite(c *fiber.Ctx) error {
	token := c.Query("token")
	preview, err := h.invitations.Preview(c.UserContext(), token)
	if err != nil {
		return h.invalidInvitation(c)
	}
	return h.invitePage(c, token, preview, nil)
}

func (h *Handler) invalidInvitation(c *fiber.Ctx) error {
	lang := h.language(c)
	return message(c, lang, fiber.StatusBadRequest, i18n.T(lang, "hosted.invitation.title"), i18n.T(lang, "hosted.invitation.invalid"))
}

// SignedOut is the page /oauth/end_session shows when it does not redirect
// back to the application: signed out, or why the request was refused. It
// uses the environment's branding and language when the logout named one.
func (h *Handler) SignedOut(c *fiber.Ctx, environment identity.EnvironmentID, problem error) error {
	settings := hosted.Settings{}
	if !environment.IsZero() {
		if s, err := h.queries.Settings(c.UserContext(), environment); err == nil {
			settings = s
		}
	}
	v := view{Lang: h.environmentLanguage(c, settings), Brand: brandOf(settings, "")}
	h.word(c, &v, environment, hosted.TextScope{})
	if problem != nil {
		status, text := failed(c, v, problem)
		v.Title, v.Error = v.T("hosted.title.sign_out_failed"), text
		return render(c, status, "message", v)
	}
	v.Title, v.Notice = v.T("hosted.title.signed_out"), v.T("hosted.signed_out")
	return render(c, fiber.StatusOK, "message", v)
}

// TestResult is the page a test connection sign-in ends on: whether the
// identity provider's answer verified and what a real sign-in would read
// from it. It uses the environment's branding; the values are escaped by
// the template like every page, and no secret ever reaches it.
func (h *Handler) TestResult(c *fiber.Ctx, result federation.TestResult) error {
	settings := hosted.Settings{}
	if s, err := h.queries.Settings(c.UserContext(), result.Environment); err == nil {
		settings = s
	}
	v := view{Lang: h.environmentLanguage(c, settings), Brand: brandOf(settings, ""), Test: &result}
	h.word(c, &v, result.Environment, hosted.TextScope{})
	if result.Success {
		v.Title, v.Notice = v.T("hosted.title.test_success"), v.T("hosted.test.success")
	} else {
		v.Title, v.Error = v.T("hosted.title.test_failed"), v.T("hosted.test.failed")
	}
	return render(c, fiber.StatusOK, "test", v)
}

// TestStart is the page a test connection link opens on: a button that
// posts the ticket, so that only a person starts the sign-in (link scanners
// and prefetchers only ever GET). It reads the environment's branding only;
// the ticket is neither looked up nor shown. The CSP sets no form-action:
// browsers apply it to the redirect that follows the post too, which goes to
// the identity provider.
func (h *Handler) TestStart(c *fiber.Ctx, link federation.TestLink) error {
	settings := hosted.Settings{}
	if s, err := h.queries.Settings(c.UserContext(), link.Environment); err == nil {
		settings = s
	}
	v := view{Lang: h.environmentLanguage(c, settings), Brand: brandOf(settings, ""), TestStart: &link}
	h.word(c, &v, link.Environment, hosted.TextScope{})
	v.Title, v.Subtitle = v.T("hosted.title.test_start"), v.T("hosted.test.start_intro")
	return render(c, fiber.StatusOK, "test-start", v)
}

// environmentLanguage is the configured language (organization, client or
// environment) when enabled, else the browser's, else the deployment's
// default, within the enabled languages.
func (h *Handler) environmentLanguage(c *fiber.Ctx, settings hosted.Settings) string {
	return settings.Negotiate(settings.Preferred(""), c.Get(fiber.HeaderAcceptLanguage), h.locale)
}

func (h *Handler) invitePage(c *fiber.Ctx, token string, preview invitation.Preview, problem error) error {
	settings, err := h.queries.Branded(c.UserContext(), preview.Environment, identity.ClientID{}, preview.Organization)
	if err != nil {
		lang := h.language(c)
		code, text := failed(c, view{Lang: lang}, err)
		return message(c, lang, code, i18n.T(lang, "hosted.invitation.title"), text)
	}
	v := view{Lang: h.environmentLanguage(c, settings), Brand: brandOf(settings, ""), Token: token, Invite: &preview, Name: c.FormValue("name")}
	h.word(c, &v, preview.Environment, hosted.TextScope{Organization: preview.Organization})
	v.Title, v.Subtitle = v.T("hosted.invitation.join", preview.OrganizationName), v.T("hosted.invitation.invited", preview.OrganizationName)
	if preview.SSORequired {
		v.Subtitle += " " + v.T("hosted.invitation.sso")
	}
	status := fiber.StatusOK
	if problem != nil {
		status, v.Error = failed(c, v, problem)
	}
	return render(c, status, "invite", v)
}

func (h *Handler) accept(c *fiber.Ctx) error {
	token := c.FormValue("token")
	preview, err := h.invitations.Preview(c.UserContext(), token)
	if err != nil {
		return h.invalidInvitation(c)
	}
	accepted, err := h.invitations.Accept(c.UserContext(), invitation.Acceptance{Token: token, Name: c.FormValue("name"), Password: c.FormValue("password")})
	if err != nil {
		return h.invitePage(c, token, preview, err)
	}
	settings, err := h.queries.Branded(c.UserContext(), preview.Environment, identity.ClientID{}, preview.Organization)
	if err != nil {
		settings = hosted.Settings{}
	}
	v := view{Lang: h.environmentLanguage(c, settings), Brand: brandOf(settings, "")}
	h.word(c, &v, preview.Environment, hosted.TextScope{Organization: preview.Organization})
	v.Title, v.Notice = v.T("hosted.invitation.accepted"), v.T("hosted.invitation.joined", preview.OrganizationName)
	if accepted.SSORequired {
		v.Notice = v.T("hosted.invitation.joined_sso", preview.OrganizationName)
	}
	return render(c, fiber.StatusOK, "message", v)
}

func (h *Handler) settings(c *fiber.Ctx) error {
	env, _ := identity.ParseEnvironmentID(c.Params("environment"))
	out, err := h.queries.Settings(c.UserContext(), env)
	if err != nil {
		return err
	}
	return c.JSON(out)
}

func (h *Handler) saveSettings(c *fiber.Ctx) error {
	env, _ := identity.ParseEnvironmentID(c.Params("environment"))
	var input hosted.Settings
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	out, err := h.commands.SaveSettings(c.UserContext(), hosted.Mutation{Environment: env, Actor: h.actor(c), Action: c.Method(), Target: c.Path()}, input)
	if err != nil {
		return err
	}
	return c.JSON(out)
}
