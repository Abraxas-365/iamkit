package fedhttp

import (
	"net/url"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/httpx"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/federation"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/gofiber/fiber/v2"
)

type Handler struct {
	commands federation.Commands
	queries  federation.Queries
	flows    federation.Flows
	actor    func(*fiber.Ctx) string
	respond  func(*fiber.Ctx, authentication.Result) error
	hosted   func(*fiber.Ctx, federation.Outcome, error) error
	captcha  authentication.Captcha
	logout   federation.LogoutFlows
	// form renders an auto-submitted POST (hostedhttp.Handler.PostForm).
	form func(c *fiber.Ctx, environment identity.EnvironmentID, action string, fields [][2]string) error
	// signedOut renders the hosted signed-out page (hostedhttp.Handler.SignedOut).
	signedOut func(c *fiber.Ctx, environment identity.EnvironmentID, problem error) error
	// testPage renders a test connection result (hostedhttp.Handler.TestResult).
	testPage func(c *fiber.Ctx, result federation.TestResult) error
	// testStart renders the interstitial of a test link (hostedhttp.Handler.TestStart).
	testStart func(c *fiber.Ctx, link federation.TestLink) error
}

// TestStart sets the page a test connection link opens on (set in
// bootstrap; without it the link answers 404).
func (h *Handler) TestStart(page func(c *fiber.Ctx, link federation.TestLink) error) {
	h.testStart = page
}

// TestResult sets the page that shows a test connection result (set in
// bootstrap; without it the result is JSON).
func (h *Handler) TestResult(page func(c *fiber.Ctx, result federation.TestResult) error) {
	h.testPage = page
}

// SignedOut sets the page shown when a single logout ends without a
// redirect (set in bootstrap).
func (h *Handler) SignedOut(page func(c *fiber.Ctx, environment identity.EnvironmentID, problem error) error) {
	h.signedOut = page
}

// Logout sets the SAML single logout flows and the page that posts an
// HTTP-POST message (set in bootstrap; nil flows = 404).
func (h *Handler) Logout(flows federation.LogoutFlows, form func(c *fiber.Ctx, environment identity.EnvironmentID, action string, fields [][2]string) error) {
	h.logout, h.form = flows, form
}

// Captcha gates the LDAP login behind the environment's headless CAPTCHA
// (nil: none); set by the composition root.
func (h *Handler) Captcha(captcha authentication.Captcha) { h.captcha = captcha }

func New(commands federation.Commands, queries federation.Queries, flows federation.Flows, actor func(*fiber.Ctx) string, respond func(*fiber.Ctx, authentication.Result) error) *Handler {
	return &Handler{commands: commands, queries: queries, flows: flows, actor: actor, respond: respond}
}

// Continue sets where callbacks of hosted login starts resume. The hosted
// login module is assembled after federation, so the composition root sets
// it once both exist.
func (h *Handler) Continue(hosted func(*fiber.Ctx, federation.Outcome, error) error) {
	h.hosted = hosted
}
func env(c *fiber.Ctx) identity.EnvironmentID {
	id, _ := identity.ParseEnvironmentID(c.Params("environment"))
	return id
}
func (h *Handler) Register(e fiber.Router) {
	e.Post("/federation-connections", h.create)
	e.Get("/federation-connections", h.list)
	e.Get("/federation-connections/login-clients", h.loginClients)
	e.Get("/federation-connections/:id", h.find)
	e.Patch("/federation-connections/:id", h.update)
	e.Get("/federation-connections/:id/identities", h.identities)
	e.Delete("/federation-connections/:id", h.disable)
	e.Post("/federation-connections/:id/enable", h.enable)
	e.Post("/federation-connections/:id/test", h.test)
	e.Post("/external-identities", h.link)
	e.Delete("/external-identities/:connection/:user", h.unlink)
}

// loginClients lists the OAuth clients an IdP-initiated sign-in of an
// organization can go to (options.idp_initiated_client_id). Query:
// organization_id (required), search, limit, offset.
func (h *Handler) loginClients(c *fiber.Ctx) error {
	organization, err := identity.ParseOrganizationID(c.Query("organization_id"))
	if err != nil {
		return errx.Validation("organization_id must be a valid UUID")
	}
	out, err := h.queries.LoginClients(c.UserContext(), env(c), organization, httpx.PaginationFromCtx(c))
	if err != nil {
		return err
	}
	return c.JSON(out)
}
func (h *Handler) mutation(c *fiber.Ctx) federation.Mutation {
	return federation.Mutation{Environment: env(c), Actor: h.actor(c), Action: c.Method(), Target: c.Path()}
}
func (h *Handler) create(c *fiber.Ctx) error {
	var input federation.ConnectionInput
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	id, err := h.commands.Create(c.UserContext(), h.mutation(c), input)
	if err != nil {
		return err
	}
	return c.Status(201).JSON(fiber.Map{"id": id})
}
func (h *Handler) update(c *fiber.Ctx) error {
	id, err := identity.ParseConnectionID(c.Params("id"))
	if err != nil {
		return errx.NotFound("federation connection not found")
	}
	var input federation.ConnectionUpdate
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	if err := h.commands.Update(c.UserContext(), h.mutation(c), id, input); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Handler) link(c *fiber.Ctx) error {
	var input struct {
		Connection identity.ConnectionID `json:"connection_id"`
		User       identity.UserID       `json:"user_id"`
		Subject    string                `json:"subject"`
	}
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	if err := h.commands.Link(c.UserContext(), h.mutation(c), input.Connection, input.User, input.Subject); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Handler) disable(c *fiber.Ctx) error {
	id, err := identity.ParseConnectionID(c.Params("id"))
	if err != nil {
		return errx.Validation("invalid connection id")
	}
	if err := h.commands.Disable(c.UserContext(), h.mutation(c), id); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Handler) enable(c *fiber.Ctx) error {
	id, err := identity.ParseConnectionID(c.Params("id"))
	if err != nil {
		return errx.Validation("invalid connection id")
	}
	if err := h.commands.Enable(c.UserContext(), h.mutation(c), id); err != nil {
		return err
	}
	return c.SendStatus(204)
}

// test issues the one-time link of a test sign-in of the connection.
func (h *Handler) test(c *fiber.Ctx) error {
	id, err := identity.ParseConnectionID(c.Params("id"))
	if err != nil {
		return errx.NotFound("federation connection not found")
	}
	out, err := h.commands.IssueTest(c.UserContext(), h.mutation(c), id)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(out)
}

// StartTest spends the ticket of a test connection link (POST, form field
// ticket) and sends the browser to the identity provider; the callback then
// shows the result (Callback). Spending needs a POST because link scanners
// and prefetchers fetch GET links: the GET (TestStartPage) only renders the
// button that posts here. The response never echoes the ticket.
func (h *Handler) StartTest(c *fiber.Ctx) error {
	environment, connection, err := testLink(c)
	if err != nil {
		return err
	}
	// The ticket is a form field only: never read from the query of a POST.
	out, err := h.flows.StartTest(c.UserContext(), environment, connection, string(c.Request().PostArgs().Peek("ticket")))
	if err != nil {
		return err
	}
	c.Cookie(&fiber.Cookie{Name: "__Host-iamkit-federation", Value: out.Binding, Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: int(config.FederationStateTTL.Seconds())})
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	return c.Redirect(out.URL, fiber.StatusSeeOther)
}

// TestStartPage is the GET of a test connection link: an interstitial with
// a button that posts the ticket to StartTest. It spends nothing and reads
// nothing about the ticket (only its shape is checked), so scanners that
// open the link neither burn it nor learn whether it is valid.
func (h *Handler) TestStartPage(c *fiber.Ctx) error {
	environment, connection, err := testLink(c)
	if err != nil {
		return err
	}
	ticket := c.Query("ticket")
	if !strings.HasPrefix(ticket, federation.TestPrefix) || len(ticket) > 128 {
		return errx.Unauthorized("invalid or expired test connection link")
	}
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	view := federation.TestLink{Environment: environment, Connection: connection, Ticket: ticket}
	if h.testStart == nil {
		return errx.NotFound("not found")
	}
	return h.testStart(c, view)
}

// testLink reads the environment and connection of a test link's path.
func testLink(c *fiber.Ctx) (identity.EnvironmentID, identity.ConnectionID, error) {
	environment, err := identity.ParseEnvironmentID(c.Params("environment"))
	if err != nil {
		return environment, identity.ConnectionID{}, errx.Unauthorized("invalid or expired test connection link")
	}
	connection, err := identity.ParseConnectionID(c.Params("connection"))
	if err != nil {
		return environment, connection, errx.Unauthorized("invalid or expired test connection link")
	}
	return environment, connection, nil
}
func (h *Handler) list(c *fiber.Ctx) error {
	var filter federation.ConnectionFilter
	if raw := c.Query("organization_id"); raw != "" {
		org, err := identity.ParseOrganizationID(raw)
		if err != nil {
			return errx.Validation("organization_id must be a valid UUID")
		}
		filter.Organization = org
	}
	filter.Scope = c.Query("scope")
	out, err := h.queries.List(c.UserContext(), env(c), filter, httpx.PaginationFromCtx(c))
	if err != nil {
		return err
	}
	return c.JSON(out)
}
func (h *Handler) find(c *fiber.Ctx) error {
	id, err := identity.ParseConnectionID(c.Params("id"))
	if err != nil {
		return errx.NotFound("connection not found")
	}
	out, err := h.queries.Connection(c.UserContext(), env(c), id)
	if err != nil {
		return err
	}
	return c.JSON(out)
}
func (h *Handler) identities(c *fiber.Ctx) error {
	id, err := identity.ParseConnectionID(c.Params("id"))
	if err != nil {
		return errx.NotFound("connection not found")
	}
	out, err := h.queries.Identities(c.UserContext(), env(c), id, httpx.PaginationFromCtx(c))
	if err != nil {
		return err
	}
	return c.JSON(out)
}
func (h *Handler) unlink(c *fiber.Ctx) error {
	conn, err := identity.ParseConnectionID(c.Params("connection"))
	if err != nil {
		return errx.Validation("invalid connection id")
	}
	user, err := identity.ParseUserID(c.Params("user"))
	if err != nil {
		return errx.Validation("invalid user id")
	}
	if err := h.commands.Unlink(c.UserContext(), h.mutation(c), conn, user); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Handler) Start(c *fiber.Ctx) error {
	var input struct {
		authentication.Context
		Connection identity.ConnectionID `json:"connection_id"`
		// return_to + code_challenge: the callback redirects there with a
		// federation_result to redeem at /federation/result.
		federation.Return
	}
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	out, err := h.flows.Start(c.UserContext(), input.Context, input.Connection, input.Return)
	if err != nil {
		return err
	}
	c.Cookie(&fiber.Cookie{Name: "__Host-iamkit-federation", Value: out.Binding, Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: int(config.FederationStateTTL.Seconds())})
	c.Set("Cache-Control", "no-store")
	return c.JSON(fiber.Map{"authorization_url": out.URL})
}
func (h *Handler) Callback(c *fiber.Ctx) error {
	out, err := h.flows.Callback(c.UserContext(), c.Query("code"), c.Query("state"), c.Cookies("__Host-iamkit-federation"))
	if out.Test != nil && err == nil {
		// A test sign-in: show what the provider sent, nothing else.
		c.Cookie(&fiber.Cookie{Name: "__Host-iamkit-federation", Value: "", Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: -1})
		c.Set("Cache-Control", "no-store")
		c.Set("Referrer-Policy", "no-referrer")
		if h.testPage == nil {
			return c.JSON(fiber.Map{"success": out.Test.Success, "error": out.Test.Error})
		}
		return h.testPage(c, *out.Test)
	}
	if out.Hosted() && h.hosted != nil {
		c.Cookie(&fiber.Cookie{Name: "__Host-iamkit-federation", Value: "", Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: -1})
		return h.hosted(c, out, err)
	}
	if out.ReturnTo != "" {
		c.Cookie(&fiber.Cookie{Name: "__Host-iamkit-federation", Value: "", Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: -1})
		return returnTo(c, out.ReturnTo, out.Result, err)
	}
	if err != nil {
		return err
	}
	c.Cookie(&fiber.Cookie{Name: "__Host-iamkit-federation", Value: "", Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: -1})
	return h.respond(c, authentication.Result{Issued: out.Issued, MFA: out.MFA})
}

// returnTo sends the browser back to the custom sign-in UI with the
// one-time federation_result, or with error (the errx code) and
// error_description when the callback failed after the state was read.
func returnTo(c *fiber.Ctx, to, result string, failure error) error {
	target, err := url.Parse(to)
	if err != nil {
		return errx.Validation("invalid return_to")
	}
	q := target.Query()
	if failure != nil {
		code, message := "FEDERATION_FAILED", "single sign-on failed"
		var e *errx.Error
		if errx.As(failure, &e) && e.HTTPStatus < 500 {
			code, message = e.Code, e.Message
		}
		q.Set("error", code)
		q.Set("error_description", message)
	} else {
		q.Set("federation_result", result)
	}
	target.RawQuery = q.Encode()
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	return c.Redirect(target.String(), fiber.StatusSeeOther)
}

// Result redeems the federation_result a callback handed to a custom
// sign-in UI with the verifier of the start's code_challenge; it answers
// like /identity/v1/login.
func (h *Handler) Result(c *fiber.Ctx) error {
	var input struct {
		Result   string `json:"federation_result"`
		Verifier string `json:"code_verifier"`
	}
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	out, err := h.flows.Redeem(c.UserContext(), input.Result, input.Verifier)
	if err != nil {
		return err
	}
	return h.respond(c, out)
}

// CallbackForm serves Apple's form_post callback. The binding cookies are
// SameSite=Lax, so a cross-site POST does not carry them; a 303 to the GET
// callback (a top-level navigation) does.
func (h *Handler) CallbackForm(c *fiber.Ctx) error {
	q := url.Values{}
	for _, key := range []string{"code", "state", "error"} {
		if v := c.FormValue(key); v != "" {
			q.Set(key, v)
		}
	}
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	return c.Redirect("/identity/v1/federation/callback?"+q.Encode(), fiber.StatusSeeOther)
}

// ACS is the SAML assertion consumer service (HTTP-POST binding). Like
// CallbackForm, the cross-site POST carries no binding cookie, so the
// response is parked for its RelayState and a 303 hands its one-time
// handle to the GET callback, which the browser sends with the cookie.
func (h *Handler) ACS(c *fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	state := c.FormValue("RelayState")
	if !strings.HasPrefix(state, "ik_state_") {
		// No pending login: an IdP-initiated response, which only ever
		// leads to the application's sign-in endpoint.
		to, err := h.flows.IdPInitiated(c.UserContext(), c.FormValue("SAMLResponse"), state)
		if err != nil {
			return err
		}
		return c.Redirect(to, fiber.StatusSeeOther)
	}
	handle, err := h.flows.Assertion(c.UserContext(), state, c.FormValue("SAMLResponse"))
	if err != nil {
		return err
	}
	q := url.Values{"code": {handle}, "state": {state}}
	return c.Redirect("/identity/v1/federation/callback?"+q.Encode(), fiber.StatusSeeOther)
}

// SAMLMetadata serves a SAML connection's service provider metadata; its
// URL is the service provider's entity ID.
func (h *Handler) SAMLMetadata(c *fiber.Ctx) error {
	environment, err := identity.ParseEnvironmentID(c.Params("environment"))
	if err != nil {
		return errx.NotFound("SAML connection not found")
	}
	connection, err := identity.ParseConnectionID(c.Params("connection"))
	if err != nil {
		return errx.NotFound("SAML connection not found")
	}
	out, err := h.flows.SAMLMetadata(c.UserContext(), environment, connection)
	if err != nil {
		return err
	}
	c.Set("Content-Type", "application/samlmetadata+xml")
	c.Set("Cache-Control", "public, max-age=300")
	return c.Send(out)
}

// DirectoryLogin signs in with a password the organization's LDAP
// directory checks (Discovery.Provider "ldap"); it answers like
// /identity/v1/login.
func (h *Handler) DirectoryLogin(c *fiber.Ctx) error {
	var input struct {
		authentication.Context
		Connection identity.ConnectionID `json:"connection_id"`
		Email      string                `json:"email"`
		Password   string                `json:"password"`
		// CaptchaToken answers the environment's headless CAPTCHA; DeviceID
		// is the client's device identifier (risk signals).
		CaptchaToken string `json:"captcha_token"`
		DeviceID     string `json:"device_id"`
	}
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	ctx, err := authentication.HeadlessRequest(c.UserContext(), h.captcha, input.EnvironmentID, risk.CaptchaLogin, input.CaptchaToken, input.DeviceID)
	if err != nil {
		return err
	}
	out, err := h.flows.Directory(ctx, input.Context, input.Connection, input.Email, input.Password)
	if err != nil {
		return err
	}
	return h.respond(c, out)
}

// Discover serves POST /identity/v1/discover: which login method an email
// should use. The answer depends only on the email's domain.
func (h *Handler) Discover(c *fiber.Ctx) error {
	var input struct {
		Environment identity.EnvironmentID `json:"environment_id"`
		Email       string                 `json:"email"`
	}
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	out, err := h.flows.Discover(c.UserContext(), input.Environment, input.Email)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(out)
}
