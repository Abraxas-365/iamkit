package hostedhttp

import (
	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/hosted"
	"github.com/gofiber/fiber/v2"
)

// Authorization serves GET /identity/v1/authorize/:ticket: what a custom
// sign-in UI needs to render a pending authorization of its client (the
// ticket /oauth/authorize answered with, read under the browser binding
// cookie, so it is called from the browser with credentials).
func (h *Handler) Authorization(c *fiber.Ctx) error {
	out, err := h.flow.Authorization(c.UserContext(), hosted.Request{Ticket: c.Params("ticket"), Binding: c.Cookies(authorizationCookie)}, c.Get(fiber.HeaderAcceptLanguage))
	if err != nil {
		return err
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(out)
}

// DeviceLookup serves POST /identity/v1/device/lookup, the first step of a
// custom device approval page (a client with device_ui custom): the user
// code the user typed (or the page read from verification_uri_complete's
// user_code) opens the authorization ticket to sign in on, answered like
// GET /identity/v1/authorize/:ticket with a "device" describing what the
// code asks. The browser binding cookie is set with the answer, so the
// page calls it with credentials. Codes that are not live all answer 404
// DEVICE_CODE_INVALID; a client approved on the hosted page answers 403
// DEVICE_UI_HOSTED with hosted_url.
func (h *Handler) DeviceLookup(c *fiber.Ctx) error {
	var body struct {
		UserCode     string `json:"user_code"`
		CaptchaToken string `json:"captcha_token"`
	}
	if err := c.BodyParser(&body); err != nil || body.UserCode == "" {
		return errx.Validation("user_code is required")
	}
	out, binding, err := h.flow.DeviceLookup(c.UserContext(), hosted.DeviceLookup{UserCode: body.UserCode, CaptchaToken: body.CaptchaToken, AcceptLanguage: c.Get(fiber.HeaderAcceptLanguage)})
	if err != nil {
		return err
	}
	c.Cookie(&fiber.Cookie{Name: authorizationCookie, Value: binding, Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: int(config.OAuthAuthorizationTicketTTL.Seconds())})
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(out)
}

// DeviceDeny serves POST /identity/v1/device/deny ("this wasn't me"): the
// device authorization of the ticket {"authorization_ticket"} is refused
// under the browser binding cookie (the device's next poll gets
// access_denied) and the ticket is spent.
func (h *Handler) DeviceDeny(c *fiber.Ctx) error {
	var body struct {
		Ticket string `json:"authorization_ticket"`
	}
	if err := c.BodyParser(&body); err != nil || body.Ticket == "" {
		return errx.Validation("authorization_ticket is required")
	}
	if err := h.flow.DeviceDeny(c.UserContext(), hosted.Request{Ticket: body.Ticket, Binding: c.Cookies(authorizationCookie)}); err != nil {
		return err
	}
	c.Cookie(&fiber.Cookie{Name: authorizationCookie, Value: "", Path: "/", Secure: true, HTTPOnly: true, SameSite: "Lax", MaxAge: -1})
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(fiber.Map{"status": "device_denied"})
}
