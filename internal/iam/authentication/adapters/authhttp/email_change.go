package authhttp

import (
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/gofiber/fiber/v2"
)

// StartEmailChange is POST /identity/v1/me/email {"email"}: emails a code to
// the new address and answers 202 with the masked destination. Needs the
// sign-in policy's allow_email_change and a recent sign-in.
func (h *Tokens) StartEmailChange(c *fiber.Ctx) error {
	var input struct {
		sessionSelf
		authentication.EmailChangeRequest
	}
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	token, err := h.accountToken(c, input.sessionSelf)
	if err != nil {
		return err
	}
	out, err := h.account.StartEmailChange(c.UserContext(), token, input.EmailChangeRequest)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.Status(202).JSON(out)
}

// ConfirmEmailChange is POST /identity/v1/me/email/verify {"code"}: the
// address becomes the user's verified email. The current session stays, the
// others end, social identities are unlinked and the old address is told.
func (h *Tokens) ConfirmEmailChange(c *fiber.Ctx) error {
	var input struct {
		sessionSelf
		authentication.EmailChangeCode
	}
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	token, err := h.accountToken(c, input.sessionSelf)
	if err != nil {
		return err
	}
	out, err := h.account.ConfirmEmailChange(c.UserContext(), token, input.EmailChangeCode)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(out)
}

// accountToken authenticates the caller of an account change: environment
// and audience come from the body, else from the query.
func (h *Tokens) accountToken(c *fiber.Ctx, self sessionSelf) (authentication.Token, error) {
	if self.Environment == "" {
		self.Environment = c.Query("environment_id")
	}
	if self.Audience == "" {
		self.Audience = c.Query("audience")
	}
	token, err := h.selfToken(c, self.Environment, self.Audience)
	if err == nil && h.account == nil {
		err = errx.NotFound("resource not found")
	}
	return token, err
}
