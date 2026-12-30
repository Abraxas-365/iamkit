package provhttp

import (
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/provisioning"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/gofiber/fiber/v2"
)

type Control struct {
	commands provisioning.ControlCommands
	queries  provisioning.ControlQueries
	actor    func(*fiber.Ctx) string
}

func NewControl(commands provisioning.ControlCommands, queries provisioning.ControlQueries, actor func(*fiber.Ctx) string) *Control {
	return &Control{commands, queries, actor}
}
func envParam(c *fiber.Ctx) identity.EnvironmentID {
	id, _ := identity.ParseEnvironmentID(c.Params("environment"))
	return id
}
func (h *Control) Register(r fiber.Router) {
	r.Post("/provisioning-credentials", h.issue)
	r.Get("/provisioning-credentials", h.credentials)
	r.Delete("/provisioning-credentials/:id", h.revoke)
	r.Post("/provisioned-identities", h.link)
	r.Put("/provisioning-connections/:connection/profile-mapping", h.setProfileMapping)
}
func (h *Control) mutation(c *fiber.Ctx) provisioning.Mutation {
	return provisioning.Mutation{Environment: envParam(c), Actor: h.actor(c), Action: c.Method(), Target: c.Path()}
}
func (h *Control) issue(c *fiber.Ctx) error {
	var input provisioning.CredentialInput
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	out, err := h.commands.Issue(c.UserContext(), h.mutation(c), input)
	if err != nil {
		return err
	}
	return c.Status(201).JSON(out)
}
func (h *Control) revoke(c *fiber.Ctx) error {
	id, err := identity.ParseCredentialID(c.Params("id"))
	if err != nil {
		return errx.NotFound("resource not found")
	}
	if err := h.commands.Revoke(c.UserContext(), h.mutation(c), id); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Control) link(c *fiber.Ctx) error {
	var input provisioning.Link
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	if err := h.commands.Link(c.UserContext(), h.mutation(c), input); err != nil {
		return err
	}
	return c.SendStatus(204)
}

// setProfileMapping replaces which SCIM attributes fill the profile of the
// connection's users.
func (h *Control) setProfileMapping(c *fiber.Ctx) error {
	id, err := identity.ParseConnectionID(c.Params("connection"))
	if err != nil {
		return errx.NotFound("directory connection not found")
	}
	var input provisioning.MappingInput
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request")
	}
	if err := h.commands.SetProfileMapping(c.UserContext(), h.mutation(c), identity.OrganizationID{}, id, input); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Control) credentials(c *fiber.Ctx) error {
	out, err := h.queries.Credentials(c.UserContext(), envParam(c))
	if err != nil {
		return err
	}
	return c.JSON(out)
}
