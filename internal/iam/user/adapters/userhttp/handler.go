package userhttp

import (
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/httpx"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
	"github.com/gofiber/fiber/v2"
)

type Handler struct {
	commands user.Commands
	queries  user.Queries
	actor    func(*fiber.Ctx) string
	validate Validate // nil: no self-service routes
	phones   user.PhoneCommands
	// imports admits imports and asserted fields (password_hash,
	// email_verified) on create; nil admits them (operator routes).
	imports func(*fiber.Ctx) error
}

func New(commands user.Commands, queries user.Queries, actor func(*fiber.Ctx) string) *Handler {
	return &Handler{commands: commands, queries: queries, actor: actor}
}

// GuardImports makes POST /users/import, and POST /users with
// password_hash or email_verified, pass check first (/api/v1:
// iam:users:import).
func (h *Handler) GuardImports(check func(*fiber.Ctx) error) { h.imports = check }

func (h *Handler) admitImport(c *fiber.Ctx) error {
	if h.imports == nil {
		return nil
	}
	return h.imports(c)
}
func env(c *fiber.Ctx) identity.EnvironmentID {
	id, _ := identity.ParseEnvironmentID(c.Params("environment"))
	return id
}
func (h *Handler) Register(r fiber.Router) {
	r.Post("/users", h.Create)
	r.Post("/users/import", h.Import)
	r.Get("/users", h.List)
	r.Get("/users/:id", h.Find)
	r.Patch("/users/:id", h.Update)
	r.Delete("/users/:id", h.Suspend)
	r.Delete("/users/:id/permanent", h.Delete)
	r.Post("/users/:id/unlock", h.Unlock)
	r.Post("/users/:id/revoke-sessions", h.RevokeSessions)
	r.Post("/users/:id/require-password-change", h.RequirePasswordChange)
	r.Post("/users/:id/deactivate", h.Suspend)
	r.Post("/users/:id/reactivate", h.Reactivate)
	r.Get("/users/:id/metadata/:key", h.Metadata)
	r.Put("/users/:id/metadata/:key", h.SetMetadata)
	r.Delete("/users/:id/metadata/:key", h.DeleteMetadata)
	r.Patch("/users/:id/profile", h.UpdateProfile)
	h.RegisterSchema(r)
}

// RegisterSchema mounts the environment's user schema routes.
func (h *Handler) RegisterSchema(r fiber.Router) {
	r.Get("/user-schema", h.Schema)
	r.Put("/user-schema", h.SaveSchema)
	r.Delete("/user-schema", h.DeleteSchema)
}

// Create creates a user. Operators may also send metadata, profile (checked
// against the user schema; without it the user starts with an empty profile)
// and, for migrations, password_hash (an existing hash to keep, exclusive
// with password, no password policy) and email_verified; on /api/v1 those two
// also need iam:users:import.
func (h *Handler) Create(c *fiber.Ctx) error {
	var input user.Create
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request body")
	}
	if input.PasswordHash != "" || input.EmailVerified {
		if err := h.admitImport(c); err != nil {
			return err
		}
	}
	id, err := h.commands.Create(c.UserContext(), env(c), input)
	if err != nil {
		return err
	}
	return c.Status(201).JSON(fiber.Map{"id": id})
}

// Import creates up to 100 users in one call, each row on its own:
// password_hash keeps a password from another system, email_verified and
// metadata are stored as sent, profile is checked against the user schema.
// Answers 200 with a result per row (id or error) even when some rows fail;
// 400 for no rows, more than 100 rows or a malformed body. On /api/v1 it
// also needs iam:users:import.
func (h *Handler) Import(c *fiber.Ctx) error {
	if err := h.admitImport(c); err != nil {
		return err
	}
	var input user.ImportRequest
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request body")
	}
	result, err := h.commands.Import(c.UserContext(), env(c), input.Users)
	if err != nil {
		return err
	}
	return c.JSON(result)
}
func (h *Handler) List(c *fiber.Ctx) error {
	filter := user.Filter{State: user.State(c.Query("state")), Kind: user.Kind(c.Query("kind")), ExternalID: c.Query("external_id")}
	if raw := c.Query("home_organization_id"); raw != "" {
		org, err := identity.ParseOrganizationID(raw)
		if err != nil {
			return errx.Validation("home_organization_id must be a valid UUID")
		}
		filter.HomeOrganization = org
	}
	users, err := h.queries.List(c.UserContext(), env(c), filter, httpx.PaginationFromCtx(c))
	if err != nil {
		return err
	}
	type summary struct {
		ID               identity.UserID          `json:"id"`
		Kind             user.Kind                `json:"kind"`
		Email            string                   `json:"email"`
		Name             string                   `json:"name"`
		Username         string                   `json:"username"`
		ExternalID       string                   `json:"external_id"`
		HomeOrganization *identity.OrganizationID `json:"home_organization_id"`
		AvatarURL        string                   `json:"avatar_url"`
		Locale           string                   `json:"locale"`
		Active           bool                     `json:"active"`
		State            user.State               `json:"state"`
		LastSignedInAt   *time.Time               `json:"last_signed_in_at"`
	}
	out := make([]summary, 0, len(users.Items))
	for _, u := range users.Items {
		out = append(out, summary{u.ID, u.Kind, u.Email, u.Name, u.Username, u.ExternalID, u.HomeOrganization, u.AvatarURL, u.Locale, u.Active, u.State, u.LastSignedInAt})
	}
	return c.JSON(query.Paginated[summary]{Items: out, Page: users.Page})
}
func (h *Handler) Find(c *fiber.Ctx) error {
	id, err := identity.ParseUserID(c.Params("id"))
	if err != nil {
		return errx.NotFound("resource not found")
	}
	u, err := h.queries.Find(c.UserContext(), env(c), id)
	if err != nil {
		return err
	}
	return c.JSON(u)
}
func (h *Handler) Update(c *fiber.Ctx) error {
	var input user.Update
	if err := c.BodyParser(&input); err != nil {
		return errx.Validation("invalid request body")
	}
	id, err := identity.ParseUserID(c.Params("id"))
	if err != nil {
		return errx.Validation("invalid user id")
	}
	m := user.Mutation{Environment: env(c), Actor: h.actor(c), Action: c.Method(), Target: c.Path()}
	if err := h.commands.Update(c.UserContext(), m, id, input); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Handler) Suspend(c *fiber.Ctx) error {
	id, err := identity.ParseUserID(c.Params("id"))
	if err != nil {
		return errx.NotFound("resource not found")
	}
	m := user.Mutation{Environment: env(c), Actor: h.actor(c), Target: id.String()}
	if err := h.commands.Deactivate(c.UserContext(), m, id); err != nil {
		return err
	}
	return c.SendStatus(204)
}

// Reactivate lifts a suspension.
func (h *Handler) Reactivate(c *fiber.Ctx) error {
	id, err := identity.ParseUserID(c.Params("id"))
	if err != nil {
		return errx.NotFound("resource not found")
	}
	m := user.Mutation{Environment: env(c), Actor: h.actor(c), Target: id.String()}
	if err := h.commands.Reactivate(c.UserContext(), m, id); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Handler) Delete(c *fiber.Ctx) error {
	id, err := identity.ParseUserID(c.Params("id"))
	if err != nil {
		return errx.NotFound("resource not found")
	}
	m := user.Mutation{Environment: env(c), Actor: h.actor(c), Action: c.Method(), Target: c.Path()}
	if err := h.commands.Delete(c.UserContext(), m, id); err != nil {
		return err
	}
	return c.SendStatus(204)
}
func (h *Handler) Unlock(c *fiber.Ctx) error {
	id, err := identity.ParseUserID(c.Params("id"))
	if err != nil {
		return errx.NotFound("resource not found")
	}
	m := user.Mutation{Environment: env(c), Actor: h.actor(c), Target: c.Path()}
	if err := h.commands.Unlock(c.UserContext(), m, id); err != nil {
		return err
	}
	return c.SendStatus(204)
}

// SessionsRevoked answers how many sessions RevokeSessions ended.
type SessionsRevoked struct {
	Revoked int `json:"revoked"`
}

// RevokeSessions signs the user out everywhere: every live session ends
// (refresh fails; JWT access tokens stay valid until they expire).
func (h *Handler) RevokeSessions(c *fiber.Ctx) error {
	id, err := identity.ParseUserID(c.Params("id"))
	if err != nil {
		return errx.NotFound("resource not found")
	}
	m := user.Mutation{Environment: env(c), Actor: h.actor(c), Target: c.Path()}
	n, err := h.commands.RevokeSessions(c.UserContext(), m, id)
	if err != nil {
		return err
	}
	return c.JSON(SessionsRevoked{Revoked: n})
}

// RequirePasswordChange makes the user's next password sign-in choose a
// new password.
func (h *Handler) RequirePasswordChange(c *fiber.Ctx) error {
	id, err := identity.ParseUserID(c.Params("id"))
	if err != nil {
		return errx.NotFound("resource not found")
	}
	m := user.Mutation{Environment: env(c), Actor: h.actor(c), Target: c.Path()}
	if err := h.commands.RequirePasswordChange(c.UserContext(), m, id); err != nil {
		return err
	}
	return c.SendStatus(204)
}
