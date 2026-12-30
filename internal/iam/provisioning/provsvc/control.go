package provsvc

import (
	"context"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/provisioning"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
)

type Control struct {
	repository provisioning.ControlRepository
	secrets    provisioning.Generator
	schemas    provisioning.Schemas
}

func NewControl(r provisioning.ControlRepository, s provisioning.Generator) *Control {
	return &Control{repository: r, secrets: s}
}

// SetSchemas lets connections map SCIM attributes to the profile attributes
// the user schema marks; without it none can.
func (s *Control) SetSchemas(schemas provisioning.Schemas) { s.schemas = schemas }

func (s *Control) mappable(ctx context.Context, environment identity.EnvironmentID, m user.AttributeMapping) error {
	if len(m) == 0 {
		return nil
	}
	var schema user.Schema
	if s.schemas != nil {
		var err error
		if schema, err = s.schemas.Schema(ctx, environment); err != nil {
			return err
		}
	}
	return schema.CheckMapped(m)
}

func (s *Control) SetProfileMapping(ctx context.Context, m provisioning.Mutation, organization identity.OrganizationID, connection identity.ConnectionID, input provisioning.MappingInput) error {
	if connection.IsZero() {
		return errx.NotFound("resource not found")
	}
	input.ProfileMapping = input.ProfileMapping.Normalized()
	if err := input.Validate(); err != nil {
		return err
	}
	if err := s.mappable(ctx, m.Environment, input.ProfileMapping); err != nil {
		return err
	}
	return s.repository.SetProfileMapping(ctx, m, organization, connection, input.ProfileMapping)
}
func (s *Control) Issue(ctx context.Context, m provisioning.Mutation, input provisioning.CredentialInput) (provisioning.Credential, error) {
	var out provisioning.Credential
	input.ProfileMapping = input.ProfileMapping.Normalized()
	if err := input.Validate(); err != nil {
		return out, err
	}
	if err := s.mappable(ctx, m.Environment, input.ProfileMapping); err != nil {
		return out, err
	}
	ttl, err := identity.ParseTTL(input.ExpiresIn)
	if err != nil {
		return out, err
	}
	create := input.Connection.IsZero()
	if create {
		input.Connection = identity.NewConnectionID()
	}
	raw, hash, err := s.secrets.Generate("ik_scim_")
	if err != nil {
		return out, err
	}
	out = provisioning.Credential{ID: identity.NewCredentialID(), Secret: raw, Expires: time.Now().Add(ttl), Connection: input.Connection}
	return out, s.repository.IssueCredential(ctx, m, input, out, hash, create)
}
func (s *Control) Revoke(ctx context.Context, m provisioning.Mutation, id identity.CredentialID) error {
	if id.IsZero() {
		return errx.Validation("invalid credential")
	}
	return s.repository.RevokeCredential(ctx, m, id)
}
func (s *Control) RevokeOrganization(ctx context.Context, m provisioning.Mutation, organization identity.OrganizationID, id identity.CredentialID) error {
	if id.IsZero() || organization.IsZero() {
		return errx.Validation("invalid credential")
	}
	return s.repository.RevokeOrganizationCredential(ctx, m, organization, id)
}
func (s *Control) Link(ctx context.Context, m provisioning.Mutation, input provisioning.Link) error {
	if err := input.Validate(); err != nil {
		return err
	}
	return s.repository.Link(ctx, m, input)
}
func (s *Control) Credentials(ctx context.Context, environment identity.EnvironmentID) ([]provisioning.CredentialView, error) {
	return s.repository.Credentials(ctx, environment)
}
func (s *Control) OrganizationCredentials(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, page query.Pagination) (query.Paginated[provisioning.CredentialView], error) {
	return s.repository.OrganizationCredentials(ctx, environment, organization, page)
}
