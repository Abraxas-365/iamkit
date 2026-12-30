package usersvc

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/usage"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
)

type Service struct {
	repository user.Repository
	passwords  user.PasswordHasher
	hashes     user.PasswordHashes // nil: password_hash is refused
	policy     user.PasswordPolicy // nil checks only the length
	schemas    user.SchemaValidator
	actions    user.Actions
	quota      user.Quota
}

// SetQuota enforces the environment's users limit on Create.
func (s *Service) SetQuota(q user.Quota) { s.quota = q }

func New(repository user.Repository, passwords user.PasswordHasher, schemas user.SchemaValidator) *Service {
	return &Service{repository: repository, passwords: passwords, schemas: schemas}
}

// SetPasswordPolicy makes new passwords follow the environment's policy.
func (s *Service) SetPasswordPolicy(p user.PasswordPolicy) { s.policy = p }

// SetPasswordHashes enables Create.PasswordHash: the hash must pass the
// checker (supported format, cost caps).
func (s *Service) SetPasswordHashes(h user.PasswordHashes) { s.hashes = h }

// Event origins of user.created.
const (
	originAPI    = "api"
	originImport = "import"
)

func (s *Service) Create(ctx context.Context, environment identity.EnvironmentID, input user.Create) (identity.UserID, error) {
	if err := input.Validate(); err != nil {
		return identity.UserID{}, err
	}
	return s.create(ctx, environment, input, originAPI)
}

// Import creates every row on its own: a failure never stops the others.
func (s *Service) Import(ctx context.Context, environment identity.EnvironmentID, rows []user.Create) (user.ImportResult, error) {
	if len(rows) == 0 {
		return user.ImportResult{}, errx.Validation("users must have at least one row")
	}
	if len(rows) > user.MaxImportRows {
		return user.ImportResult{}, errx.Validation("users must have at most 100 rows")
	}
	out := user.ImportResult{Results: make([]user.ImportRowResult, 0, len(rows))}
	for i, row := range rows {
		id, err := s.createRow(ctx, environment, row)
		if err != nil {
			out.Failed++
			out.Results = append(out.Results, user.ImportRowResult{Index: i, Error: rowError(err)})
			continue
		}
		out.Created++
		out.Results = append(out.Results, user.ImportRowResult{Index: i, ID: &id})
	}
	return out, nil
}

// createRow validates and creates one import row.
func (s *Service) createRow(ctx context.Context, environment identity.EnvironmentID, row user.Create) (identity.UserID, error) {
	if err := row.Validate(); err != nil {
		return identity.UserID{}, err
	}
	return s.create(ctx, environment, row, originImport)
}

// rowError is the public form of a row's failure: errx errors keep their
// code and message; anything else is a generic internal error.
func rowError(err error) *user.ImportRowError {
	var e *errx.Error
	if errx.As(err, &e) && e.HTTPStatus < 500 {
		return &user.ImportRowError{Code: e.Code, Message: e.Message}
	}
	return &user.ImportRowError{Code: "INTERNAL", Message: "internal server error"}
}

func (s *Service) create(ctx context.Context, environment identity.EnvironmentID, input user.Create, origin string) (identity.UserID, error) {
	// input is validated by the callers (Create, Import).
	input.PasswordHash = strings.TrimSpace(input.PasswordHash)
	if input.PasswordHash != "" {
		if s.hashes == nil {
			return identity.UserID{}, errx.Business("password hash import is not available")
		}
		if err := s.hashes.CheckHash(input.PasswordHash); err != nil {
			return identity.UserID{}, err
		}
	}
	if !input.NoProfile() {
		schema, err := s.repository.Schema(ctx, environment)
		if err != nil {
			return identity.UserID{}, err
		}
		if input.Profile, err = s.patchProfile(nil, input.Profile, schema, nil); err != nil {
			return identity.UserID{}, err
		}
	}
	if s.quota != nil {
		if err := s.quota.Admit(ctx, environment, usage.LimitUsers); err != nil {
			return identity.UserID{}, err
		}
	}
	input, err := s.beforeCreate(ctx, environment, input)
	if err != nil {
		return identity.UserID{}, err
	}
	input.ExternalID, _ = identity.ExternalID(input.ExternalID) // validated
	id := identity.NewUserID()
	if input.Kind == user.KindMachine {
		input.AvatarURL, _ = identity.AvatarURL(input.AvatarURL) // validated
		return id, s.repository.Create(ctx, environment, id, input, "", origin)
	}
	input.Kind = user.KindHuman
	input.Email, _ = identity.Email(input.Email)             // validated
	input.AvatarURL, _ = identity.AvatarURL(input.AvatarURL) // validated
	input.Username, _ = identity.Username(input.Username)
	input.Locale, _ = identity.Locale(input.Locale) // validated
	hash := input.PasswordHash
	if input.Password != "" {
		if err = s.checkPassword(ctx, environment, input.HomeOrganization, input.Password); err != nil {
			return identity.UserID{}, err
		}
		hash, err = s.passwords.Hash(input.Password)
		if err != nil {
			return identity.UserID{}, err
		}
	}
	input.Password, input.PasswordHash = "", ""
	return id, s.repository.Create(ctx, environment, id, input, hash, origin)
}

// checkPassword applies the environment's policy, tightened by the home
// organization's requirements: creating the user makes it a member there.
func (s *Service) checkPassword(ctx context.Context, environment identity.EnvironmentID, home identity.OrganizationID, password string) error {
	if s.policy != nil && !home.IsZero() {
		return s.policy.CheckMemberPassword(ctx, environment, home, password)
	}
	if s.policy != nil {
		return s.policy.CheckPassword(ctx, environment, password)
	}
	if len(password) < config.PasswordMinLength {
		return errx.Validation("password must be 12-72 characters long")
	}
	return nil
}
func (s *Service) List(ctx context.Context, environment identity.EnvironmentID, filter user.Filter, page query.Pagination) (query.Paginated[user.User], error) {
	if err := filter.Validate(); err != nil {
		return query.Paginated[user.User]{}, err
	}
	filter.ExternalID, _ = identity.ExternalID(filter.ExternalID) // validated
	return s.repository.List(ctx, environment, filter, page)
}
func (s *Service) Find(ctx context.Context, environment identity.EnvironmentID, id identity.UserID) (user.User, error) {
	if id.IsZero() {
		return user.User{}, errx.NotFound("resource not found")
	}
	return s.repository.Find(ctx, environment, id)
}
func (s *Service) Update(ctx context.Context, mutation user.Mutation, id identity.UserID, input user.Update) error {
	if id.IsZero() {
		return errx.Validation("invalid user update")
	}
	input = input.Normalize()
	if err := input.Validate(); err != nil {
		return err
	}
	input, err := s.beforeUpdate(ctx, mutation.Environment, id, input)
	if err != nil {
		return err
	}
	if input.Phone != nil || input.PhoneVerified != nil || input.Username != nil || input.Locale != nil || input.OTPEnabled != nil {
		current, err := s.repository.Find(ctx, mutation.Environment, id)
		if err != nil {
			return err
		}
		if current.Kind == user.KindMachine && ((input.Phone != nil && *input.Phone != "") || (input.PhoneVerified != nil && *input.PhoneVerified) || (input.Username != nil && *input.Username != "") || (input.Locale != nil && *input.Locale != "") || (input.OTPEnabled != nil && *input.OTPEnabled)) {
			return errx.Validation("machine users have no phone, username, locale or second factor")
		}
	}
	return s.repository.Update(ctx, mutation, id, input)
}
func (s *Service) Deactivate(ctx context.Context, m user.Mutation, id identity.UserID) error {
	if id.IsZero() {
		return errx.NotFound("resource not found")
	}
	m.Action = user.ActionDeactivated
	return s.repository.SetActive(ctx, m, id, false)
}
func (s *Service) Reactivate(ctx context.Context, m user.Mutation, id identity.UserID) error {
	if id.IsZero() {
		return errx.NotFound("resource not found")
	}
	m.Action = user.ActionReactivated
	return s.repository.SetActive(ctx, m, id, true)
}
func (s *Service) Delete(ctx context.Context, m user.Mutation, id identity.UserID) error {
	if id.IsZero() {
		return errx.NotFound("resource not found")
	}
	return s.repository.Delete(ctx, m, id)
}
func (s *Service) Unlock(ctx context.Context, m user.Mutation, id identity.UserID) error {
	if id.IsZero() {
		return errx.NotFound("resource not found")
	}
	m.Action = user.ActionUnlocked
	return s.repository.Unlock(ctx, m, id)
}
func (s *Service) RevokeSessions(ctx context.Context, m user.Mutation, id identity.UserID) (int, error) {
	if id.IsZero() {
		return 0, errx.NotFound("resource not found")
	}
	m.Action = user.ActionSessionsRevoked
	return s.repository.RevokeSessions(ctx, m, id)
}
func (s *Service) RequirePasswordChange(ctx context.Context, m user.Mutation, id identity.UserID) error {
	if id.IsZero() {
		return errx.NotFound("resource not found")
	}
	m.Action = user.ActionPasswordChangeRequired
	return s.repository.RequirePasswordChange(ctx, m, id)
}

func (s *Service) Metadata(ctx context.Context, environment identity.EnvironmentID, id identity.UserID, key string) (json.RawMessage, error) {
	if err := identity.MetadataKey(key); err != nil {
		return nil, err
	}
	u, err := s.Find(ctx, environment, id)
	if err != nil {
		return nil, err
	}
	value, ok := identity.MetadataValue(u.Metadata, key)
	if !ok {
		return nil, errx.NotFound("metadata key not found")
	}
	return value, nil
}

func (s *Service) SetMetadata(ctx context.Context, m user.Mutation, id identity.UserID, key string, value json.RawMessage) error {
	if id.IsZero() {
		return errx.NotFound("resource not found")
	}
	if err := identity.MetadataKey(key); err != nil {
		return err
	}
	m.Action = user.ActionMetadataSet
	return s.repository.EditMetadata(ctx, m, id, func(current json.RawMessage) (json.RawMessage, error) {
		return identity.SetMetadata(current, key, value)
	})
}

func (s *Service) DeleteMetadata(ctx context.Context, m user.Mutation, id identity.UserID, key string) error {
	if id.IsZero() {
		return errx.NotFound("resource not found")
	}
	if err := identity.MetadataKey(key); err != nil {
		return err
	}
	m.Action = user.ActionMetadataDeleted
	return s.repository.EditMetadata(ctx, m, id, func(current json.RawMessage) (json.RawMessage, error) {
		out, found, err := identity.DeleteMetadata(current, key)
		if err == nil && !found {
			err = errx.NotFound("metadata key not found")
		}
		return out, err
	})
}

// patchProfile merges patch into current (limited to allowed keys when
// not nil) and checks the result against schema.
func (s *Service) patchProfile(current, patch json.RawMessage, schema user.Schema, allowed []string) (json.RawMessage, error) {
	next, err := user.MergeProfile(current, patch, allowed)
	if err != nil {
		return nil, err
	}
	if schema.Version > 0 {
		if err = s.schemas.Validate(schema.Schema, next); err != nil {
			return nil, err
		}
	}
	return next, nil
}

func (s *Service) UpdateProfile(ctx context.Context, m user.Mutation, id identity.UserID, patch json.RawMessage) (json.RawMessage, error) {
	if id.IsZero() {
		return nil, errx.NotFound("resource not found")
	}
	m.Action = user.ActionProfileUpdated
	return s.repository.EditProfile(ctx, m, id, func(current json.RawMessage, schema user.Schema) (json.RawMessage, error) {
		return s.patchProfile(current, patch, schema, nil)
	})
}

func (s *Service) UpdateOwnProfile(ctx context.Context, m user.Mutation, id identity.UserID, patch json.RawMessage) (user.OwnProfile, error) {
	var properties []user.Property
	m.Action = user.ActionProfileUpdated
	profile, err := s.repository.EditProfile(ctx, m, id, func(current json.RawMessage, schema user.Schema) (json.RawMessage, error) {
		var err error
		var next json.RawMessage
		next, properties, err = s.patchOwnProfile(current, patch, schema)
		return next, err
	})
	if err != nil {
		return user.OwnProfile{}, err
	}
	return user.SelfView(profile, properties), nil
}

// patchOwnProfile is patchProfile for a change the user makes: only
// x-iamkit-self: write properties, checked against user.SelfSchema.
func (s *Service) patchOwnProfile(current, patch json.RawMessage, schema user.Schema) (json.RawMessage, []user.Property, error) {
	if schema.Version == 0 {
		return nil, nil, errx.Forbidden("the environment has no user schema")
	}
	properties, err := user.Properties(schema.Schema)
	if err != nil {
		return nil, nil, err
	}
	writable := user.WritableProperties(properties)
	// A self change keeps every property the user may not write, so the
	// stored profile tells which of those are unset.
	if schema.Schema, err = user.SelfSchema(schema.Schema, current, writable); err != nil {
		return nil, nil, err
	}
	next, err := s.patchProfile(current, patch, schema, writable)
	return next, properties, err
}

func (s *Service) SignupProfile(ctx context.Context, environment identity.EnvironmentID, profile json.RawMessage) (json.RawMessage, error) {
	schema, err := s.repository.Schema(ctx, environment)
	if err != nil {
		return nil, err
	}
	next, _, err := s.patchOwnProfile(nil, profile, schema)
	return next, err
}

func (s *Service) Schema(ctx context.Context, environment identity.EnvironmentID) (user.Schema, error) {
	return s.repository.Schema(ctx, environment)
}

func (s *Service) SaveSchema(ctx context.Context, m user.Mutation, schema json.RawMessage) (user.SchemaSaved, error) {
	if len(schema) > identity.MetadataMaxSize*2 {
		return user.SchemaSaved{}, errx.Validation("schema must be at most 64 KiB")
	}
	if _, err := user.Properties(schema); err != nil {
		return user.SchemaSaved{}, err
	}
	if err := s.schemas.Check(schema); err != nil {
		return user.SchemaSaved{}, err
	}
	m.Action = user.ActionSchemaUpdated
	saved, err := s.repository.SaveSchema(ctx, m, schema)
	if err != nil {
		return user.SchemaSaved{}, err
	}
	profiles, err := s.repository.Profiles(ctx, m.Environment)
	if err != nil {
		return user.SchemaSaved{}, err
	}
	out := user.SchemaSaved{Schema: saved}
	for _, row := range profiles {
		if s.schemas.Validate(saved.Schema, row.Profile) != nil {
			out.NonConforming++
		}
	}
	return out, nil
}

func (s *Service) DeleteSchema(ctx context.Context, m user.Mutation) error {
	m.Action = user.ActionSchemaDeleted
	return s.repository.DeleteSchema(ctx, m)
}

// annotated returns the profile and schema properties of a user.
func (s *Service) annotated(ctx context.Context, environment identity.EnvironmentID, id identity.UserID) (json.RawMessage, []user.Property, error) {
	schema, err := s.repository.Schema(ctx, environment)
	if err != nil || schema.Version == 0 {
		return nil, nil, err
	}
	properties, err := user.Properties(schema.Schema)
	if err != nil {
		return nil, nil, err
	}
	profile, err := s.repository.Profile(ctx, environment, id)
	return profile, properties, err
}

func (s *Service) OwnProfile(ctx context.Context, environment identity.EnvironmentID, id identity.UserID) (user.OwnProfile, error) {
	profile, properties, err := s.annotated(ctx, environment, id)
	if err != nil {
		return user.OwnProfile{}, err
	}
	return user.SelfView(profile, properties), nil
}

func (s *Service) Claims(ctx context.Context, environment identity.EnvironmentID, id identity.UserID, scopes []string) (map[string]json.RawMessage, error) {
	profileScope, phoneScope := slices.Contains(scopes, "profile"), slices.Contains(scopes, "phone")
	out := map[string]json.RawMessage{}
	if !profileScope && !phoneScope {
		return out, nil
	}
	found, err := s.repository.Find(ctx, environment, id)
	if err != nil {
		return nil, err
	}
	if phoneScope && found.Phone != "" {
		out["phone_number"], _ = json.Marshal(found.Phone)
		out["phone_number_verified"], _ = json.Marshal(found.PhoneVerified)
	}
	if !profileScope {
		return out, nil
	}
	profile, properties, err := s.annotated(ctx, environment, id)
	if err != nil {
		return nil, err
	}
	if found.AvatarURL != "" {
		out["picture"], _ = json.Marshal(found.AvatarURL)
	}
	if found.Username != "" {
		out["preferred_username"], _ = json.Marshal(found.Username)
	}
	if found.Locale != "" {
		out["locale"], _ = json.Marshal(found.Locale)
	}
	maps.Copy(out, user.ClaimedProfile(profile, properties))
	return out, nil
}

func (s *Service) ProfileClaims(ctx context.Context, environment identity.EnvironmentID, id identity.UserID) (map[string]json.RawMessage, error) {
	profile, properties, err := s.annotated(ctx, environment, id)
	if err != nil {
		return nil, err
	}
	return user.ClaimedProfile(profile, properties), nil
}

var _ user.Commands = (*Service)(nil)
var _ user.Queries = (*Service)(nil)
