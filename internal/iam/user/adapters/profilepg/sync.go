// Package profilepg is the shared SQL that lays an identity provider's
// attributes over a user's profile. Single sign-on (fedpg) and SCIM (provpg)
// call it inside their own transaction, like eventpg.
package profilepg

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/event"
	"github.com/Abraxas-365/iamkit/internal/iam/event/adapters/eventpg"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/jmoiron/sqlx"
)

// Sources of a sync, the event's data.source.
const (
	SourceSSO  = "sso"
	SourceSCIM = "scim"
)

// Sync is one connection's report about one user.
type Sync struct {
	Environment  identity.EnvironmentID
	Organization identity.OrganizationID
	Connection   identity.ConnectionID
	User         identity.UserID
	// Actor of the event: the user signing in, or the SCIM credential.
	Actor  string
	Source string
	// Values by profile attribute; null clears one, absent leaves it.
	Values map[string]json.RawMessage
}

func failure(err error) error {
	if err == nil {
		return nil
	}
	return errx.Wrap(err, "profile sync failed", errx.TypeInternal)
}

// Apply writes s.Values into the user's profile and records
// user.profile_synced when something changed or was refused. Only the user's
// home organization writes: a profile is one per user, so another
// organization's provider would overwrite its data. Single sign-on also needs
// an active membership there and leaves alone what a working SCIM directory
// of that organization maps for the user. No value ever fails the caller.
func Apply(ctx context.Context, tx *sqlx.Tx, validator user.SchemaValidator, s Sync) error {
	if len(s.Values) == 0 || validator == nil || s.Organization.IsZero() {
		return nil
	}
	schema, err := marked(ctx, tx, s.Environment)
	if err != nil || schema.Version == 0 {
		return err
	}
	var current []byte
	err = tx.GetContext(ctx, &current, `SELECT u.profile FROM users u WHERE u.environment_id=$1 AND u.id=$2 AND u.home_organization_id=$3 AND u.kind='human'
		AND EXISTS(SELECT 1 FROM memberships m WHERE m.environment_id=u.environment_id AND m.organization_id=$3 AND m.user_id=u.id AND (m.active OR $4)) FOR UPDATE OF u`,
		s.Environment, s.User, s.Organization, s.Source == SourceSCIM)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return failure(err)
	}
	values := s.Values
	if s.Source == SourceSSO {
		if values, err = undirected(ctx, tx, s); err != nil {
			return err
		}
	}
	result, err := user.SyncProfile(current, schema, values, validator)
	if err != nil {
		// The stored schema was checked when saved; signing in must not
		// depend on it.
		slog.ErrorContext(ctx, "profile sync skipped", "environment_id", s.Environment.String(), "error", err)
		return nil
	}
	if len(result.Changed) == 0 && len(result.Skipped) == 0 {
		return nil
	}
	// The record_changes trigger would copy the old and new values into the
	// next event about the user. Events only name these attributes, so what it
	// recorded here is dropped; changes recorded before wait for their own
	// event.
	var pending string
	if err = tx.GetContext(ctx, &pending, `SELECT coalesce(current_setting('iamkit.changes',true),'')`); err != nil {
		return failure(err)
	}
	if len(result.Changed) > 0 {
		if _, err = tx.ExecContext(ctx, `UPDATE users SET profile=$3::jsonb WHERE environment_id=$1 AND id=$2`, s.Environment, s.User, string(result.Profile)); err != nil {
			return failure(err)
		}
	}
	if err = setChanges(ctx, tx, ""); err != nil {
		return err
	}
	if err = eventpg.Emit(ctx, tx, s.Environment, s.Actor, event.UserProfileSynced, event.Subject{Kind: "user", ID: s.User.String()}, map[string]any{
		"user_id": s.User.String(), "organization_id": s.Organization.String(), "connection_id": s.Connection.String(),
		"source": s.Source, "attributes": result.Changed, "skipped": result.Skipped,
	}); err != nil {
		return err
	}
	return setChanges(ctx, tx, pending)
}

func setChanges(ctx context.Context, tx *sqlx.Tx, pending string) error {
	_, err := tx.ExecContext(ctx, `SELECT set_config('iamkit.changes',$1,true)`, pending)
	return failure(err)
}

// undirected drops the values a SCIM directory of the organization manages
// for the user: one that provisioned them and still has a live credential.
func undirected(ctx context.Context, tx *sqlx.Tx, s Sync) (map[string]json.RawMessage, error) {
	var managed []string
	err := tx.SelectContext(ctx, &managed, `SELECT DISTINCT k.name FROM provisioning_connections c
		JOIN provisioned_identities i ON i.connection_id=c.id AND i.environment_id=c.environment_id AND i.user_id=$3 AND i.deprovisioned_at IS NULL
		CROSS JOIN LATERAL jsonb_object_keys(c.profile_mapping) AS k(name)
		WHERE c.environment_id=$1 AND c.organization_id=$2
			AND EXISTS(SELECT 1 FROM provisioning_credentials p WHERE p.connection_id=c.id AND p.environment_id=c.environment_id AND p.revoked_at IS NULL AND p.expires_at>now())`,
		s.Environment, s.Organization, s.User)
	if err != nil {
		return nil, failure(err)
	}
	out := make(map[string]json.RawMessage, len(s.Values))
	for name, value := range s.Values {
		out[name] = value
	}
	for _, name := range managed {
		delete(out, name)
	}
	return out, nil
}

func marked(ctx context.Context, q sqlx.QueryerContext, environment identity.EnvironmentID) (user.Schema, error) {
	var schema user.Schema
	err := sqlx.GetContext(ctx, q, &schema, `SELECT schema,version,updated_at FROM user_schemas WHERE environment_id=$1`, environment)
	if errors.Is(err, sql.ErrNoRows) {
		return user.Schema{}, nil
	}
	return schema, failure(err)
}

// Marked is the part of a mapping the environment's schema still marks
// x-iamkit-idp.
func Marked(ctx context.Context, q sqlx.QueryerContext, environment identity.EnvironmentID, m user.AttributeMapping) (user.AttributeMapping, error) {
	if len(m) == 0 {
		return nil, nil
	}
	schema, err := marked(ctx, q, environment)
	if err != nil {
		return nil, err
	}
	properties, err := schema.IdPProperties()
	if err != nil {
		return nil, nil // see Apply
	}
	out := user.AttributeMapping{}
	for _, p := range properties {
		if source, ok := m[p.Name]; ok {
			out[p.Name] = source
		}
	}
	return out, nil
}

// Mapping stores a user.AttributeMapping as jsonb; it reads as never nil.
type Mapping user.AttributeMapping

func (m Mapping) Value() (driver.Value, error) {
	if len(m) == 0 {
		return "{}", nil
	}
	raw, err := json.Marshal(map[string]string(m))
	return string(raw), err
}

func (m *Mapping) Scan(src any) error {
	*m = Mapping{}
	switch v := src.(type) {
	case nil:
		return nil
	case []byte:
		return json.Unmarshal(v, m)
	case string:
		return json.Unmarshal([]byte(v), m)
	}
	return fmt.Errorf("profile mapping: unsupported type %T", src)
}
