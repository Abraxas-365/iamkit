package provpg

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/event/adapters/eventpg"
	"github.com/Abraxas-365/iamkit/internal/iam/provisioning"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
	"github.com/Abraxas-365/iamkit/internal/iam/user/adapters/profilepg"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
)

// IssueCredential creates the credential (and its connection when create) and
// audits it, including any change to the connection's adoption policy.
func (r *Repository) IssueCredential(ctx context.Context, m provisioning.Mutation, input provisioning.CredentialInput, out provisioning.Credential, hash []byte, create bool) error {
	environment := m.Environment
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return failure(err)
	}
	defer tx.Rollback()
	if create {
		_, err = tx.ExecContext(ctx, `INSERT INTO provisioning_connections(id,environment_id,organization_id,name,adopt_existing_members,adopt_scope,map_phone,profile_mapping) VALUES($1,$2,$3,$4,coalesce($5,false),coalesce($6,'any'),coalesce($7,false),$8)`, out.Connection, environment, input.Organization, input.Name, input.AdoptExistingMembers, input.AdoptScope, input.MapPhone, profilepg.Mapping(input.ProfileMapping))
		if err != nil {
			return conflict(err)
		}
	} else if input.AdoptExistingMembers != nil || input.AdoptScope != nil || input.MapPhone != nil || input.ProfileMapping != nil {
		_, err = tx.ExecContext(ctx, `UPDATE provisioning_connections SET adopt_existing_members=coalesce($4,adopt_existing_members),adopt_scope=coalesce($5,adopt_scope),map_phone=coalesce($6,map_phone),profile_mapping=CASE WHEN $7 THEN $8 ELSE profile_mapping END WHERE id=$1 AND environment_id=$2 AND organization_id=$3`, out.Connection, environment, input.Organization, input.AdoptExistingMembers, input.AdoptScope, input.MapPhone, input.ProfileMapping != nil, profilepg.Mapping(input.ProfileMapping))
		if err != nil {
			return failure(err)
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO provisioning_credentials(id,environment_id,organization_id,name,secret_hash,expires_at,connection_id) VALUES($1,$2,$3,$4,$5,$6,$7)`, out.ID, environment, input.Organization, input.Name, hash, out.Expires, out.Connection)
	if err != nil {
		return conflict(err)
	}
	target := m.Target + "/" + out.ID.String()
	if input.AdoptExistingMembers != nil || input.AdoptScope != nil || input.MapPhone != nil {
		target += "?connection=" + out.Connection.String()
	}
	if input.AdoptExistingMembers != nil {
		target += fmt.Sprintf("&adopt_existing_members=%t", *input.AdoptExistingMembers)
	}
	if input.AdoptScope != nil {
		target += "&adopt_scope=" + *input.AdoptScope
	}
	if input.MapPhone != nil {
		target += fmt.Sprintf("&map_phone=%t", *input.MapPhone)
	}
	if input.ProfileMapping != nil {
		err = eventpg.AuditWith(ctx, tx, environment, m.Actor, m.Action, target, map[string]any{"connection_id": out.Connection.String(), "profile_mapping": input.ProfileMapping})
	} else {
		err = eventpg.Audit(ctx, tx, environment, m.Actor, m.Action, target)
	}
	if err != nil {
		return failure(err)
	}
	return failure(tx.Commit())
}

// SetProfileMapping replaces the mapping of a connection, of organization
// when it is set.
func (r *Repository) SetProfileMapping(ctx context.Context, m provisioning.Mutation, organization identity.OrganizationID, connection identity.ConnectionID, mapping user.AttributeMapping) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return failure(err)
	}
	defer tx.Rollback()
	var owner identity.OrganizationID
	err = tx.GetContext(ctx, &owner, `UPDATE provisioning_connections SET profile_mapping=$4 WHERE environment_id=$1 AND id=$2 AND ($3::uuid IS NULL OR organization_id=$3) RETURNING organization_id`, m.Environment, connection, organization, profilepg.Mapping(mapping))
	if errors.Is(err, sql.ErrNoRows) {
		return errx.NotFound("directory connection not found")
	}
	if err != nil {
		return failure(err)
	}
	if err = eventpg.AuditWith(ctx, tx, m.Environment, m.Actor, m.Action, m.Target, map[string]any{"organization_id": owner.String(), "profile_mapping": mapping}); err != nil {
		return failure(err)
	}
	return failure(tx.Commit())
}
func (r *Repository) controlMutation(ctx context.Context, m provisioning.Mutation, query string, args ...any) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return failure(err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return conflict(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return failure(err)
	}
	if n == 0 {
		return errx.NotFound("resource not found")
	}
	if err = eventpg.Audit(ctx, tx, m.Environment, m.Actor, m.Action, m.Target); err != nil {
		return failure(err)
	}
	return failure(tx.Commit())
}
func (r *Repository) RevokeCredential(ctx context.Context, m provisioning.Mutation, id identity.CredentialID) error {
	return r.controlMutation(ctx, m, `UPDATE provisioning_credentials SET revoked_at=now() WHERE environment_id=$1 AND id=$2`, m.Environment, id)
}

// RevokeOrganizationCredential revokes a credential of the organization; a
// credential of another organization (or environment) is not found.
func (r *Repository) RevokeOrganizationCredential(ctx context.Context, m provisioning.Mutation, organization identity.OrganizationID, id identity.CredentialID) error {
	return r.controlMutation(ctx, m, `UPDATE provisioning_credentials SET revoked_at=now() WHERE environment_id=$1 AND organization_id=$2 AND id=$3`, m.Environment, organization, id)
}

// Link attaches an existing member to a connection under a directory anchor.
// It also re-anchors an identity deprovisioned by SCIM DELETE or one anchored
// internally by IAMKit (e.g. an email-valued externalId re-keyed by migration
// 002). A live directory anchor or an anchor used by another user conflicts.
func (r *Repository) Link(ctx context.Context, m provisioning.Mutation, input provisioning.Link) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return failure(err)
	}
	defer tx.Rollback()
	var member bool
	if err = tx.GetContext(ctx, &member, `SELECT EXISTS(SELECT 1 FROM provisioning_connections p JOIN memberships m ON m.environment_id=p.environment_id AND m.organization_id=p.organization_id WHERE p.environment_id=$1 AND p.id=$2 AND m.user_id=$3)`, m.Environment, input.Connection, input.User); err != nil {
		return failure(err)
	}
	if !member {
		return errx.NotFound("resource not found")
	}
	res, err := tx.ExecContext(ctx, `UPDATE provisioned_identities SET external_id=$4,external_id_source='client',deprovisioned_at=NULL,updated_at=now(),version=version+1 WHERE environment_id=$1 AND connection_id=$2 AND user_id=$3 AND (deprovisioned_at IS NOT NULL OR external_id_source='derived')`, m.Environment, input.Connection, input.User, input.External)
	if err != nil {
		return conflict(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err = tx.ExecContext(ctx, `INSERT INTO provisioned_identities(connection_id,environment_id,user_id,external_id,origin) VALUES($2,$1,$3,$4,'linked')`, m.Environment, input.Connection, input.User, input.External); err != nil {
			return conflict(err)
		}
	}
	if err = eventpg.AuditSubject(ctx, tx, m.Environment, m.Actor, m.Action, m.Target, input.User.String(), map[string]any{"user_id": input.User.String(), "connection_id": input.Connection.String()}); err != nil {
		return failure(err)
	}
	return failure(tx.Commit())
}
func (r *Repository) Credentials(ctx context.Context, environment identity.EnvironmentID) ([]provisioning.CredentialView, error) {
	var rows []struct {
		ID           identity.CredentialID   `db:"id"`
		Name         string                  `db:"name"`
		Organization identity.OrganizationID `db:"organization_id"`
		OrgName      string                  `db:"organization_name"`
		Connection   identity.ConnectionID   `db:"connection_id"`
		ConnName     string                  `db:"connection_name"`
		Expires      time.Time               `db:"expires_at"`
		Revoked      *time.Time              `db:"revoked_at"`
		Adopt        bool                    `db:"adopt_existing_members"`
		AdoptScope   string                  `db:"adopt_scope"`
		MapPhone     bool                    `db:"map_phone"`
		Profile      profilepg.Mapping       `db:"profile_mapping"`
	}
	if err := r.db.SelectContext(ctx, &rows, `SELECT k.id,k.name,k.organization_id,o.name AS organization_name,k.connection_id,c.name AS connection_name,k.expires_at,k.revoked_at,c.adopt_existing_members,c.adopt_scope,c.map_phone,c.profile_mapping FROM provisioning_credentials k JOIN provisioning_connections c ON c.id=k.connection_id AND c.environment_id=k.environment_id JOIN organizations o ON o.id=k.organization_id AND o.environment_id=k.environment_id WHERE k.environment_id=$1 ORDER BY k.id`, environment); err != nil {
		return nil, failure(err)
	}
	out := make([]provisioning.CredentialView, 0, len(rows))
	for _, row := range rows {
		out = append(out, provisioning.CredentialView{ID: row.ID, Name: row.Name, Organization: row.Organization, OrganizationName: row.OrgName, Connection: row.Connection, ConnectionName: row.ConnName, Expires: row.Expires, Revoked: row.Revoked, Adopt: row.Adopt, AdoptScope: row.AdoptScope, MapPhone: row.MapPhone, ProfileMapping: user.AttributeMapping(row.Profile)})
	}
	return out, nil
}

// OrganizationCredentials pages one organization's credentials in the
// database; hashes never leave it.
func (r *Repository) OrganizationCredentials(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, page query.Pagination) (query.Paginated[provisioning.CredentialView], error) {
	out := query.Paginated[provisioning.CredentialView]{Items: []provisioning.CredentialView{}, Page: query.Page{Limit: page.Limit, Offset: page.Offset}}
	if err := r.db.GetContext(ctx, &out.Page.Total, `SELECT count(*) FROM provisioning_credentials WHERE environment_id=$1 AND organization_id=$2`, environment, organization); err != nil {
		return out, failure(err)
	}
	var rows []struct {
		ID           identity.CredentialID   `db:"id"`
		Name         string                  `db:"name"`
		Organization identity.OrganizationID `db:"organization_id"`
		OrgName      string                  `db:"organization_name"`
		Connection   identity.ConnectionID   `db:"connection_id"`
		ConnName     string                  `db:"connection_name"`
		Expires      time.Time               `db:"expires_at"`
		Revoked      *time.Time              `db:"revoked_at"`
		Adopt        bool                    `db:"adopt_existing_members"`
		AdoptScope   string                  `db:"adopt_scope"`
		MapPhone     bool                    `db:"map_phone"`
		Profile      profilepg.Mapping       `db:"profile_mapping"`
	}
	if err := r.db.SelectContext(ctx, &rows, `SELECT k.id,k.name,k.organization_id,o.name AS organization_name,k.connection_id,c.name AS connection_name,k.expires_at,k.revoked_at,c.adopt_existing_members,c.adopt_scope,c.map_phone,c.profile_mapping FROM provisioning_credentials k JOIN provisioning_connections c ON c.id=k.connection_id AND c.environment_id=k.environment_id JOIN organizations o ON o.id=k.organization_id AND o.environment_id=k.environment_id WHERE k.environment_id=$1 AND k.organization_id=$2 ORDER BY k.id LIMIT $3 OFFSET $4`, environment, organization, page.Limit, page.Offset); err != nil {
		return out, failure(err)
	}
	for _, row := range rows {
		out.Items = append(out.Items, provisioning.CredentialView{ID: row.ID, Name: row.Name, Organization: row.Organization, OrganizationName: row.OrgName, Connection: row.Connection, ConnectionName: row.ConnName, Expires: row.Expires, Revoked: row.Revoked, Adopt: row.Adopt, AdoptScope: row.AdoptScope, MapPhone: row.MapPhone, ProfileMapping: user.AttributeMapping(row.Profile)})
	}
	return out, nil
}

var _ provisioning.ControlRepository = (*Repository)(nil)
