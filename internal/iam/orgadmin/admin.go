// Package orgadmin lets an organization's own administrators manage it
// through /api/v1/environments/:environment/organizations/:organization/admin.
// They hold organization-bound permissions (authorization.OrgPermissions) in
// a token issued in that organization; the service checks every command
// against them and against the anti-escalation rules, then delegates to the
// user, organization, authorization, invitation and federation modules.
package orgadmin

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/authorization"
	"github.com/Abraxas-365/iamkit/internal/iam/organization"
	"github.com/Abraxas-365/iamkit/internal/iam/provisioning"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
)

// Principal is an organization administrator acting in their organization.
// Action and Target describe the request for the audit trail.
type Principal struct {
	Environment  identity.EnvironmentID
	Organization identity.OrganizationID
	User         identity.UserID
	// SetupLink is set (and User zero) for the bearer of a setup link: the
	// customer's IT administrator, who has no account.
	SetupLink   identity.SetupLinkID
	Permissions []string
	Action      string
	Target      string
}

// Has reports whether the principal holds the permission.
func (p Principal) Has(permission string) bool { return slices.Contains(p.Permissions, permission) }

// Require refuses a principal without the permission.
func (p Principal) Require(permission string) error {
	if !p.Has(permission) {
		return errx.Forbidden("missing permission: " + permission)
	}
	return nil
}

// Actor is the audit actor: the administrator's user ID, or the setup
// link's ID (actor kind setup_link).
func (p Principal) Actor() string {
	if !p.SetupLink.IsZero() {
		return p.SetupLink.String()
	}
	return p.User.String()
}

// Setup reports whether the principal is a setup link's bearer. Such
// principals reach only what their intents grant.
func (p Principal) Setup() bool { return !p.SetupLink.IsZero() }

// RequireAccount refuses setup-link bearers: reads every permission-holding
// user may do but that are not part of any setup intent (branding, password
// policy) stay out of a link's reach.
func (p Principal) RequireAccount() error {
	if p.Setup() {
		return errx.Forbidden("not available through a setup link")
	}
	return nil
}

// Owner reports whether the principal holds every organization permission
// (what the org_owner role grants). Setup links never do: their bearers
// cannot mint further access.
func (p Principal) Owner() bool {
	if p.Setup() {
		return false
	}
	for _, permission := range authorization.OrgPermissions {
		if !p.Has(permission) {
			return false
		}
	}
	return true
}

// RequireOwner refuses principals that do not hold every organization
// permission.
func (p Principal) RequireOwner() error {
	if !p.Owner() {
		return errx.Forbidden("only organization owners manage setup links")
	}
	return nil
}

// Settings are the organization fields its administrators may change;
// activation and metadata stay with operators.
type Settings struct {
	Name            *string  `json:"name"`
	MFARequired     *bool    `json:"mfa_required"`
	MFAForFederated *bool    `json:"mfa_for_federated"`
	AllowPassword   *bool    `json:"allow_password"`
	AllowEmailCode  *bool    `json:"allow_email_code"`
	AllowSocial     *bool    `json:"allow_social"`
	AllowPasskey    *bool    `json:"allow_passkey"`
	AllowedFactors  []string `json:"allowed_factors"`
	// DomainJoin and DomainJoinGroup: see organization.Organization. The
	// group's roles must be ones the administrator may assign themselves
	// (orgadminsvc.UpdateSettings), as for an invitation into a group.
	DomainJoin      *bool             `json:"domain_join"`
	DomainJoinGroup *identity.GroupID `json:"domain_join_group_id"`
}

// Update is the organization update the settings make.
func (s Settings) Update() organization.Update {
	return organization.Update{Name: s.Name, MFARequired: s.MFARequired, MFAForFederated: s.MFAForFederated,
		AllowPassword: s.AllowPassword, AllowEmailCode: s.AllowEmailCode, AllowSocial: s.AllowSocial,
		AllowPasskey: s.AllowPasskey, AllowedFactors: s.AllowedFactors, DomainJoin: s.DomainJoin, DomainJoinGroup: s.DomainJoinGroup}
}

func (s Settings) Validate() error { return s.Update().Validate() }

// NewUser creates a user homed in the organization (and a member of it).
type NewUser struct {
	Email     string `json:"email"`
	Name      string `json:"name"`
	Password  string `json:"password"`
	Username  string `json:"username"`
	AvatarURL string `json:"avatar_url"`
	Locale    string `json:"locale"`
}

// Create is the user create for the organization.
func (n NewUser) Create(organization identity.OrganizationID) user.Create {
	return user.Create{Email: n.Email, Name: n.Name, Password: n.Password, Username: n.Username, AvatarURL: n.AvatarURL, Locale: n.Locale, HomeOrganization: organization}
}

func (n NewUser) Validate() error { return n.Create(identity.OrganizationID{}).Validate() }

// User is a member as their organization's administrators read them: no
// operator metadata and, of the profile, only the attributes the user
// schema releases as claims.
type User struct {
	user.User
	ProfileClaims map[string]json.RawMessage `json:"profile_claims"`
}

// UserChange edits a home user's record; metadata, the external ID, the home
// organization and second-factor settings stay with operators.
type UserChange struct {
	Name      *string `json:"name"`
	Phone     *string `json:"phone"`
	AvatarURL *string `json:"avatar_url"`
	Username  *string `json:"username"`
	Locale    *string `json:"locale"`
}

// Update is the user update the change makes.
func (c UserChange) Update() user.Update {
	return user.Update{Name: c.Name, Phone: c.Phone, AvatarURL: c.AvatarURL, Username: c.Username, Locale: c.Locale}
}

func (c UserChange) Validate() error {
	if c.Name == nil && c.Phone == nil && c.AvatarURL == nil && c.Username == nil && c.Locale == nil {
		return errx.Validation("no changes requested")
	}
	return c.Update().Normalize().Validate()
}

// OrganizationRef names another organization of the environment.
type OrganizationRef struct {
	ID   identity.OrganizationID `json:"id" db:"id"`
	Name string                  `json:"name" db:"name"`
}

// Role is a role an organization administrator may see and assign.
type Role struct {
	ID          identity.RoleID     `json:"id" db:"id"`
	Name        string              `json:"name" db:"name"`
	Resource    identity.ResourceID `json:"resource_id" db:"resource_id"`
	Permissions []string            `json:"permissions" db:"-"`
	// SystemRole names a built-in role ("" for custom roles).
	SystemRole string `json:"system_role,omitempty" db:"system_role"`
	// ResourceName is the role's resource.
	ResourceName string `json:"resource_name" db:"resource_name"`
	// IAM is true for roles of the environment's IAM resource.
	IAM bool `json:"-" db:"iam"`
	// Granted is true for roles of another resource the organization owns
	// or holds a resource grant covering the role for.
	Granted bool `json:"-" db:"granted"`
}

// Assignable reports why the principal may not assign or remove the role:
// IAM-resource roles whose permissions the principal holds (the owner role
// only by an owner), and roles of resources the organization owns or was
// granted.
func (r Role) Assignable(p Principal, owner bool) error {
	if r.Granted {
		return nil
	}
	if !r.IAM {
		return errx.Forbidden("the role's resource is not granted to your organization")
	}
	for _, permission := range r.Permissions {
		if !p.Has(permission) {
			return errx.Forbidden("the role grants " + permission + ", which you do not hold")
		}
	}
	if r.SystemRole == OwnerRole && !owner {
		return errx.Forbidden("only organization owners manage the owner role")
	}
	return nil
}

// OwnerRole is the system role that makes an organization owner (mirrors
// authorization.SystemRoleOrgOwner).
const OwnerRole = "org_owner"

// Owner is an active member holding the owner role, directly and/or
// through a group.
type Owner struct {
	User   identity.UserID `db:"user_id"`
	Direct bool            `db:"direct"`
	Group  bool            `db:"via_group"`
}

// Owners is the organization's owner list.
type Owners []Owner

// Includes reports whether the user is an owner.
func (o Owners) Includes(user identity.UserID) bool {
	for _, owner := range o {
		if owner.User == user {
			return true
		}
	}
	return false
}

// KeepsOwner reports whether an owner remains once the user loses the
// direct owner role (direct) or leaves entirely (!direct).
func (o Owners) KeepsOwner(user identity.UserID, direct bool) bool {
	for _, owner := range o {
		if owner.User != user || (direct && owner.Group) {
			return true
		}
	}
	return false
}

// Assignment gives a member a role in the organization.
type Assignment struct {
	User identity.UserID `json:"user_id"`
	Role identity.RoleID `json:"role_id"`
}

func (a Assignment) Validate() error {
	if a.User.IsZero() {
		return errx.Validation("user_id must be a valid UUID")
	}
	if a.Role.IsZero() {
		return errx.Validation("role_id must be a valid UUID")
	}
	return nil
}

// Event is an audit event concerning the organization.
type Event struct {
	ID         string    `json:"id" db:"id"`
	Actor      string    `json:"actor_id" db:"actor_id"`
	ActorKind  string    `json:"actor_kind" db:"actor_kind"`
	ActorLabel string    `json:"actor_label" db:"actor_label"`
	Action     string    `json:"action" db:"action"`
	Target     string    `json:"target_id" db:"target_id"`
	Created    time.Time `json:"created_at" db:"created_at"`
}

// EventFilter narrows the organization's audit events.
type EventFilter struct {
	// Action keeps events whose action starts with it.
	Action string
}

func (f EventFilter) Validate() error {
	if len(f.Action) > 100 || strings.ContainsAny(f.Action, "%_\\") {
		return errx.Validation("action must be at most 100 characters without % _ or \\")
	}
	return nil
}

// NewDirectory issues a SCIM credential for the organization's directory.
// The organization is always the principal's: the body cannot name another
// one, nor reuse a connection.
type NewDirectory struct {
	Name                 string  `json:"name"`
	ExpiresIn            *string `json:"expires_in,omitempty"`
	AdoptExistingMembers *bool   `json:"adopt_existing_members,omitempty"`
	AdoptScope           *string `json:"adopt_scope,omitempty"`
	MapPhone             *bool   `json:"map_phone,omitempty"`
	// ProfileMapping names, by profile attribute (ProfileAttributes), the
	// SCIM attribute that fills it.
	ProfileMapping user.AttributeMapping `json:"profile_mapping,omitempty"`
}

// ProfileAttribute is a profile attribute the organization's connections may
// fill from its identity provider: a user schema property marked
// x-iamkit-idp. The rest of the schema stays with operators.
type ProfileAttribute struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// Types are the JSON types the attribute takes (string, integer,
	// array, …); empty when the schema does not say.
	Types []string `json:"types"`
}

// ProfileAttributes is the list, in alphabetical order.
type ProfileAttributes struct {
	Items []ProfileAttribute `json:"items"`
}

// Input is the provisioning credential the request asks for in organization.
func (n NewDirectory) Input(organization identity.OrganizationID) provisioning.CredentialInput {
	return provisioning.CredentialInput{Name: n.Name, Organization: organization, ExpiresIn: n.ExpiresIn,
		AdoptExistingMembers: n.AdoptExistingMembers, AdoptScope: n.AdoptScope, MapPhone: n.MapPhone, ProfileMapping: n.ProfileMapping.Normalized()}
}

func (n NewDirectory) Validate() error {
	if err := n.ProfileMapping.Validate(); err != nil {
		return err
	}
	return n.Input(identity.NewOrganizationID()).Validate()
}

// IssuedDirectory is the new credential with its secret, shown once, and the
// SCIM base URL to point the identity provider at.
type IssuedDirectory struct {
	ID         identity.CredentialID `json:"id"`
	Secret     string                `json:"secret"`
	Expires    time.Time             `json:"expires_at"`
	Connection identity.ConnectionID `json:"connection_id"`
	SCIMURL    string                `json:"scim_url"`
}

// Directories are the organization's SCIM credentials (never their
// secrets) and the base URL its identity provider is pointed at.
type Directories struct {
	Items   []provisioning.CredentialView `json:"items"`
	Page    query.Page                    `json:"page"`
	SCIMURL string                        `json:"scim_url"`
}
