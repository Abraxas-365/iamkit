package organization

import (
	"encoding/json"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

type Organization struct {
	ID       identity.OrganizationID `json:"id"`
	Name     string                  `json:"name"`
	Active   bool                    `json:"active"`
	Metadata json.RawMessage         `json:"metadata"`
	// MFARequired: password and email-code logins need a second factor
	// (users without one enroll while signing in).
	MFARequired bool `json:"mfa_required"`
	// MFAForFederated: SSO logins follow the same rule instead of trusting
	// the identity provider.
	MFAForFederated bool `json:"mfa_for_federated"`
	// AllowPassword, AllowEmailCode, AllowSocial and AllowPasskey narrow
	// the sign-in methods the environment allows (they never widen them);
	// the organization's own SSO follows its enforcement instead.
	AllowPassword  bool `json:"allow_password"`
	AllowEmailCode bool `json:"allow_email_code"`
	AllowSocial    bool `json:"allow_social"`
	AllowPasskey   bool `json:"allow_passkey"`
	// AllowedFactors narrow the environment's allowed second factors
	// (default all: the environment decides).
	AllowedFactors []string `json:"allowed_factors"`
	// DomainJoin makes a human user with a verified email on one of the
	// organization's verified domains a member when they sign in or sign up
	// (without SSO); DomainJoinGroup, when set, is the operator-managed
	// group they join, which is what gives them roles. A removed or
	// deactivated member is never added again.
	DomainJoin      bool             `json:"domain_join"`
	DomainJoinGroup identity.GroupID `json:"domain_join_group_id"`
}
type Summary struct {
	ID     identity.OrganizationID `json:"id" db:"id"`
	Name   string                  `json:"name" db:"name"`
	Active bool                    `json:"active" db:"active"`
	// MembershipActive is the filtered user's membership state (set only
	// when the list is filtered by user): a directory or an operator may
	// deactivate one membership while the user stays active.
	MembershipActive *bool `json:"membership_active,omitempty" db:"membership_active"`
}

// Filter narrows the organization list; zero fields match everything.
type Filter struct {
	// User keeps only organizations the user is a member of.
	User identity.UserID
}
type Update struct {
	Name            *string         `json:"name"`
	Active          *bool           `json:"active"`
	Metadata        json.RawMessage `json:"metadata"`
	MFARequired     *bool           `json:"mfa_required"`
	MFAForFederated *bool           `json:"mfa_for_federated"`
	AllowPassword   *bool           `json:"allow_password"`
	AllowEmailCode  *bool           `json:"allow_email_code"`
	AllowSocial     *bool           `json:"allow_social"`
	AllowPasskey    *bool           `json:"allow_passkey"`
	AllowedFactors  []string        `json:"allowed_factors"`
	DomainJoin      *bool           `json:"domain_join"`
	// DomainJoinGroup sets the group domain-joined members receive; a
	// non-nil zero ID clears it. The service checks it is an operator-managed
	// group of the organization (not a SCIM one).
	DomainJoinGroup *identity.GroupID `json:"domain_join_group_id"`
}

func (u Update) Validate() error {
	if u.Name != nil && strings.TrimSpace(*u.Name) == "" {
		return errx.Validation("organization name is required")
	}
	if u.AllowedFactors != nil {
		if err := identity.ValidateFactors("allowed_factors", u.AllowedFactors); err != nil {
			return err
		}
	}
	if len(u.Metadata) > 0 && strings.TrimSpace(string(u.Metadata)) != "null" {
		return identity.ValidateMetadata(u.Metadata)
	}
	return nil
}

// Audit actions of organization metadata changes.
const (
	ActionMetadataSet     = "organization.metadata_set"
	ActionMetadataDeleted = "organization.metadata_deleted"
)

type Mutation struct {
	Environment identity.EnvironmentID
	Actor       string
	Action      string
	Target      string
}

type MemberView struct {
	User        identity.UserID  `json:"user_id" db:"user_id"`
	UserName    string           `json:"user_name" db:"user_name"`
	UserEmail   string           `json:"user_email" db:"user_email"`
	Active      bool             `json:"active" db:"active"`
	ManagerID   *identity.UserID `json:"manager_id" db:"manager_id"`
	ManagerName *string          `json:"manager_name" db:"manager_name"`
	SSOBypass   bool             `json:"sso_bypass" db:"sso_bypass"`
	// ProfileClaims are the member's profile attributes that the user
	// schema releases as claims (x-iamkit-claim), keyed by claim name.
	// Empty without a schema; the other attributes are never listed.
	ProfileClaims json.RawMessage `json:"profile_claims" db:"profile_claims"`
}

// MemberUpdate changes a membership. SSOBypass lets the member keep using
// password login where the organization enforces SSO (break-glass admins).
type MemberUpdate struct {
	SSOBypass *bool `json:"sso_bypass"`
}

func (u MemberUpdate) Validate() error {
	if u.SSOBypass == nil {
		return errx.Validation("no changes requested")
	}
	return nil
}

type MemberFilter struct {
	ManagerID identity.UserID
	Active    *bool
	// HumansOnly leaves out machine users (organization administrators
	// never see them).
	HumansOnly bool
}

type Membership struct {
	Organization identity.OrganizationID `json:"organization_id"`
	User         identity.UserID         `json:"user_id"`
}

func (m Membership) Validate() error {
	if m.Organization.IsZero() {
		return errx.Validation("organization_id must be a valid UUID")
	}
	if m.User.IsZero() {
		return errx.Validation("user_id must be a valid UUID")
	}
	return nil
}
