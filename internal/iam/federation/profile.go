package federation

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/user"
)

// ldapAttribute is an attribute name with options. Numeric OIDs are refused:
// they would name a password attribute without its name.
var ldapAttribute = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*(;[A-Za-z0-9-]+)*$`)

// secretAttributes are parts of the names of attributes that hold credentials
// in directories; they never reach a profile.
var secretAttributes = []string{"passw", "pwd", "secret", "hash", "credential", "pkcs12", "principalkey", "otpkey"}

// ValidateProfileMapping checks which of the provider's attributes fill the
// profile of the connection's users: SAML and LDAP attribute names, ID token
// claims, or members of the OAuth 2.0 userinfo response (dotted paths). Only
// organization connections have a mapping, since only a user's home
// organization writes their profile. That the user schema marks the
// attributes is the service's check.
func ValidateProfileMapping(provider string, scoped bool, m user.AttributeMapping) error {
	if len(m) == 0 {
		return nil
	}
	if !scoped {
		return errx.Validation("profile_mapping applies to organization connections; organization_id is required")
	}
	switch provider {
	case ProviderGitHub, ProviderGitHubEnterprise, ProviderApple:
		return errx.Validation("GitHub and Apple connections send no attributes to map; profile_mapping must be empty")
	}
	for _, name := range m.Names() {
		source := m[name]
		switch provider {
		case ProviderOAuth2:
			if !claimPath.MatchString(source) {
				return errx.Validation("profile_mapping." + name + " must be a member name or a dotted path such as data.department")
			}
		case ProviderLDAP:
			if !ldapAttribute.MatchString(source) {
				return errx.Validation("profile_mapping." + name + " must be the name of an LDAP attribute")
			}
			if slices.ContainsFunc(secretAttributes, func(part string) bool { return strings.Contains(strings.ToLower(source), part) }) {
				return errx.Validation("profile_mapping." + name + " cannot read a password attribute")
			}
		}
	}
	return nil
}
