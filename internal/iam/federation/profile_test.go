package federation

import (
	"testing"

	"github.com/Abraxas-365/iamkit/internal/iam/user"
)

func TestValidateProfileMapping(t *testing.T) {
	for name, tc := range map[string]struct {
		provider, source string
		environment, ok  bool
	}{
		"ldap name":              {provider: ProviderLDAP, source: "departmentNumber", ok: true},
		"ldap extension":         {provider: ProviderLDAP, source: "msDS-cloudExtensionAttribute1", ok: true},
		"ldap option":            {provider: ProviderLDAP, source: "title;lang-es", ok: true},
		"ldap password":          {provider: ProviderLDAP, source: "userPassword"},
		"ldap password, option":  {provider: ProviderLDAP, source: "UserPassword;binary"},
		"ldap password by OID":   {provider: ProviderLDAP, source: "2.5.4.35"},
		"ldap managed password":  {provider: ProviderLDAP, source: "msDS-ManagedPassword"},
		"ldap local admin":       {provider: ProviderLDAP, source: "ms-Mcs-AdmPwd"},
		"ldap NT hash":           {provider: ProviderLDAP, source: "ipaNTHash"},
		"ldap kerberos key":      {provider: ProviderLDAP, source: "krbPrincipalKey"},
		"ldap every attribute":   {provider: ProviderLDAP, source: "*"},
		"ldap operational":       {provider: ProviderLDAP, source: "+"},
		"oauth2 path":            {provider: ProviderOAuth2, source: "data.department", ok: true},
		"oauth2 bad path":        {provider: ProviderOAuth2, source: "data..department"},
		"saml URI":               {provider: ProviderSAML, source: "http://schemas.example.com/department", ok: true},
		"github":                 {provider: ProviderGitHub, source: "company"},
		"apple":                  {provider: ProviderApple, source: "name"},
		"environment connection": {provider: ProviderGoogle, source: "department", environment: true},
	} {
		err := ValidateProfileMapping(tc.provider, !tc.environment, user.AttributeMapping{"department": tc.source})
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
