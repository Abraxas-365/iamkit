package bootstrap

import (
	"strings"
	"testing"
)

func TestLocaleFromEnv(t *testing.T) {
	for _, tc := range []struct{ locale, email, want, problem string }{
		{"", "", "", ""},
		{"ES", "", "es", ""},
		{"es-MX", "", "es", ""},
		{"pt_br", "", "pt-BR", ""},
		{"xx", "", "", "IAMKIT_DEFAULT_LOCALE must be"},
		{"es", "es", "", "set IAMKIT_DEFAULT_LOCALE"},
	} {
		t.Setenv("IAMKIT_DEFAULT_LOCALE", tc.locale)
		t.Setenv("EMAIL_LOCALE", tc.email)
		got, err := localeFromEnv()
		if got != tc.want || (err != nil) != (tc.problem != "") || (err != nil && !strings.Contains(err.Error(), tc.problem)) {
			t.Fatalf("%+v: %q, %v", tc, got, err)
		}
	}
}
