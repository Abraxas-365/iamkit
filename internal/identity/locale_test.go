package identity

import (
	"strings"
	"testing"
)

func TestLocale(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "  ": "", "es": "es", " ES ": "es", "es-pe": "es-PE", "pt_br": "pt-BR",
		"zh-hant-tw": "zh-Hant-TW", "es-419": "es-419", "qu": "qu", "en-u-ca-gregory": "en-u-ca-gregory",
	} {
		if got, err := Locale(in); err != nil || got != want {
			t.Errorf("Locale(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"e", "english", "12", "es-", "-es", "es--PE", "es PE", "es,en", "español", "es-abcdefghi", "en-" + strings.Repeat("abcdefg-", 5) + "a"} {
		if got, err := Locale(in); err == nil {
			t.Errorf("Locale(%q) = %q, want an error", in, got)
		}
	}
}
