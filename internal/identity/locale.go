package identity

import (
	"strings"

	"github.com/Abraxas-365/iamkit/internal/errx"
)

// LocaleMaxLength bounds a language tag (RFC 5646, 4.4.1).
const LocaleMaxLength = 35

// Locale normalizes a user's preferred language: a BCP 47 language tag in its
// conventional case ("es", "pt-BR", "zh-Hant-TW"; "_" is read as "-"). Any
// well-formed tag is accepted, also of a language IAMKit has no texts in:
// applications read it too. "" means none.
func Locale(value string) (string, error) {
	value = strings.ReplaceAll(strings.TrimSpace(value), "_", "-")
	if value == "" {
		return "", nil
	}
	invalid := errx.Validation("locale must be a language tag, e.g. es or pt-BR")
	if len(value) > LocaleMaxLength {
		return "", invalid
	}
	parts := strings.Split(strings.ToLower(value), "-")
	extension := false
	for i, part := range parts {
		letters := true
		for j := 0; j < len(part); j++ {
			if !isAlnum(part[j]) {
				return "", invalid
			}
			letters = letters && part[j] >= 'a'
		}
		switch {
		case len(part) == 0 || len(part) > 8:
			return "", invalid
		case i == 0:
			if !letters || len(part) < 2 || len(part) > 3 {
				return "", invalid
			}
		case len(part) == 1:
			extension = true
		case extension || !letters:
		case len(part) == 2:
			parts[i] = strings.ToUpper(part)
		case len(part) == 4:
			parts[i] = strings.ToUpper(part[:1]) + part[1:]
		}
	}
	return strings.Join(parts, "-"), nil
}
