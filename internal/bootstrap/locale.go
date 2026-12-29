package bootstrap

import (
	"os"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/i18n"
)

// WithDefaultLocale sets the deployment's default language, a catalog code
// (IAMKIT_DEFAULT_LOCALE; "" = English): hosted pages, emails, SMS and the
// console use it when neither the configuration nor the reader names one.
func WithDefaultLocale(code string) Option { return func(o *options) { o.locale = code } }

// localeFromEnv reads IAMKIT_DEFAULT_LOCALE ("es-MX" → "es"). A deployment
// that still sets EMAIL_LOCALE fails at start instead of quietly writing
// its emails in English.
func localeFromEnv() (string, error) {
	if strings.TrimSpace(os.Getenv("EMAIL_LOCALE")) != "" {
		return "", errx.Validation("EMAIL_LOCALE is not supported: set IAMKIT_DEFAULT_LOCALE")
	}
	raw := strings.TrimSpace(os.Getenv("IAMKIT_DEFAULT_LOCALE"))
	code := i18n.Match(raw)
	if raw != "" && code == "" {
		return "", errx.Validation("IAMKIT_DEFAULT_LOCALE must be one of the available languages")
	}
	return code, nil
}
