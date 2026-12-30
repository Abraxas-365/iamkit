package e2e_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/Abraxas-365/iamkit/internal/iam/authentication/authmodule"
	"github.com/gofiber/fiber/v2"
)

// TestUserLocale covers a user's preferred language: management API and
// history, the emails IAMKit writes, invitations (email, resend and the
// account they create), organization administrators and the locale claim.
func TestUserLocale(t *testing.T) {
	t.Setenv("OIDC_HMAC_SECRET", strings.Repeat("s", 32))
	smtp, inbox := newFakeSMTP(t), &smsInbox{}
	srv := httptest.NewServer(inbox)
	defer srv.Close()
	e := newEnv(t, loopbackMail(authmodule.Mail{SMSClient: http.DefaultTransport}))
	e.Must("PUT", e.Base+"/delivery", e.Owner, fiber.Map{"provider": "smtp", "from_email": "no-reply@acme.io", "smtp_host": "127.0.0.1", "smtp_port": smtp.Port}, 204)
	e.Must("PUT", e.Base+"/sms", e.Owner, fiber.Map{"provider": "webhook", "webhook_url": srv.URL, "webhook_token": "sms-secret"}, 200)
	alice := e.Base + "/users/" + e.Alice

	locale := func(path string) any { t.Helper(); return e.Must("GET", path, e.Owner, nil, 200).JSON["locale"] }
	if got := locale(alice); got != "" {
		t.Fatalf("default locale = %v", got)
	}
	e.Must("PATCH", alice, e.Owner, fiber.Map{"locale": "spanish please"}, 400)
	e.Must("PATCH", alice, e.Owner, fiber.Map{"locale": "es_pe"}, 204)
	if got := locale(alice); got != "es-PE" {
		t.Fatalf("locale = %v", got)
	}
	e.Must("PATCH", alice, e.Owner, fiber.Map{"name": "Alice"}, 204)
	if got := locale(alice); got != "es-PE" {
		t.Fatalf("an update without locale changed it to %v", got)
	}
	if history := e.Must("GET", alice+"/history?type=user.updated", e.Owner, nil, 200); !strings.Contains(history.Body, `"locale":["","es-PE"]`) {
		t.Fatalf("history = %s", history.Body)
	}
	machine := e.ID("POST", e.Base+"/users", fiber.Map{"name": "Bot", "kind": "machine"})
	e.Must("POST", e.Base+"/users", e.Owner, fiber.Map{"name": "Bot 2", "kind": "machine", "locale": "es"}, 400)
	e.Must("PATCH", e.Base+"/users/"+machine, e.Owner, fiber.Map{"locale": "es"}, 400)

	last := func(address string) string {
		t.Helper()
		e.Server.WaitDeliveries(5 * 1e9)
		m := smtp.Last()
		if !strings.Contains(m.To, address) {
			t.Fatalf("last email went to %s, want %s", m.To, address)
		}
		return m.Subject
	}
	// Emails: the user's language, unless the request asks for another.
	subject := func(address, requested string) string {
		t.Helper()
		body := fiber.Map{"environment_id": e.EnvID, "email": address, "purpose": "password_reset"}
		if requested != "" {
			body["locale"] = requested
		}
		e.Must("POST", "/identity/v1/challenges", "", body, 202)
		return last(address)
	}
	spanish := subject(e.AliceEmail, "")
	bob := e.User("Bob", "bob-locale@example.com")
	english := subject("bob-locale@example.com", "")
	if spanish == english || !strings.Contains(strings.ToLower(spanish), "contraseña") {
		t.Fatalf("subjects = %q / %q", spanish, english)
	}
	if got := subject(e.AliceEmail, "en"); got != english {
		t.Fatalf("requested language lost: %q", got)
	}
	// A language IAMKit has no texts in falls back to the environment's.
	e.Must("PATCH", e.Base+"/users/"+bob, e.Owner, fiber.Map{"locale": "qu"}, 204)
	if got := subject("bob-locale@example.com", ""); got != english {
		t.Fatalf("fallback subject = %q", got)
	}

	// Texts too.
	e.Must("POST", "/identity/v1/me/phone", e.Login(e.AliceEmail), fiber.Map{"environment_id": e.EnvID, "audience": e.Audience, "phone": "+15557654321"}, 202)
	if body := inbox.last(t)["body"]; !strings.Contains(body, "es tu código") {
		t.Fatalf("SMS = %q", body)
	}

	// Invitations: the email, its resend and the account it creates.
	invitations := e.Base + "/organizations/" + e.Org + "/invitations"
	e.Must("POST", invitations, e.Owner, fiber.Map{"email": "x@elsewhere.example", "locale": "??"}, 400)
	plain := e.Must("POST", invitations, e.Owner, fiber.Map{"email": "plain@elsewhere.example"}, 201).JSON
	if plain["locale"] != "" {
		t.Fatalf("invitation = %v", plain)
	}
	neutral := last("plain@elsewhere.example")
	inv := e.Must("POST", invitations, e.Owner, fiber.Map{"email": "carla@elsewhere.example", "locale": "es"}, 201).JSON
	first := last("carla@elsewhere.example")
	if inv["locale"] != "es" || first == neutral {
		t.Fatalf("invitation %v, subject %q", inv, first)
	}
	resent := e.Must("POST", fmt.Sprintf("%s/%s/resend", invitations, inv["id"]), e.Owner, nil, 200).JSON
	if got := last("carla@elsewhere.example"); got != first {
		t.Fatalf("resent subject = %q", got)
	}
	acc := e.Must("POST", "/identity/v1/invitations/accept", "", fiber.Map{"token": resent["token"], "name": "Carla", "password": e.Pass}, 200).JSON
	if got := locale(e.Base + "/users/" + acc["user_id"].(string)); got != "es" {
		t.Fatalf("invited account locale = %v", got)
	}

	// The locale claim: profile scope, ID token and UserInfo.
	registered := e.Must("POST", e.Base+"/oauth-clients", e.Owner, fiber.Map{"application_id": e.Client, "resource_id": e.Res, "redirect_uris": []string{"https://app.example/callback"}}, 201).JSON
	client, secret := registered["client_id"].(string), registered["client_secret"].(string)
	signIn := func(scope string) (map[string]any, string) {
		t.Helper()
		code, verifier := e.authorizationCodeScope(client, scope)
		tokens := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {"https://app.example/callback"}, "code": {code}, "code_verifier": {verifier}}, client, secret)
		if tokens.Status != 200 {
			t.Fatalf("token = %d %s", tokens.Status, tokens.Body)
		}
		return claims(t, tokens.JSON["id_token"].(string)), tokens.JSON["access_token"].(string)
	}
	id, token := signIn("openid profile")
	if info := e.Must("GET", "/oauth/userinfo", token, nil, 200).JSON; id["locale"] != "es-PE" || info["locale"] != "es-PE" {
		t.Fatalf("locale claims = %v / %v", id["locale"], info["locale"])
	}
	if id, _ = signIn("openid email"); id["locale"] != nil {
		t.Fatalf("locale released without the profile scope: %v", id)
	}
	if d := e.Must("GET", "/.well-known/openid-configuration", "", nil, 200).JSON; !contains(strs(d["claims_supported"]), "locale") {
		t.Fatalf("discovery = %v", d["claims_supported"])
	}
	// An email change writes to addresses that are not the account's: the new
	// one, then the one it left.
	e.allowEmailChange()
	access := e.Login(e.AliceEmail)
	e.startEmail(access, "alice-new@example.com", 202)
	last("alice-new@example.com")
	confirmation := smtp.Last()
	if !strings.Contains(confirmation.HTML, `lang="es"`) {
		t.Fatalf("confirmation not in Spanish: %q", confirmation.Subject)
	}
	e.confirmEmail(access, regexp.MustCompile(`\b\d{8}\b`).FindString(confirmation.Text), 200)
	last(e.AliceEmail)
	if notice := smtp.Last(); !strings.Contains(notice.HTML, `lang="es"`) {
		t.Fatalf("notice not in Spanish: %q", notice.Subject)
	}

	e.AliceEmail = "alice-new@example.com"

	// Clearing it stops the claim.
	e.Must("PATCH", alice, e.Owner, fiber.Map{"locale": ""}, 204)
	if id, _ = signIn("openid profile"); id["locale"] != nil {
		t.Fatalf("cleared locale still released: %v", id)
	}
}
