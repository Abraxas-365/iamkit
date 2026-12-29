package e2e_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/gofiber/fiber/v2"
)

// allowEmailChange turns the sign-in policy's switch on.
func (e *Env) allowEmailChange() {
	e.t.Helper()
	e.Must("PUT", e.Base+"/sign-in-policy", e.Owner, fiber.Map{"allow_password": true, "allow_email_code": true, "allow_social": true, "allow_password_reset": true, "allow_email_change": true}, 200)
}

// mailTo waits for an email of purpose to address (sent after the answer).
func (e *Env) mailTo(purpose, address string) authentication.Message {
	e.t.Helper()
	for i := 0; i < 100; i++ {
		if m, ok := e.Mail.Last(purpose); ok && m.Email == address {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("no %s email to %s", purpose, address)
	return authentication.Message{}
}

func (e *Env) startEmail(token, email string, want int) Response {
	e.t.Helper()
	if _, err := e.DB.Exec(`UPDATE email_changes SET sent_at=now()-interval '1 minute'`); err != nil {
		e.t.Fatal(err)
	}
	return e.Must("POST", "/identity/v1/me/email"+e.meQ(), token, fiber.Map{"email": email}, want)
}

func (e *Env) confirmEmail(token, code string, want int) Response {
	e.t.Helper()
	return e.Must("POST", "/identity/v1/me/email/verify"+e.meQ(), token, fiber.Map{"code": code}, want)
}

func wantCode(t *testing.T, r Response, code string) {
	t.Helper()
	if errorOf(r)["code"] != code {
		t.Fatalf("want %s, got %d %s", code, r.Status, r.Body)
	}
}

// TestEmailChange covers the self-service email change: off by default, a
// code to the new address, the current session staying while the others,
// open codes and social identities go, the notice and the event.
func TestEmailChange(t *testing.T) {
	e := newEnv(t)
	idp := newFakeIdP(t, e.Key, "social-client")
	e.IdP.Set(idp.Client().Transport)
	conn := e.ID("POST", e.Base+"/federation-connections", fiber.Map{"name": "Social", "issuer": idp.URL, "client_id": "social-client", "client_secret": "sealed-secret", "link_email": true})
	google := map[string]any{"sub": "alice-google", "email": e.AliceEmail, "email_verified": true}
	if r := e.sso(idp, conn, e.Org, google); r.Status != 200 {
		t.Fatalf("social link: %d %s", r.Status, r.Body)
	}
	e.Login(e.AliceEmail)
	current := e.loginResult(e.AliceEmail)
	access := current["access_token"].(string)

	// Off until the operator allows it; omitting the field keeps it.
	policy := e.Base + "/sign-in-policy"
	if got := e.Must("GET", policy, e.Owner, nil, 200).JSON["allow_email_change"]; got != false {
		t.Fatalf("default = %v", got)
	}
	wantCode(t, e.startEmail(access, "new@example.org", 403), "EMAIL_CHANGE_DISABLED")
	e.allowEmailChange()
	if got := e.Must("PUT", policy, e.Owner, fiber.Map{"allow_password": true, "allow_email_code": true, "allow_social": true, "allow_password_reset": true}, 200).JSON["allow_email_change"]; got != true {
		t.Fatalf("omitted = %v", got)
	}

	e.startEmail("", "new@example.org", 401)
	e.startEmail(access, "not-an-email", 400)
	e.startEmail(access, e.AliceEmail, 400)

	// The address stays until the code is entered.
	sent := e.startEmail(access, "New@Example.org", 202).JSON
	if sent["destination"] != "n•••@example.org" {
		t.Fatalf("sent = %v", sent)
	}
	code := e.mailTo("email_verification", "new@example.org").Code
	if n := e.count(`SELECT count(*) FROM users WHERE id=$1 AND email=$2`, e.Alice, e.AliceEmail); n != 1 {
		t.Fatal("changed before the code")
	}
	wrong := "00000000"
	if code == wrong {
		wrong = "11111111"
	}
	wantCode(t, e.confirmEmail(access, wrong, 422), "INVALID_CODE")

	challenge := e.openChallenge(e.Alice)
	out := e.confirmEmail(access, code, 200).JSON
	if out["email"] != "new@example.org" || out["sessions_revoked"] != 2.0 || out["identities_unlinked"] != 1.0 {
		t.Fatalf("changed = %v", out)
	}
	if n := e.count(`SELECT count(*) FROM users WHERE id=$1 AND email='new@example.org' AND email_verified`, e.Alice); n != 1 {
		t.Fatal("not stored as verified")
	}
	if n := e.count(`SELECT count(*) FROM identity_challenges WHERE id=$1 AND consumed_at IS NOT NULL`, challenge); n != 1 {
		t.Fatal("an emailed code survived the change")
	}
	// The session that asked goes on, refresh included; the code is spent.
	if n := e.liveSessions(e.Alice); n != 1 {
		t.Fatalf("live sessions = %d", n)
	}
	if got := e.Must("GET", "/identity/v1/me"+e.meQ(), access, nil, 200).JSON["email"]; got != "new@example.org" {
		t.Fatalf("me = %v", got)
	}
	e.Must("POST", "/identity/v1/refresh", "", e.refreshBody(e.Org, current["refresh_token"].(string)), 200)
	wantCode(t, e.confirmEmail(access, code, 422), "INVALID_CODE")

	// The old address is told, without the whole new one.
	notice := e.mailTo("email_changed", e.AliceEmail)
	if notice.NewEmail != "n•••@example.org" || notice.OccurredAt == nil || notice.Code != "" {
		t.Fatalf("notice = %+v", notice)
	}
	data := e.eventData("user.email_changed")
	if changes, _ := data["changes"].(map[string]any); !jsonEqual(changes["email"], []any{e.AliceEmail, "new@example.org"}) || data["sessions_revoked"] != 2.0 {
		t.Fatalf("event = %v", data)
	}
	if n := e.count(`SELECT count(*) FROM events WHERE environment_id=$1 AND type='user.email_changed' AND retention_class='security'`, e.EnvID); n != 1 {
		t.Fatalf("security events = %d", n)
	}
	if got := e.eventData("identity.unlinked"); got["connection_id"] != conn || got["reason"] != "email_changed" {
		t.Fatalf("unlinked = %v", got)
	}
	if n := e.count(`SELECT count(*) FROM events WHERE environment_id=$1 AND type='session.revoked' AND data->>'reason'='email_changed'`, e.EnvID); n != 2 {
		t.Fatalf("revoked events = %d", n)
	}

	// Only the new address signs in, and the old Google account is out.
	e.Must("POST", "/identity/v1/login", "", e.LoginBody(e.AliceEmail, e.Pass), 401)
	e.Login("new@example.org")
	if r := e.sso(idp, conn, e.Org, google); r.Status != 401 {
		t.Fatalf("the old social identity still signs in: %d %s", r.Status, r.Body)
	}

	// Any other email change still ends every session.
	if _, err := e.DB.Exec(`UPDATE users SET email='third@example.org' WHERE id=$1`, e.Alice); err != nil {
		t.Fatal(err)
	}
	if n := e.liveSessions(e.Alice); n != 0 {
		t.Fatalf("live sessions after a foreign change = %d", n)
	}
}

// TestEmailChangeRefusals: an address another account has is told only to
// whoever reads its inbox; directories, single sign-on, stale sign-ins and
// connected apps cannot change an email.
func TestEmailChangeRefusals(t *testing.T) {
	e := newEnv(t)
	e.allowEmailChange()
	bob := e.User("Bob", "bob@example.net")
	access := e.Login(e.AliceEmail)

	e.startEmail(access, "bob@example.net", 202)
	wantCode(t, e.confirmEmail(access, e.mailTo("email_verification", "bob@example.net").Code, 409), "EMAIL_TAKEN")
	if n := e.count(`SELECT count(*) FROM users WHERE (id=$1 AND email=$2) OR (id=$3 AND email='bob@example.net')`, e.Alice, e.AliceEmail, bob); n != 2 {
		t.Fatal("a refused change was stored")
	}
	if n := e.liveSessions(e.Alice); n != 1 {
		t.Fatalf("live sessions = %d", n)
	}

	// A connected app's session (an MCP server's client).
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := e.DB.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	_, protected, _ := e.mcpServer(fiber.Map{})
	exec(`UPDATE sessions SET protected_resource_id=$2 WHERE user_id=$1`, e.Alice, protected)
	wantCode(t, e.startEmail(access, "new@example.org", 403), "FORBIDDEN")
	exec(`UPDATE sessions SET protected_resource_id=NULL WHERE user_id=$1`, e.Alice)

	// An OAuth client: the environment's own application may, one that asks
	// for consent (a third party's) may not.
	t.Setenv("OIDC_HMAC_SECRET", strings.Repeat("s", 32))
	registered := e.Must("POST", e.Base+"/oauth-clients", e.Owner, fiber.Map{"application_id": e.Client, "resource_id": e.Res, "redirect_uris": []string{"https://app.example/callback"}}, 201).JSON
	client, secret := registered["client_id"].(string), registered["client_secret"].(string)
	authorization, verifier := e.authorizationCodeScope(client, "openid")
	tokens := e.tokenRequest(url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {"https://app.example/callback"}, "code": {authorization}, "code_verifier": {verifier}}, client, secret)
	if tokens.Status != 200 {
		t.Fatalf("token = %d %s", tokens.Status, tokens.Body)
	}
	viaOAuth := tokens.JSON["access_token"].(string)
	e.startEmail(viaOAuth, "own-app@example.org", 202)
	e.Must("PATCH", e.Base+"/oauth-clients/"+client, e.Owner, fiber.Map{"consent_policy": "required"}, 204)
	wantCode(t, e.startEmail(viaOAuth, "new@example.org", 403), "FORBIDDEN")

	// The new address belongs to a domain that enforces single sign-on.
	idp := newFakeIdP(t, e.Key, "acme-client")
	e.IdP.Set(idp.Client().Transport)
	domain := e.ID("POST", e.Base+"/organizations/"+e.Org+"/domains", fiber.Map{"domain": "sso.example"})
	e.Must("POST", e.Base+"/organizations/"+e.Org+"/domains/"+domain+"/force-verify", e.Owner, nil, 200)
	conn := e.ID("POST", e.Base+"/federation-connections", fiber.Map{"organization_id": e.Org, "name": "Acme", "issuer": idp.URL, "client_id": "acme-client", "client_secret": "sealed-secret", "enforcement": "enforced"})
	wantCode(t, e.startEmail(access, "alice@sso.example", 403), "EMAIL_MANAGED")

	// Linked to the organization's single sign-on, then to its directory.
	e.startEmail(access, "new@example.org", 202)
	code := e.mailTo("email_verification", "new@example.org").Code
	exec(`INSERT INTO external_identities(connection_id,environment_id,user_id,subject) VALUES($1,$2,$3,'alice-acme')`, conn, e.EnvID, e.Alice)
	wantCode(t, e.confirmEmail(access, code, 403), "EMAIL_MANAGED")
	exec(`DELETE FROM external_identities WHERE user_id=$1`, e.Alice)
	scim, _ := newSCIM(t, e)
	exec(`INSERT INTO provisioned_identities(connection_id,environment_id,user_id,external_id) VALUES($1,$2,$3,'alice-dir')`, scim.connection, e.EnvID, e.Alice)
	wantCode(t, e.confirmEmail(access, code, 403), "EMAIL_MANAGED")
	exec(`DELETE FROM provisioned_identities WHERE user_id=$1`, e.Alice)

	// Nothing above spent the code; a social sign-in waiting to be redeemed
	// ends with the change.
	exec(`INSERT INTO federation_results(handle_hash,environment_id,organization_id,application_id,resource_id,user_id,email,organization_sso,no_access,challenge,expires_at)
		VALUES('\x01',$1,$2,$3,$4,$5,$6,false,false,'',now()+interval '1 minute')`, e.EnvID, e.Org, e.Client, e.Res, e.Alice, e.AliceEmail)
	e.confirmEmail(access, code, 200)
	if n := e.count(`SELECT count(*) FROM federation_results WHERE user_id=$1`, e.Alice); n != 0 {
		t.Fatal("a parked social sign-in survived the change")
	}
}
