package e2e_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Abraxas-365/iamkit/internal/bootstrap"
	"github.com/gofiber/fiber/v2"
)

const (
	deviceGrant  = "urn:ietf:params:oauth:grant-type:device_code"
	deviceOrigin = "https://ahoy.network"
	deviceURI    = "https://ahoy.network/device"
)

// customDeviceClient registers a device-only client whose users approve on
// its own page (no hosted login).
func (e *Env) customDeviceClient(extra fiber.Map) string {
	e.t.Helper()
	e.t.Setenv("OIDC_HMAC_SECRET", strings.Repeat("s", 32))
	body := fiber.Map{"application_id": e.Client, "resource_id": e.Res, "public": true, "grant_types": []string{deviceGrant, "refresh_token"},
		"device_ui": "custom", "device_verification_uri": deviceURI, "allowed_origins": []string{deviceOrigin}}
	for k, v := range extra {
		body[k] = v
	}
	return e.Must("POST", e.Base+"/oauth-clients", e.Owner, body, 201).JSON["client_id"].(string)
}

// jsonPost is a script's call from the custom page: JSON in and out, the
// browser's cookies, the page's origin.
func (b *browser) jsonPost(path string, body any, token string, cookies bool) jr {
	b.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", deviceOrigin)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if b.ip != "" {
		req.Header.Set("X-Forwarded-For", b.ip)
	}
	if cookies {
		for _, c := range b.cookies {
			req.AddCookie(c)
		}
	}
	res, err := b.e.App.Test(req, 10000)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ = io.ReadAll(res.Body)
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	out := jr{Response: Response{Status: res.StatusCode, Body: string(raw)}, Header: res.Header}
	_ = json.Unmarshal(raw, &out.JSON)
	return out
}

// jr is a Response with its headers.
type jr struct {
	Response
	Header http.Header
}

func (b *browser) lookup(code string) jr {
	b.t.Helper()
	return b.jsonPost("/identity/v1/device/lookup", fiber.Map{"user_code": code}, "", true)
}

func (b *browser) completeDevice(ticket, token string) jr {
	b.t.Helper()
	return b.jsonPost("/oauth/authorize/complete", fiber.Map{"authorization_ticket": ticket, "approve": true}, token, true)
}

func (b *browser) denyDevice(ticket string, cookies bool) jr {
	b.t.Helper()
	return b.jsonPost("/identity/v1/device/deny", fiber.Map{"authorization_ticket": ticket}, "", cookies)
}

func (e *Env) devicePoll(client, deviceCode string) Response {
	e.DB.MustExec(`UPDATE oauth_device_codes SET last_poll_at=now()-interval '1 minute'`)
	return e.tokenRequest(url.Values{"grant_type": {deviceGrant}, "client_id": {client}, "device_code": {deviceCode}}, "", "")
}

func errCode(r jr) any { return errorOf(r.Response)["code"] }

// TestDeviceCustomUI covers the custom device approval page end to end:
// the device flow announces the client's own page, the page looks the code
// up, signs the user in with the custom journey and completes the ticket
// (or denies it), and the device collects tokens.
func TestDeviceCustomUI(t *testing.T) {
	e := newEnv(t)
	t.Setenv("OIDC_HMAC_SECRET", strings.Repeat("s", 32))

	// Settings: validated, defaulted, shown.
	body := func(extra fiber.Map) fiber.Map {
		m := fiber.Map{"application_id": e.Client, "resource_id": e.Res, "public": true, "grant_types": []string{deviceGrant}}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for name, extra := range map[string]fiber.Map{
		"custom without a URI":  {"device_ui": "custom"},
		"unknown mode":          {"device_ui": "iframe", "device_verification_uri": deviceURI},
		"http URI":              {"device_ui": "custom", "device_verification_uri": "http://ahoy.network/device"},
		"credentials in URI":    {"device_ui": "custom", "device_verification_uri": "https://u:p@ahoy.network/device"},
		"fragment in URI":       {"device_ui": "custom", "device_verification_uri": "https://ahoy.network/device#x"},
		"relative URI":          {"device_ui": "custom", "device_verification_uri": "/device"},
		"javascript URI":        {"device_ui": "custom", "device_verification_uri": "javascript:alert(1)"},
		"overlong URI":          {"device_ui": "custom", "device_verification_uri": "https://ahoy.network/" + strings.Repeat("a", 2100)},
		"device-only, hosted":   {},
		"hosted URI w/o custom": {"device_ui": "hosted", "device_verification_uri": "http://x"},
	} {
		if r := e.Do("POST", e.Base+"/oauth-clients", e.Owner, body(extra)); r.Status != 400 {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	client := e.customDeviceClient(nil)
	view := e.Must("GET", e.Base+"/oauth-clients/"+client, e.Owner, nil, 200).JSON
	if view["device_ui"] != "custom" || view["device_verification_uri"] != deviceURI || view["hosted_login"] != false {
		t.Fatalf("view = %v", view)
	}
	// Switching to hosted would strand a device-only client; a loopback
	// http URI is fine for development.
	e.Must("PATCH", e.Base+"/oauth-clients/"+client, e.Owner, fiber.Map{"device_ui": "hosted"}, 400)
	e.Must("PATCH", e.Base+"/oauth-clients/"+client, e.Owner, fiber.Map{"device_verification_uri": "http://localhost:3000/device?lang=es"}, 204)
	e.Must("PATCH", e.Base+"/oauth-clients/"+client, e.Owner, fiber.Map{"device_verification_uri": "http://example.com/device"}, 400)

	start := e.deviceRequest(url.Values{"client_id": {client}, "scope": {"openid offline_access"}})
	if start.Status != 200 || start.JSON["verification_uri"] != "http://localhost:3000/device?lang=es" {
		t.Fatalf("device authorization: %d %s", start.Status, start.Body)
	}
	complete, _ := start.JSON["verification_uri_complete"].(string)
	if complete != "http://localhost:3000/device?lang=es&user_code="+url.QueryEscape(start.JSON["user_code"].(string)) {
		t.Fatalf("verification_uri_complete = %q", complete)
	}
	e.Must("PATCH", e.Base+"/oauth-clients/"+client, e.Owner, fiber.Map{"device_verification_uri": deviceURI}, 204)

	// The page's origin is allowed on the identity API (CORS).
	req := httptest.NewRequest("OPTIONS", "/identity/v1/device/lookup", nil)
	req.Header.Set("Origin", deviceOrigin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type")
	res, err := e.App.Test(req, 10000)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Header.Get("Access-Control-Allow-Origin") != deviceOrigin || res.Header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("preflight: %v", res.Header)
	}

	start = e.deviceRequest(url.Values{"client_id": {client}, "scope": {"openid offline_access"}})
	deviceCode, userCode := start.JSON["device_code"].(string), start.JSON["user_code"].(string)
	if start.Status != 200 || start.JSON["verification_uri"] != deviceURI || start.JSON["verification_uri_complete"] != deviceURI+"?user_code="+url.QueryEscape(userCode) {
		t.Fatalf("device authorization: %d %s", start.Status, start.Body)
	}
	if r := e.devicePoll(client, deviceCode); r.Status != 400 || r.JSON["error"] != "authorization_pending" {
		t.Fatalf("pending: %d %s", r.Status, r.Body)
	}

	// Hosted pages do not serve this code.
	b := e.browser()
	if p := b.post("/hosted/device", url.Values{"user_code": {userCode}}); p.Status != 404 {
		t.Fatalf("hosted page with a custom code: %d", p.Status)
	}
	if p := b.post("/hosted/device/deny", url.Values{"user_code": {userCode}}); p.Status == 200 {
		t.Fatalf("hosted deny of a custom code: %d", p.Status)
	}
	if r := e.devicePoll(client, deviceCode); r.JSON["error"] != "authorization_pending" {
		t.Fatalf("hosted deny reached the custom code: %s", r.Body)
	}

	// Lookup: stable errors, then the description.
	if r := b.lookup(""); r.Status != 400 {
		t.Fatalf("empty code: %d %s", r.Status, r.Body)
	}
	if r := b.lookup("BCDF-GHJK"); r.Status != 404 || errCode(r) != "DEVICE_CODE_INVALID" {
		t.Fatalf("unknown code: %d %s", r.Status, r.Body)
	}
	if len(b.cookies) != 0 {
		t.Fatalf("a refused lookup set cookies: %v", b.cookies)
	}
	r := b.lookup(strings.ToLower(userCode))
	ticket, _ := r.JSON["authorization_ticket"].(string)
	if r.Status != 200 || !strings.HasPrefix(ticket, "ik_authorize_") || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Access-Control-Allow-Origin") != deviceOrigin {
		t.Fatalf("lookup: %d %s", r.Status, r.Body)
	}
	if strings.Contains(r.Body, deviceCode) || strings.Contains(r.Body, "device_code") {
		t.Fatalf("lookup leaks the device code: %s", r.Body)
	}
	device, _ := r.JSON["device"].(map[string]any)
	if r.JSON["client_id"] != client || r.JSON["environment_id"] != e.EnvID || r.JSON["application_id"] != e.Client || r.JSON["resource_id"] != e.Res ||
		!equal(strs(r.JSON["scopes"]), []string{"openid", "offline_access"}) || device["user_code"] != userCode || device["expires_in"].(float64) < 500 || device["expires_at"] == "" ||
		device["application_name"] == "" || device["client"] == nil || r.JSON["methods"].(map[string]any)["password"] != true {
		t.Fatalf("description: %s", r.Body)
	}
	if c, ok := b.cookies["__Host-iamkit-authorization"]; !ok || !c.Secure || !c.HttpOnly {
		t.Fatalf("binding cookie = %+v", c)
	}
	// The ticket is described again with GET (a reload) under its cookie only.
	info := b.get("/identity/v1/authorize/" + url.PathEscape(ticket))
	var described map[string]any
	json.Unmarshal([]byte(info.Body), &described)
	if info.Status != 200 || described["device"] == nil || described["client_id"] != client {
		t.Fatalf("ticket description: %d %s", info.Status, info.Body)
	}
	if p := e.browser().get("/identity/v1/authorize/" + url.PathEscape(ticket)); p.Status != 401 {
		t.Fatalf("ticket without its binding: %d", p.Status)
	}
	// The hosted sign-in does not take this ticket.
	if p := b.get("/hosted/login?ticket=" + url.QueryEscape(ticket)); p.Status == 200 {
		t.Fatalf("hosted login took a custom device ticket: %d", p.Status)
	}

	// A stolen ticket (another browser, no cookie, or somebody's cookie)
	// does not complete or deny.
	token := e.Login(e.AliceEmail)
	thief := e.browser()
	if r := thief.completeDevice(ticket, token); r.Status != 401 {
		t.Fatalf("complete without the binding: %d %s", r.Status, r.Body)
	}
	if r := thief.denyDevice(ticket, false); r.Status != 401 {
		t.Fatalf("deny without the binding: %d %s", r.Status, r.Body)
	}
	if r := b.jsonPost("/oauth/authorize/complete", fiber.Map{"authorization_ticket": ticket, "approve": true}, "", true); r.Status != 403 {
		t.Fatalf("complete without a token: %d %s", r.Status, r.Body)
	}
	if r := e.devicePoll(client, deviceCode); r.JSON["error"] != "authorization_pending" {
		t.Fatalf("still pending: %s", r.Body)
	}

	// Approve: JSON answer, audited, the cookie is cleared.
	done := b.completeDevice(ticket, token)
	if done.Status != 200 || done.JSON["status"] != "device_approved" || done.Header.Get("Location") != "" {
		t.Fatalf("complete: %d %s", done.Status, done.Body)
	}
	if _, ok := b.cookies["__Host-iamkit-authorization"]; ok {
		t.Fatal("binding cookie survives the approval")
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action='oauth.device_approved' AND actor_id=$1`, e.Alice); n != 1 {
		t.Fatalf("device_approved audits = %d", n)
	}
	tokens := e.devicePoll(client, deviceCode)
	if tokens.Status != 200 || tokens.JSON["access_token"] == nil || tokens.JSON["refresh_token"] == nil || tokens.JSON["id_token"] == nil {
		t.Fatalf("tokens: %d %s", tokens.Status, tokens.Body)
	}
	access := claims(t, tokens.JSON["access_token"].(string))
	if access["sub"] != e.Alice || access["organization_id"] != e.Org || access["oauth_client_id"] != client || access["application_id"] != e.Client {
		t.Fatalf("access claims = %v", access)
	}
	if !equal(e.permissions(tokens.JSON["access_token"].(string)), []string{"invoices:read"}) {
		t.Fatal("device token lacks permissions")
	}
	if r := e.devicePoll(client, deviceCode); r.Status != 400 || r.JSON["error"] != "invalid_grant" {
		t.Fatalf("second redemption: %d %s", r.Status, r.Body)
	}

	// One approval per code: the ticket is spent and the code is gone.
	if r := b.completeDevice(ticket, token); r.Status == 200 {
		t.Fatalf("spent ticket completed again: %s", r.Body)
	}
	if r := b.lookup(userCode); r.Status != 404 || errCode(r) != "DEVICE_CODE_INVALID" {
		t.Fatalf("used code: %d %s", r.Status, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action='oauth.device_approved'`); n != 1 {
		t.Fatalf("device_approved audits after reuse = %d", n)
	}
}

// TestDeviceCustomUIDeny covers "this wasn't me", expiry and a code that
// is looked up again (the page reloads).
func TestDeviceCustomUIDeny(t *testing.T) {
	e := newEnv(t)
	client := e.customDeviceClient(nil)
	token := e.Login(e.AliceEmail)

	denied := e.deviceRequest(url.Values{"client_id": {client}})
	code := denied.JSON["user_code"].(string)
	b := e.browser()
	ticket := b.lookup(code).JSON["authorization_ticket"].(string)
	if r := b.denyDevice(ticket, false); r.Status != 401 {
		t.Fatalf("deny without cookie: %d %s", r.Status, r.Body)
	}
	if r := b.denyDevice("ik_authorize_nope", true); r.Status != 401 {
		t.Fatalf("deny of an unknown ticket: %d %s", r.Status, r.Body)
	}
	if r := b.jsonPost("/identity/v1/device/deny", fiber.Map{}, "", true); r.Status != 400 {
		t.Fatalf("deny without ticket: %d %s", r.Status, r.Body)
	}
	if r := b.denyDevice(ticket, true); r.Status != 200 || r.JSON["status"] != "device_denied" {
		t.Fatalf("deny: %d %s", r.Status, r.Body)
	}
	if r := e.devicePoll(client, denied.JSON["device_code"].(string)); r.Status != 400 || r.JSON["error"] != "access_denied" {
		t.Fatalf("denied device: %d %s", r.Status, r.Body)
	}
	if r := b.completeDevice(ticket, token); r.Status == 200 {
		t.Fatalf("denied ticket completed: %s", r.Body)
	}
	if r := b.lookup(code); r.Status != 404 || errCode(r) != "DEVICE_CODE_INVALID" {
		t.Fatalf("denied code looked up: %d %s", r.Status, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action='oauth.device_approved'`); n != 0 {
		t.Fatalf("a denied device was approved: %d", n)
	}

	// Expired codes look like unknown ones, and an expired ticket's
	// device cannot be approved or described.
	live := e.deviceRequest(url.Values{"client_id": {client}})
	b = e.browser()
	ticket = b.lookup(live.JSON["user_code"].(string)).JSON["authorization_ticket"].(string)
	e.DB.MustExec(`UPDATE oauth_device_codes SET expires_at=now()-interval '1 second' WHERE status='pending'`)
	if r := e.browser().lookup(live.JSON["user_code"].(string)); r.Status != 404 || errCode(r) != "DEVICE_CODE_INVALID" {
		t.Fatalf("expired: %d %s", r.Status, r.Body)
	}
	if r := b.completeDevice(ticket, token); r.Status == 200 {
		t.Fatalf("expired device approved: %s", r.Body)
	}
	if r := e.devicePoll(client, live.JSON["device_code"].(string)); r.JSON["error"] != "expired_token" {
		t.Fatalf("expired poll: %s", r.Body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action='oauth.device_approved'`); n != 0 {
		t.Fatalf("an expired device was approved: %d", n)
	}

	// A page that reloads looks the code up again and resumes: the new
	// ticket works, the old one (same device) cannot approve twice.
	again := e.deviceRequest(url.Values{"client_id": {client}})
	b = e.browser()
	first := b.lookup(again.JSON["user_code"].(string)).JSON["authorization_ticket"].(string)
	second := b.lookup(again.JSON["user_code"].(string)).JSON["authorization_ticket"].(string)
	if first == second {
		t.Fatal("two lookups share a ticket")
	}
	if r := b.completeDevice(second, token); r.Status != 200 {
		t.Fatalf("resumed: %d %s", r.Status, r.Body)
	}
	if r := b.completeDevice(first, token); r.Status == 200 {
		t.Fatalf("a second ticket approved the same device: %s", r.Body)
	}
	if n := e.count(`SELECT count(*) FROM audit_events WHERE action='oauth.device_approved'`); n != 1 {
		t.Fatalf("device_approved audits = %d", n)
	}
}

// TestDeviceCustomUIRefusals covers hosted clients, clients without the
// grant, other environments, tokens that do not fit and users that cannot
// sign in.
func TestDeviceCustomUIRefusals(t *testing.T) {
	e := newEnv(t)
	t.Setenv("OIDC_HMAC_SECRET", strings.Repeat("s", 32))
	token := e.Login(e.AliceEmail)

	// A hosted-device client (the default): the API refuses and says where
	// the hosted page is; the hosted page works as before.
	hostedDevice := e.Must("POST", e.Base+"/oauth-clients", e.Owner, fiber.Map{"application_id": e.Client, "resource_id": e.Res, "public": true, "hosted_login": true, "grant_types": []string{deviceGrant, "refresh_token"}}, 201).JSON["client_id"].(string)
	if v := e.Must("GET", e.Base+"/oauth-clients/"+hostedDevice, e.Owner, nil, 200).JSON; v["device_ui"] != "hosted" || v["device_verification_uri"] != "" {
		t.Fatalf("default view = %v", v)
	}
	h := e.deviceRequest(url.Values{"client_id": {hostedDevice}})
	if !strings.HasSuffix(h.JSON["verification_uri"].(string), "/hosted/device") {
		t.Fatalf("hosted verification_uri = %v", h.JSON)
	}
	b := e.browser()
	r := b.lookup(h.JSON["user_code"].(string))
	details, _ := errorOf(r.Response)["details"].(map[string]any)
	if r.Status != 403 || errCode(r) != "DEVICE_UI_HOSTED" || !strings.HasPrefix(details["hosted_url"].(string), testIssuer+"/hosted/device?user_code=") {
		t.Fatalf("hosted client: %d %s", r.Status, r.Body)
	}
	if len(b.cookies) != 0 {
		t.Fatal("a refused lookup set cookies")
	}
	if p := b.post("/hosted/device", url.Values{"user_code": {h.JSON["user_code"].(string)}}); p.Status != 200 {
		t.Fatalf("hosted page: %d", p.Status)
	}
	// A hosted device's ticket is not the custom page's: its complete still
	// goes through the hosted pages' flow (hosted answer), and deny refuses.
	hostedTicket := func() string {
		hb := e.browser()
		hb.post("/hosted/device", url.Values{"user_code": {h.JSON["user_code"].(string)}})
		ap := hb.post("/hosted/device/approve", url.Values{"user_code": {h.JSON["user_code"].(string)}})
		hb2 := hb
		tk := hb2.get(ap.Location).field("ticket")
		if tk == "" {
			t.Fatalf("hosted ticket: %d %s", ap.Status, ap.Location)
		}
		if r := hb2.denyDevice(tk, true); r.Status != 403 || errCode(r) != "DEVICE_UI_HOSTED" {
			t.Fatalf("custom deny of a hosted ticket: %d %s", r.Status, r.Body)
		}
		if r := hb2.get("/identity/v1/authorize/" + url.PathEscape(tk)); r.Status != 403 {
			t.Fatalf("custom description of a hosted ticket: %d %s", r.Status, r.Body)
		}
		return tk
	}()
	_ = hostedTicket

	// A client that is custom but loses the device grant: new codes are
	// refused at the device endpoint; the old code is invalid.
	client := e.customDeviceClient(map[string]any{"grant_types": []string{deviceGrant, "refresh_token"}})
	c := e.deviceRequest(url.Values{"client_id": {client}})
	e.Must("PATCH", e.Base+"/oauth-clients/"+client, e.Owner, fiber.Map{"grant_types": []string{"refresh_token"}}, 400)
	// A code client with a custom UI but without the device grant never
	// starts one.
	codeClient := e.Must("POST", e.Base+"/oauth-clients", e.Owner, fiber.Map{"application_id": e.Client, "resource_id": e.Res, "public": true, "redirect_uris": []string{"https://app.example/callback"}, "device_ui": "custom", "device_verification_uri": deviceURI}, 201).JSON["client_id"].(string)
	if r := e.deviceRequest(url.Values{"client_id": {codeClient}}); r.Status != 400 || r.JSON["error"] != "unauthorized_client" {
		t.Fatalf("custom UI without the grant: %d %s", r.Status, r.Body)
	}
	// Blocking the client (disabled) ends its codes.
	e.Must("PATCH", e.Base+"/oauth-clients/"+client, e.Owner, fiber.Map{"grant_types": []string{deviceGrant, "refresh_token", "authorization_code"}, "redirect_uris": []string{"https://app.example/callback"}}, 204)
	e.Must("PATCH", e.Base+"/oauth-clients/"+client, e.Owner, fiber.Map{"grant_types": []string{"authorization_code"}}, 204)
	if r := e.browser().lookup(c.JSON["user_code"].(string)); r.Status != 404 || errCode(r) != "DEVICE_CODE_INVALID" {
		t.Fatalf("code of a client without the grant: %d %s", r.Status, r.Body)
	}

	// A token of another application does not approve.
	good := e.customDeviceClient(nil)
	d := e.deviceRequest(url.Values{"client_id": {good}})
	b = e.browser()
	ticket := b.lookup(d.JSON["user_code"].(string)).JSON["authorization_ticket"].(string)
	if r := b.completeDevice(ticket, "not-a-token"); r.Status != 403 {
		t.Fatalf("bad token: %d %s", r.Status, r.Body)
	}
	if r := b.jsonPost("/oauth/authorize/complete", fiber.Map{"authorization_ticket": ticket, "approve": false}, token, true); r.Status == 200 && r.JSON["status"] == "device_approved" {
		t.Fatalf("approve:false approved: %s", r.Body)
	}
}

// deviceApprove runs the custom page's journey for a signed-in token:
// lookup, complete; it returns the device's tokens.
func (e *Env) deviceApprove(client, token string) map[string]any {
	e.t.Helper()
	d := e.deviceRequest(url.Values{"client_id": {client}, "scope": {"openid offline_access"}})
	b := e.browser()
	ticket, _ := b.lookup(d.JSON["user_code"].(string)).JSON["authorization_ticket"].(string)
	if done := b.completeDevice(ticket, token); done.Status != 200 || done.JSON["status"] != "device_approved" {
		e.t.Fatalf("complete: %d %s", done.Status, done.Body)
	}
	tokens := e.devicePoll(client, d.JSON["device_code"].(string))
	if tokens.Status != 200 {
		e.t.Fatalf("tokens: %d %s", tokens.Status, tokens.Body)
	}
	return tokens.JSON
}

// TestDeviceCustomUISignIn covers the sign-in variants of the custom
// page: the second factor, organization selection, a token of another
// environment and one that is not a sign-in of the client's application.
func TestDeviceCustomUISignIn(t *testing.T) {
	e := newEnv(t)
	client := e.customDeviceClient(nil)

	// Several organizations: the page's sign-in picks one; the device
	// gets that organization's permissions.
	other := e.ID("POST", e.Base+"/organizations", fiber.Map{"name": "Beta"})
	e.Join(other, e.Alice)
	e.Grant(other, e.Alice, e.Res, "invoices:write")
	body := e.LoginBody(e.AliceEmail, e.Pass)
	body["organization_id"] = other
	inOther := e.Must("POST", "/identity/v1/login", "", body, 200).JSON["access_token"].(string)
	tokens := e.deviceApprove(client, inOther)
	if c := claims(t, tokens["access_token"].(string)); c["organization_id"] != other || c["sub"] != e.Alice {
		t.Fatalf("claims = %v", c)
	}
	if got := e.permissions(tokens["access_token"].(string)); !equal(got, []string{"invoices:write"}) {
		t.Fatalf("permissions = %v", got)
	}
	noAccess := e.ID("POST", e.Base+"/organizations", fiber.Map{"name": "Gamma"})
	e.Join(noAccess, e.Alice)
	body["organization_id"] = noAccess
	e.Must("POST", "/identity/v1/login", "", body, 401) // a member without a grant has no access

	// Second factor: only the verified token approves.
	access := e.Login(e.AliceEmail)
	start := e.Must("POST", "/identity/v1/me/factors/totp", access, fiber.Map{"environment_id": e.EnvID, "audience": e.Audience}, 201)
	secret := start.JSON["secret"].(string)
	e.Must("POST", "/identity/v1/me/factors/totp/confirm", access, fiber.Map{"environment_id": e.EnvID, "audience": e.Audience, "code": totp(t, secret, 0)}, 200)
	pending := e.mfaLogin(e.AliceEmail)
	mfaToken := pending.JSON["mfa_token"].(string)
	d := e.deviceRequest(url.Values{"client_id": {client}})
	b := e.browser()
	ticket := b.lookup(d.JSON["user_code"].(string)).JSON["authorization_ticket"].(string)
	if r := b.completeDevice(ticket, mfaToken); r.Status != 403 {
		t.Fatalf("an mfa token approved: %d %s", r.Status, r.Body)
	}
	verified := e.Must("POST", "/identity/v1/mfa/verify", "", fiber.Map{"mfa_token": mfaToken, "code": totp(t, secret, 1)}, 200).JSON["access_token"].(string)
	if r := b.completeDevice(ticket, verified); r.Status != 200 || r.JSON["status"] != "device_approved" {
		t.Fatalf("after the second factor: %d %s", r.Status, r.Body)
	}
	if tk := e.devicePoll(client, d.JSON["device_code"].(string)); tk.Status != 200 || !contains(strs(claims(t, tk.JSON["access_token"].(string))["amr"]), "mfa") {
		t.Fatalf("device tokens lack the mfa amr: %d %s", tk.Status, tk.Body)
	}

	// A user of another environment does not approve.
	project := e.ID("POST", "/management/v1/projects", fiber.Map{"name": "Elsewhere"})
	env2 := e.ID("POST", "/management/v1/projects/"+project+"/environments", fiber.Map{"name": "prod"})
	base2 := "/management/v1/environments/" + env2
	org2 := e.ID("POST", base2+"/organizations", fiber.Map{"name": "Other"})
	app2 := e.ID("POST", base2+"/applications", fiber.Map{"name": "web", "redirect_uris": []string{"https://app.example/callback"}})
	res2 := e.ID("POST", base2+"/resources", fiber.Map{"name": "Billing", "prefix": "invoices", "audience": e.Audience, "permissions": []string{"invoices:read"}})
	e.Must("POST", base2+"/application-resources", e.Owner, fiber.Map{"application_id": app2, "resource_id": res2}, 201)
	user2 := e.ID("POST", base2+"/users", fiber.Map{"name": "Eve", "email": "eve@example.com", "password": e.Pass})
	e.Must("POST", base2+"/memberships", e.Owner, fiber.Map{"organization_id": org2, "user_id": user2}, 201)
	e.Must("PUT", base2+"/grants", e.Owner, fiber.Map{"organization_id": org2, "user_id": user2, "resource_id": res2, "permissions": []string{"invoices:read"}}, 200)
	foreign := e.Must("POST", "/identity/v1/login", "", fiber.Map{"environment_id": env2, "organization_id": org2, "application_id": app2, "resource_id": res2, "email": "eve@example.com", "password": e.Pass}, 200).JSON["access_token"].(string)
	d = e.deviceRequest(url.Values{"client_id": {client}})
	b = e.browser()
	ticket = b.lookup(d.JSON["user_code"].(string)).JSON["authorization_ticket"].(string)
	if r := b.completeDevice(ticket, foreign); r.Status != 403 {
		t.Fatalf("cross-environment token: %d %s", r.Status, r.Body)
	}
	// A sign-in of another application of the environment does not either
	// (ticket still unspent after the refusals).
	app3 := e.ID("POST", e.Base+"/applications", fiber.Map{"name": "mobile", "redirect_uris": []string{"https://app.example/callback"}})
	e.Must("POST", e.Base+"/application-resources", e.Owner, fiber.Map{"application_id": app3, "resource_id": e.Res}, 201)
	bob := e.User("Bob", "bob@example.com")
	e.Join(e.Org, bob)
	e.Grant(e.Org, bob, e.Res, "invoices:read")
	body = e.LoginBody("bob@example.com", e.Pass)
	body["application_id"] = app3
	token := e.Must("POST", "/identity/v1/login", "", body, 200).JSON["access_token"].(string)
	if r := b.completeDevice(ticket, token); r.Status != 403 {
		t.Fatalf("other application's token: %d %s", r.Status, r.Body)
	}
	if r := b.completeDevice(ticket, e.Login("bob@example.com")); r.Status != 200 {
		t.Fatalf("a member of the client's application: %d %s", r.Status, r.Body)
	}
	if n := e.count(`SELECT count(*) FROM oauth_device_codes WHERE status IN ('approved','consumed')`); n != 3 {
		t.Fatalf("approved devices = %d", n)
	}
}

// TestDeviceCustomUIGuards covers the CAPTCHA, the brute-force limit and
// the unchanged hosted flow.
func TestDeviceCustomUIGuards(t *testing.T) {
	fake := &fakeSiteverify{}
	e := newEnv(t, bootstrap.WithCaptchaTransport(fake))
	client := e.customDeviceClient(nil)
	e.Must("PUT", e.Base+"/captcha", e.Owner, fiber.Map{"provider": "turnstile", "site_key": "k", "secret": "secret-ok"}, 200)
	d := e.deviceRequest(url.Values{"client_id": {client}})
	code := d.JSON["user_code"].(string)

	// The environment's CAPTCHA is asked once the code is live; a refused
	// lookup creates no ticket.
	b := e.browser()
	before := e.count(`SELECT count(*) FROM oauth_authorizations`)
	r := b.lookup(code)
	if r.Status != 403 || errCode(r) != "CAPTCHA_REQUIRED" || len(b.cookies) != 0 {
		t.Fatalf("no token: %d %s", r.Status, r.Body)
	}
	if r := b.jsonPost("/identity/v1/device/lookup", fiber.Map{"user_code": code, "captcha_token": "bad"}, "", true); r.Status != 403 || errCode(r) != "CAPTCHA_REQUIRED" {
		t.Fatalf("bad token: %d %s", r.Status, r.Body)
	}
	if e.count(`SELECT count(*) FROM oauth_authorizations`) != before {
		t.Fatal("a refused lookup created a ticket")
	}
	// An unknown code is invalid before the CAPTCHA is spent.
	calls := fake.Calls()
	if r := b.lookup("BCDF-GHJK"); r.Status != 404 || fake.Calls() != calls {
		t.Fatalf("unknown code: %d %s (siteverify calls %d → %d)", r.Status, r.Body, calls, fake.Calls())
	}
	if r := b.jsonPost("/identity/v1/device/lookup", fiber.Map{"user_code": code, "captcha_token": "good"}, "", true); r.Status != 200 || r.JSON["authorization_ticket"] == nil {
		t.Fatalf("good token: %d %s", r.Status, r.Body)
	}
	if last := fake.Last(); last.Get("action") != "" && last.Get("action") != "device" {
		t.Fatalf("siteverify action = %q", last.Get("action"))
	}
}

// TestDeviceCustomUIRateLimit: guessing user codes is throttled per
// address, as on the hosted page.
func TestDeviceCustomUIRateLimit(t *testing.T) {
	e := newEnv(t)
	e.customDeviceClient(nil)
	b := e.browser()
	for i := 1; i <= 10; i++ {
		if r := b.lookup("BCDF-GHJK"); r.Status != 404 {
			t.Fatalf("guess %d: %d %s", i, r.Status, r.Body)
		}
	}
	if r := b.lookup("BCDF-GHJK"); r.Status != 429 {
		t.Fatalf("11th guess: %d %s", r.Status, r.Body)
	}
	if r := b.denyDevice("ik_authorize_x", true); r.Status != 401 {
		t.Fatalf("deny has its own budget: %d %s", r.Status, r.Body)
	}
}
