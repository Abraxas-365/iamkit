package e2e_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

func oidcJourney(t *testing.T, app *App, call func(string, string, string, any, int) map[string]any, owner, base, env, org, client, resource string) {
	t.Setenv("OIDC_HMAC_SECRET", strings.Repeat("s", 32))
	registered := call("POST", base+"/oauth-clients", owner, fiber.Map{"application_id": client, "resource_id": resource, "redirect_uris": []string{"https://app.example/callback"}, "public": true}, 201)
	clientID := registered["client_id"].(string)
	login := fiber.Map{"environment_id": env, "organization_id": org, "application_id": client, "resource_id": resource, "email": "alice@example.com", "password": "correct horse battery"}
	token := call("POST", "/identity/v1/login", "", login, 200)["access_token"].(string)
	request := func(method, path, contentType, body, bearer string, cookie *http.Cookie, want int) (map[string]any, *http.Response) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res, err := app.Test(req, 10000)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, res.StatusCode, want, raw)
		}
		var data map[string]any
		if len(raw) > 0 && res.Header.Get("Content-Type") == "application/json" {
			if err = json.Unmarshal(raw, &data); err != nil {
				t.Fatal(err)
			}
		} else if len(raw) > 0 {
			_ = json.Unmarshal(raw, &data)
		}
		return data, res
	}
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	q := url.Values{"client_id": {clientID}, "redirect_uri": {"https://app.example/callback"}, "response_type": {"code"}, "scope": {"openid offline_access"}, "state": {"unpredictable-state-123456"}, "nonce": {"unpredictable-nonce-123456"}, "code_challenge_method": {"S256"}, "code_challenge": {challenge}}
	begin, res := request("GET", "/oauth/authorize?"+q.Encode(), "", "", "", nil, 200)
	cookies := res.Cookies()
	if len(cookies) == 0 {
		t.Fatal("missing browser binding")
	}
	body, _ := json.Marshal(fiber.Map{"authorization_ticket": begin["authorization_ticket"], "approve": true})
	request("POST", "/oauth/authorize/complete", "application/json", string(body), token, nil, 401)
	_, res = request("POST", "/oauth/authorize/complete", "application/json", string(body), token, cookies[0], 303)
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := location.Query().Get("code")
	if code == "" {
		t.Fatalf("missing code: %s", location)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "redirect_uri": {"https://app.example/callback"}, "code": {code}, "code_verifier": {verifier}}
	form.Set("code_verifier", strings.Repeat("x", 43))
	request("POST", "/oauth/token", "application/x-www-form-urlencoded", form.Encode(), "", nil, 400)
	form.Set("code_verifier", verifier)
	pair, _ := request("POST", "/oauth/token", "application/x-www-form-urlencoded", form.Encode(), "", nil, 200)
	access, ok := pair["access_token"].(string)
	if !ok {
		t.Fatalf("missing access token: %v", pair)
	}
	if _, ok = pair["id_token"].(string); !ok {
		t.Fatal("missing ID token")
	}
	check := fiber.Map{"environment_id": env, "audience": "https://billing.example"}
	if call("POST", "/identity/v1/introspect", access, check, 200)["active"] != true {
		t.Fatal("OIDC access rejected")
	}
	call("GET", "/management/v1/me", access, nil, 401)
	refresh, ok := pair["refresh_token"].(string)
	if !ok {
		t.Fatal("missing OAuth refresh")
	}
	refreshForm := url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {refresh}}
	rotated, _ := request("POST", "/oauth/token", "application/x-www-form-urlencoded", refreshForm.Encode(), "", nil, 200)
	if rotated["refresh_token"] == refresh {
		t.Fatal("OAuth refresh did not rotate")
	}
	// A repeated request (a lost answer) gets the current token; the replay
	// after the grace is TestRefreshGrace.
	if again, _ := request("POST", "/oauth/token", "application/x-www-form-urlencoded", refreshForm.Encode(), "", nil, 200); again["refresh_token"] != rotated["refresh_token"] {
		t.Fatal("repeated OAuth refresh did not get the current token")
	}
	if call("POST", "/identity/v1/introspect", rotated["access_token"].(string), check, 200)["active"] != true {
		t.Fatal("repeated OAuth refresh revoked access")
	}
	// Code replay must revoke refresh credentials, not only access tokens.
	begin, res = request("GET", "/oauth/authorize?"+q.Encode(), "", "", "", nil, 200)
	body, _ = json.Marshal(fiber.Map{"authorization_ticket": begin["authorization_ticket"], "approve": true})
	_, res = request("POST", "/oauth/authorize/complete", "application/json", string(body), token, res.Cookies()[0], 303)
	location, _ = url.Parse(res.Header.Get("Location"))
	form.Set("code", location.Query().Get("code"))
	second, _ := request("POST", "/oauth/token", "application/x-www-form-urlencoded", form.Encode(), "", nil, 200)
	request("POST", "/oauth/token", "application/x-www-form-urlencoded", form.Encode(), "", nil, 400)
	refreshForm.Set("refresh_token", second["refresh_token"].(string))
	request("POST", "/oauth/token", "application/x-www-form-urlencoded", refreshForm.Encode(), "", nil, 400)
	// prompt is validated (the supported values are tested in
	// TestAuthorizePromptAndMaxAge).
	q.Set("prompt", "create")
	request("GET", "/oauth/authorize?"+q.Encode(), "", "", "", nil, 400)
	q.Del("prompt")
	// fosite's reason reaches the caller instead of a bare refusal.
	q.Set("state", "short")
	if refused, _ := request("GET", "/oauth/authorize?"+q.Encode(), "", "", "", nil, 400); !strings.Contains(refused["error"].(map[string]any)["message"].(string), "'state' must be at least") {
		t.Fatalf("short state refusal does not say why: %v", refused)
	}
	q.Set("state", "unpredictable-state-123456")
	// Unknown, malformed and nil client IDs are one refusal, not 401/404/400.
	for _, id := range []string{uuid.NewString(), "not-a-client", "00000000-0000-0000-0000-000000000000"} {
		q.Set("client_id", id)
		if refused, _ := request("GET", "/oauth/authorize?"+q.Encode(), "", "", "", nil, 400); refused["error"].(map[string]any)["message"] != "unknown client_id" {
			t.Fatalf("client_id %q refusal = %v", id, refused)
		}
	}
	q.Set("client_id", clientID)
	// Concurrent refreshes (two tabs) both work and end up with one token.
	begin, res = request("GET", "/oauth/authorize?"+q.Encode(), "", "", "", nil, 200)
	body, _ = json.Marshal(fiber.Map{"authorization_ticket": begin["authorization_ticket"], "approve": true})
	_, res = request("POST", "/oauth/authorize/complete", "application/json", string(body), token, res.Cookies()[0], 303)
	location, _ = url.Parse(res.Header.Get("Location"))
	form.Set("code", location.Query().Get("code"))
	third, _ := request("POST", "/oauth/token", "application/x-www-form-urlencoded", form.Encode(), "", nil, 200)
	refreshForm.Set("refresh_token", third["refresh_token"].(string))
	encoded := refreshForm.Encode()
	type result struct {
		status int
		body   map[string]any
		err    error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			r := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(encoded))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response, err := app.Test(r, 10000)
			if err != nil {
				results <- result{err: err}
				return
			}
			defer response.Body.Close()
			var body map[string]any
			err = json.NewDecoder(response.Body).Decode(&body)
			results <- result{response.StatusCode, body, err}
		}()
	}
	close(start)
	kept := map[string]bool{}
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.status != 200 {
			t.Fatalf("concurrent refresh: %d %v", r.status, r.body)
		}
		kept[r.body["refresh_token"].(string)] = true
		if call("POST", "/identity/v1/introspect", r.body["access_token"].(string), check, 200)["active"] != true {
			t.Fatal("concurrent refresh left an access token inactive")
		}
	}
	if len(kept) != 1 || kept[third["refresh_token"].(string)] {
		t.Fatalf("concurrent refresh tokens = %d, want one new one", len(kept))
	}
	// Code exchange must use current grants, not the approval-time snapshot.
	claims := call("POST", "/identity/v1/introspect", token, check, 200)["claims"].(map[string]any)
	call("PUT", base+"/resources/"+resource, owner, fiber.Map{"name": "Billing API", "permissions": []string{"invoices:read", "invoices:write"}}, 204)
	grant := fiber.Map{"organization_id": org, "user_id": claims["sub"], "resource_id": resource, "permissions": []string{"invoices:read", "invoices:write"}}
	call("PUT", base+"/grants", owner, grant, 200)
	approvalToken := call("POST", "/identity/v1/login", "", login, 200)["access_token"].(string)
	begin, res = request("GET", "/oauth/authorize?"+q.Encode(), "", "", "", nil, 200)
	body, _ = json.Marshal(fiber.Map{"authorization_ticket": begin["authorization_ticket"], "approve": true})
	_, res = request("POST", "/oauth/authorize/complete", "application/json", string(body), approvalToken, res.Cookies()[0], 303)
	location, _ = url.Parse(res.Header.Get("Location"))
	form.Set("code", location.Query().Get("code"))
	grant["permissions"] = []string{"invoices:read"}
	call("PUT", base+"/grants", owner, grant, 200)
	// Grant updates revoke the session at the database boundary, so an
	// outstanding authorization code must not produce any new token: the
	// grant is invalid (RFC 6749 §5.2), not an authorization denial.
	if ended, _ := request("POST", "/oauth/token", "application/x-www-form-urlencoded", form.Encode(), "", nil, 400); ended["error"] != "invalid_grant" {
		t.Fatalf("code of an ended session = %v, want invalid_grant", ended)
	}
	grant["permissions"] = claims["permissions"]
	call("PUT", base+"/grants", owner, grant, 200)
	token = call("POST", "/identity/v1/login", "", login, 200)["access_token"].(string)
	// Refresh issuance requires an explicitly approved offline_access scope.
	q.Set("scope", "openid")
	begin, res = request("GET", "/oauth/authorize?"+q.Encode(), "", "", "", nil, 200)
	body, _ = json.Marshal(fiber.Map{"authorization_ticket": begin["authorization_ticket"], "approve": true})
	_, res = request("POST", "/oauth/authorize/complete", "application/json", string(body), token, res.Cookies()[0], 303)
	location, _ = url.Parse(res.Header.Get("Location"))
	form.Set("code", location.Query().Get("code"))
	online, _ := request("POST", "/oauth/token", "application/x-www-form-urlencoded", form.Encode(), "", nil, 200)
	if refresh, ok := online["refresh_token"]; ok && refresh != "" {
		t.Fatal("refresh issued without offline_access")
	}
	for _, test := range []struct {
		path, body, code string
		status           int
	}{
		{"/oauth/token", "grant_type=password", "unsupported_grant_type", 400},
		{"/oauth/token", "grant_type=authorization_code&client_id=invalid", "invalid_client", 401},
		{"/oauth/token", "grant_type=authorization_code&client_id=a&client_id=b", "invalid_request", 400},
		{"/oauth/revoke", "client_id=invalid&token=unknown", "invalid_client", 401},
	} {
		failure, res := request("POST", test.path, "application/x-www-form-urlencoded", test.body, "", nil, test.status)
		if failure["error"] != test.code || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("incorrect OAuth error: %v", failure)
		}
	}
	// Do not accidentally accept the OIDC identity token as an API token.
	if call("POST", "/identity/v1/introspect", pair["id_token"].(string), check, 200)["active"] != false {
		t.Fatal("ID token accepted by API")
	}
}

// TestOAuthClientAdministration covers reading one client and editing its
// redirect URIs, which the console's client page relies on.
func TestOAuthClientAdministration(t *testing.T) {
	e := newEnv(t)
	id := e.Must("POST", e.Base+"/oauth-clients", e.Owner, fiber.Map{"application_id": e.Client, "resource_id": e.Res, "redirect_uris": []string{"https://app.example/callback"}, "public": true}, 201).JSON["id"].(string)
	got := e.Must("GET", e.Base+"/oauth-clients/"+id, e.Owner, nil, 200).JSON
	if got["id"] != id || got["application_name"] == "" || got["resource_name"] == "" || got["hosted_login"] != false || got["active"] != true {
		t.Fatalf("client = %v", got)
	}

	e.Must("PATCH", e.Base+"/oauth-clients/"+id, e.Owner, fiber.Map{"redirect_uris": []string{"https://app.example/callback", "https://app.example/alt"}}, 204)
	got = e.Must("GET", e.Base+"/oauth-clients/"+id, e.Owner, nil, 200).JSON
	if uris, _ := got["redirect_uris"].([]any); len(uris) != 2 || uris[1] != "https://app.example/alt" || got["hosted_login"] != false {
		t.Fatalf("after redirect update = %v", got)
	}
	// Invalid or empty redirect lists are rejected and change nothing.
	e.Must("PATCH", e.Base+"/oauth-clients/"+id, e.Owner, fiber.Map{"redirect_uris": []string{"http://evil.example/cb"}}, 400)
	e.Must("PATCH", e.Base+"/oauth-clients/"+id, e.Owner, fiber.Map{"redirect_uris": []string{}}, 400)
	e.Must("PATCH", e.Base+"/oauth-clients/"+id, e.Owner, fiber.Map{}, 400)
	if uris, _ := e.Must("GET", e.Base+"/oauth-clients/"+id, e.Owner, nil, 200).JSON["redirect_uris"].([]any); len(uris) != 2 {
		t.Fatalf("redirects changed by rejected update: %v", uris)
	}

	// Unknown and foreign clients are not found.
	e.Must("GET", e.Base+"/oauth-clients/00000000-0000-7000-8000-000000000000", e.Owner, nil, 404)
	e.Must("GET", e.Base+"/oauth-clients/not-a-uuid", e.Owner, nil, 404)

	// The list narrows to one application's clients for its detail page.
	other := e.ID("POST", e.Base+"/applications", fiber.Map{"name": "Other", "redirect_uris": []string{"https://other.example/cb"}})
	count := func(query string) float64 {
		t.Helper()
		return e.Must("GET", e.Base+"/oauth-clients"+query, e.Owner, nil, 200).JSON["page"].(map[string]any)["total"].(float64)
	}
	if all, mine, none := count(""), count("?application_id="+e.Client), count("?application_id="+other); mine < 1 || none != 0 || all < mine {
		t.Fatalf("client counts all=%v mine=%v other=%v", all, mine, none)
	}
	e.Must("GET", e.Base+"/oauth-clients?application_id=nope", e.Owner, nil, 400)

	// Disabled clients stay readable but can no longer be edited.
	e.Must("DELETE", e.Base+"/oauth-clients/"+id, e.Owner, nil, 204)
	if got := e.Must("GET", e.Base+"/oauth-clients/"+id, e.Owner, nil, 200).JSON; got["active"] != false {
		t.Fatalf("disabled client = %v", got)
	}
	e.Must("PATCH", e.Base+"/oauth-clients/"+id, e.Owner, fiber.Map{"hosted_login": true}, 404)
}
