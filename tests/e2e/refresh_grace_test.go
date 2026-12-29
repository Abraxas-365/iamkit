package e2e_test

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/Abraxas-365/iamkit/internal/cryptox"
	"github.com/gofiber/fiber/v2"
)

// TestRefreshGrace: a refresh token presented again within
// config.RefreshGrace of its use gets the session's current token, at the
// identity API and at /oauth/token alike. Presented later it is a replay
// and ends the session.
func TestRefreshGrace(t *testing.T) {
	e := newEnv(t)
	active := func(tokens map[string]any) bool {
		t.Helper()
		return e.Must("POST", "/identity/v1/introspect", tokens["access_token"].(string), fiber.Map{"environment_id": e.EnvID, "audience": e.Audience}, 200).JSON["active"] == true
	}
	token := func(tokens map[string]any) string { return tokens["refresh_token"].(string) }

	t.Run("identity", func(t *testing.T) {
		refresh := func(token string, status int) map[string]any {
			t.Helper()
			return e.Must("POST", "/identity/v1/refresh", "", e.refreshBody(e.Org, token), status).JSON
		}
		first := e.Must("POST", "/identity/v1/login", "", e.LoginBody(e.AliceEmail, e.Pass), 200).JSON
		second := refresh(token(first), 200)
		if token(second) == token(first) {
			t.Fatal("refresh token did not rotate")
		}
		// The lost answer: the same request again.
		if again := refresh(token(first), 200); token(again) != token(second) || !active(again) || !active(second) {
			t.Fatal("a repeated refresh did not get the current token")
		}
		// Two rotations behind, still within the grace.
		third := refresh(token(second), 200)
		if late := refresh(token(first), 200); token(late) != token(third) {
			t.Fatal("the current token is the end of the chain")
		}
		if n := e.count(`SELECT count(*) FROM refresh_tokens WHERE session_id=$1 AND used_at IS NULL`, claims(t, third["access_token"].(string))["sid"]); n != 1 {
			t.Fatalf("unspent tokens = %d, want 1", n)
		}
		// Two tabs at once: both work and end up with one token.
		type answer struct {
			status int
			token  any
		}
		tabs := make(chan answer, 4)
		for range cap(tabs) {
			go func() {
				body, _ := json.Marshal(e.refreshBody(e.Org, token(third)))
				r := httptest.NewRequest("POST", "/identity/v1/refresh", bytes.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				res, err := e.App.Test(r, 10000)
				if err != nil {
					tabs <- answer{token: err}
					return
				}
				defer res.Body.Close()
				var out map[string]any
				_ = json.NewDecoder(res.Body).Decode(&out)
				tabs <- answer{res.StatusCode, out["refresh_token"]}
			}()
		}
		kept := map[any]bool{}
		for range cap(tabs) {
			a := <-tabs
			if a.status != 200 {
				t.Fatalf("concurrent refresh: %+v", a)
			}
			kept[a.token] = true
		}
		if len(kept) != 1 || kept[token(third)] {
			t.Fatalf("concurrent refresh tokens = %d, want one new one", len(kept))
		}
		// One tab is a rotation behind the other: its request must not wait
		// for the current token's row, which the other tab locks first and
		// then waits for the session (a deadlock).
		behind := e.Must("POST", "/identity/v1/login", "", e.LoginBody(e.AliceEmail, e.Pass), 200).JSON
		ahead := refresh(token(behind), 200)
		tab := e.DB.MustBegin()
		defer tab.Rollback()
		tab.MustExec(`SELECT 1 FROM refresh_tokens WHERE secret_hash=$1 FOR UPDATE`, cryptox.Hash(token(ahead)))
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			if again := refresh(token(behind), 200); token(again) != token(ahead) {
				t.Error("the tab behind did not get the current token")
			}
		}()
		select {
		case <-answered:
		case <-time.After(5 * time.Second):
			t.Error("a repeated refresh waits for the current token's row")
		}
		if err := tab.Rollback(); err != nil {
			t.Fatal(err)
		}
		<-answered
		// Another boundary learns nothing from a spent token.
		other := e.refreshBody(e.Org, token(first))
		other["resource_id"] = e.Client
		e.Must("POST", "/identity/v1/refresh", "", other, 401)

		// After the grace it is a replay: the newest token goes too.
		e.DB.MustExec(`UPDATE refresh_tokens SET used_at=used_at-interval '31 seconds' WHERE used_at IS NOT NULL`)
		refresh(token(first), 401)
		if active(third) {
			t.Fatal("the replay left the session active")
		}
		refresh(token(third), 401)
		// Within the grace, but the session is over.
		fourth := e.Must("POST", "/identity/v1/login", "", e.LoginBody(e.AliceEmail, e.Pass), 200).JSON
		fifth := refresh(token(fourth), 200)
		e.DB.MustExec(`UPDATE sessions SET revoked_at=now() WHERE id=$1`, claims(t, fifth["access_token"].(string))["sid"])
		refresh(token(fourth), 401)
		// A token spent by a version without the grace has no salt.
		sixth := e.Must("POST", "/identity/v1/login", "", e.LoginBody(e.AliceEmail, e.Pass), 200).JSON
		refresh(token(sixth), 200)
		e.DB.MustExec(`UPDATE refresh_tokens SET successor_salt=NULL`)
		refresh(token(sixth), 401)
	})

	t.Run("oauth", func(t *testing.T) {
		client, stranger := e.hostedClient(), e.hostedClient()
		signIn := func() map[string]any {
			b := e.browser()
			return b.exchange(client, b.post("/hosted/login/password", url.Values{"ticket": {b.authorize(client).field("ticket")}, "email": {e.AliceEmail}, "password": {e.Pass}}))
		}
		refresh := func(as, token string, status int) map[string]any {
			t.Helper()
			got, out, _ := e.tokenCall(refreshForm(as, token), "")
			if got != status || (status == 400 && out["error"] != "invalid_grant") {
				t.Fatalf("refresh: %d %v, want %d", got, out, status)
			}
			return out
		}
		first := signIn()
		second := refresh(client, token(first), 200)
		if token(second) == token(first) {
			t.Fatal("refresh token did not rotate")
		}
		if again := refresh(client, token(first), 200); token(again) != token(second) || !active(again) || !active(second) {
			t.Fatal("a repeated refresh did not get the current token")
		}
		third := refresh(client, token(second), 200)
		if late := refresh(client, token(first), 200); token(late) != token(third) {
			t.Fatal("the current token is the end of the chain")
		}
		if n := e.count(`SELECT count(*) FROM oauth_requests WHERE kind='refresh' AND active AND client_id=$1`, client); n != 1 {
			t.Fatalf("unspent tokens = %d, want 1", n)
		}
		// Another client learns nothing from a spent token, and ends nothing.
		refresh(stranger, token(first), 400)
		fourth := refresh(client, token(third), 200)

		e.DB.MustExec(`UPDATE oauth_requests SET used_at=used_at-interval '31 seconds' WHERE used_at IS NOT NULL`)
		refresh(client, token(first), 400)
		if active(fourth) {
			t.Fatal("the replay left the grant active")
		}
		refresh(client, token(fourth), 400)

		// Within the grace, but the grant was revoked.
		fifth := signIn()
		sixth := refresh(client, token(fifth), 200)
		if status := httpForm(t, e, "/oauth/revoke", url.Values{"client_id": {client}, "token": {token(sixth)}}); status != 200 {
			t.Fatalf("revoke = %d", status)
		}
		refresh(client, token(fifth), 400)
	})
}
