package e2e_test

import (
	"net/url"
	"testing"

	"github.com/gofiber/fiber/v2"
)

// TestSessionLifetime: an environment's sign-in policy says how long its
// sessions last without use and in all, for the identity API and for plain
// OAuth grants alike. Without one both keep the 24-hour window.
func TestSessionLifetime(t *testing.T) {
	e := newEnv(t)
	const day = 86400
	policy := e.Base + "/sign-in-policy"
	client := e.hostedClient()
	set := func(idle, lifetime any, status int) Response {
		t.Helper()
		body := fiber.Map{"allow_password": true, "allow_email_code": true, "allow_social": true, "allow_password_reset": true}
		if idle != nil {
			body["session_idle_ttl_seconds"] = idle
		}
		if lifetime != nil {
			body["session_max_ttl_seconds"] = lifetime
		}
		return e.Must("PUT", policy, e.Owner, body, status)
	}
	seconds := func(query string, args ...any) float64 {
		t.Helper()
		var out float64
		if err := e.DB.Get(&out, query, args...); err != nil {
			t.Fatal(err)
		}
		return out
	}
	about := func(what string, got float64, want int) {
		t.Helper()
		if got < float64(want-120) || got > float64(want+5) {
			t.Fatalf("%s: %.0f s, want %d", what, got, want)
		}
	}
	sid := func(tokens map[string]any) string { return claims(t, tokens["access_token"].(string))["sid"].(string) }
	lasts := func(session string) float64 {
		return seconds(`SELECT extract(epoch FROM expires_at-authenticated_at)::float8 FROM sessions WHERE id=$1`, session)
	}
	idles := func(session string) float64 {
		return seconds(`SELECT extract(epoch FROM max(expires_at)-now())::float8 FROM refresh_tokens WHERE session_id=$1 AND used_at IS NULL`, session)
	}
	oauthIdles := func(session string) float64 {
		return seconds(`SELECT extract(epoch FROM max((data#>>'{Session,expires_at,refresh_token}')::timestamptz)-now())::float8 FROM oauth_requests
			WHERE environment_id=$1 AND kind='refresh' AND active AND data#>>'{Session,access_claims,Extra,sid}'=$2`, e.EnvID, session)
	}
	login := func() map[string]any {
		return e.Must("POST", "/identity/v1/login", "", e.LoginBody(e.AliceEmail, e.Pass), 200).JSON
	}
	refresh := func(token any, status int) Response {
		t.Helper()
		return e.Must("POST", "/identity/v1/refresh", "", fiber.Map{"environment_id": e.EnvID, "organization_id": e.Org, "application_id": e.Client, "resource_id": e.Res, "refresh_token": token}, status)
	}
	oauth := func() map[string]any {
		b := e.browser()
		tk := b.authorize(client).field("ticket")
		tokens := b.exchange(client, b.post("/hosted/login/password", url.Values{"ticket": {tk}, "email": {e.AliceEmail}, "password": {e.Pass}}))
		if tokens["refresh_token"] == nil {
			t.Fatalf("no refresh token: %v", tokens)
		}
		return tokens
	}
	oauthRefresh := func(tokens map[string]any) (int, map[string]any) {
		status, out, _ := e.tokenCall(refreshForm(client, tokens["refresh_token"].(string)), "")
		return status, out
	}
	// age moves a session and its grant back in time, as if it had signed in
	// that many days ago.
	age := func(session string, days int) {
		e.DB.MustExec(`UPDATE sessions SET created_at=created_at-make_interval(days => $2), authenticated_at=authenticated_at-make_interval(days => $2), expires_at=expires_at-make_interval(days => $2) WHERE id=$1`, session, days)
		e.DB.MustExec(`UPDATE oauth_requests SET data=jsonb_set(jsonb_set(data, '{Session,started}', to_jsonb((data#>>'{Session,started}')::timestamptz-make_interval(days => $3))),
			'{Session,deadline}', to_jsonb((data#>>'{Session,deadline}')::timestamptz-make_interval(days => $3)))
			WHERE environment_id=$1 AND data#>>'{Session,access_claims,Extra,sid}'=$2`, e.EnvID, session, days)
	}

	// The default.
	got := e.Must("GET", policy, e.Owner, nil, 200).JSON
	if got["session_idle_ttl_seconds"] != float64(day) || got["session_max_ttl_seconds"] != float64(day) {
		t.Fatalf("default = %v", got)
	}
	before, beforeOAuth := login(), oauth()
	about("default session", lasts(sid(before)), day)
	about("default refresh", idles(sid(before)), day)
	about("default OAuth refresh", oauthIdles(sid(beforeOAuth)), day)

	set(31*day, 90*day, 400)
	set(30*day, 91*day, 400)
	set(2*day, day, 400)
	set(60, day, 400)
	if got = set(30*day, 90*day, 200).JSON; got["session_idle_ttl_seconds"] != float64(30*day) || got["session_max_ttl_seconds"] != float64(90*day) {
		t.Fatalf("saved = %v", got)
	}
	// A client that does not know the fields keeps them.
	if got = set(nil, nil, 200).JSON; got["session_idle_ttl_seconds"] != float64(30*day) || got["session_max_ttl_seconds"] != float64(90*day) {
		t.Fatalf("omitted = %v", got)
	}

	// A session opened before keeps its own end.
	before = refresh(before["refresh_token"], 200).JSON
	about("older session after raising", idles(sid(before)), day)
	status, out := oauthRefresh(beforeOAuth)
	if status != 200 {
		t.Fatalf("older OAuth grant: %d %v", status, out)
	}
	about("older OAuth grant after raising", oauthIdles(sid(out)), day)

	// New ones slide: 40 days in, each refresh opens another idle window,
	// and near the end it stops at the maximum.
	direct, hosted := login(), oauth()
	about("session", lasts(sid(direct)), 90*day)
	about("refresh", idles(sid(direct)), 30*day)
	about("OAuth session", lasts(sid(hosted)), 90*day)
	about("OAuth refresh", oauthIdles(sid(hosted)), 30*day)
	for _, step := range []struct{ days, idle int }{{40, 30 * day}, {40, 10 * day}} {
		age(sid(direct), step.days)
		age(sid(hosted), step.days)
		direct = refresh(direct["refresh_token"], 200).JSON
		about("refresh of an aged session", idles(sid(direct)), step.idle)
		if status, out = oauthRefresh(hosted); status != 200 {
			t.Fatalf("aged OAuth grant: %d %v", status, out)
		}
		hosted = out
		about("OAuth refresh of an aged session", oauthIdles(sid(hosted)), step.idle)
	}

	// Lowering the maximum ends the sessions that are past it.
	set(7*day, 30*day, 200)
	refresh(direct["refresh_token"], 401)
	if status, out = oauthRefresh(hosted); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("OAuth grant past the lowered maximum: %d %v", status, out)
	}

	// Deleting the policy is the 24-hour default again.
	e.Must("DELETE", policy, e.Owner, nil, 204)
	about("session after delete", lasts(sid(login())), day)
	about("OAuth refresh after delete", oauthIdles(sid(oauth())), day)
}

// An idle refresh token ends the session's use even though the session's
// maximum is far away.
func TestSessionIdleEnds(t *testing.T) {
	e := newEnv(t)
	e.Must("PUT", e.Base+"/sign-in-policy", e.Owner, fiber.Map{"allow_password": true, "session_idle_ttl_seconds": 7 * 86400, "session_max_ttl_seconds": 90 * 86400}, 200)
	tokens := e.Must("POST", "/identity/v1/login", "", e.LoginBody(e.AliceEmail, e.Pass), 200).JSON
	body := fiber.Map{"environment_id": e.EnvID, "organization_id": e.Org, "application_id": e.Client, "resource_id": e.Res, "refresh_token": tokens["refresh_token"]}
	e.DB.MustExec(`UPDATE refresh_tokens SET expires_at=expires_at-interval '8 days' WHERE session_id=$1`, claims(t, tokens["access_token"].(string))["sid"])
	e.Must("POST", "/identity/v1/refresh", "", body, 401)
}
