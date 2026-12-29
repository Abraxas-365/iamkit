package authclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEmailChange(t *testing.T) {
	bodies := map[string]map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer at" {
			t.Errorf("%s %s: %v", r.Method, r.URL.Path, err)
		}
		bodies[r.URL.Path] = body
		if r.URL.Path == "/identity/v1/me/email" {
			w.WriteHeader(202)
			io.WriteString(w, `{"destination":"n•••@example.org","expires_at":"2026-12-29T12:00:00Z"}`)
			return
		}
		io.WriteString(w, `{"email":"new@example.org","sessions_revoked":2,"identities_unlinked":1}`)
	}))
	defer server.Close()
	c := New(server.URL)
	sent, err := c.StartEmailChange(context.Background(), "at", "env", "https://api", "new@example.org", "es")
	if err != nil || sent.Destination != "n•••@example.org" || sent.ExpiresAt.IsZero() {
		t.Fatalf("sent = %+v %v", sent, err)
	}
	if b := bodies["/identity/v1/me/email"]; b["environment_id"] != "env" || b["audience"] != "https://api" || b["email"] != "new@example.org" || b["locale"] != "es" {
		t.Fatalf("body = %v", b)
	}
	changed, err := c.VerifyEmailChange(context.Background(), "at", "env", "https://api", "12345678", "")
	if err != nil || changed.Email != "new@example.org" || changed.SessionsRevoked != 2 || changed.IdentitiesUnlinked != 1 {
		t.Fatalf("changed = %+v %v", changed, err)
	}
	if b := bodies["/identity/v1/me/email/verify"]; b["code"] != "12345678" {
		t.Fatalf("body = %v", b)
	}
}
