package oauthfosite

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
)

// A rotated refresh token is derived from the one it replaces, and it is a
// token fosite's own strategy validates.
func TestRefreshSuccessor(t *testing.T) {
	ctx := context.Background()
	// Longer than the 32 bytes fosite signs with.
	secret := []byte(strings.Repeat("s", 32) + "more")
	hmac := compose.NewOAuth2HMACStrategy(&fosite.Config{GlobalSecret: secret, RefreshTokenLifespan: time.Hour})
	s := &formatStrategy{HMACSHAStrategy: hmac, secret: secret}
	request := func(grant, token string) *fosite.AccessRequest {
		r := fosite.NewAccessRequest(NewSession())
		r.GrantTypes = fosite.Arguments{grant}
		r.Form = url.Values{"refresh_token": {token}}
		return r
	}
	first, _, err := s.GenerateRefreshToken(ctx, request("authorization_code", ""))
	if err != nil {
		t.Fatal(err)
	}
	if other, _, _ := s.GenerateRefreshToken(ctx, request("authorization_code", "")); other == first {
		t.Fatal("a grant's first token is not random")
	}
	next, signature, err := s.GenerateRefreshToken(ctx, request("refresh_token", first))
	if err != nil || next == first {
		t.Fatalf("next = %q %v", next, err)
	}
	if err = s.ValidateRefreshToken(ctx, request("refresh_token", next), next); err != nil {
		t.Fatalf("fosite refuses the derived token: %v", err)
	}
	if got := s.RefreshTokenSignature(ctx, next); got != signature {
		t.Fatalf("signature = %q, want %q", signature, got)
	}
	if again, _ := successor(secret, first); again != next {
		t.Fatal("the successor is not stable")
	}
	if other, _ := successor([]byte(strings.Repeat("x", 32)), first); other == next {
		t.Fatal("the successor does not depend on the secret")
	}
	// The last character of a token's key has unused bits, so fosite takes
	// several spellings of it: all have the same successor.
	key, sign, _ := strings.Cut(first, ".")
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, key[len(key)-1])
	alias := key[:len(key)-1] + string(alphabet[last^1]) + "." + sign
	if err = s.ValidateRefreshToken(ctx, request("refresh_token", alias), alias); err != nil {
		t.Fatalf("not an alias: %v", err)
	}
	if other, _ := successor(secret, alias); other != next {
		t.Fatal("the successor depends on how the token is spelled")
	}
	// A repeated request keeps the token it runs with.
	kept, _, err := s.GenerateRefreshToken(context.WithValue(ctx, repeatedKey{}, true), request("refresh_token", next))
	if err != nil || kept != next {
		t.Fatalf("repeated = %q %v", kept, err)
	}
}
