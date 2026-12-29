package oauthfosite

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/ory/fosite"
)

// refreshPrefix starts every refresh token (fosite's prefixed strategy).
const refreshPrefix = "ory_rt_"

// successor derives the refresh token that replaces raw, and its signature.
// Only the signature's hash is stored, so a repeated request is answered by
// deriving it again; without the deployment's secret a spent token says
// nothing about it. It derives from raw's signature, which is what names
// raw's row: fosite takes several spellings of the part before it. The
// result is an ordinary fosite handle (<key>.<HMAC-SHA512/256 of key>),
// which its strategy validates.
func successor(secret []byte, raw string) (token, signature string) {
	next := hmac.New(sha256.New, secret)
	next.Write([]byte("iamkit refresh successor\x00" + raw[strings.LastIndex(raw, ".")+1:]))
	key := next.Sum(nil)
	sign := hmac.New(sha512.New512_256, secret[:32])
	sign.Write(key)
	signature = base64.RawURLEncoding.EncodeToString(sign.Sum(nil))
	return refreshPrefix + base64.RawURLEncoding.EncodeToString(key) + "." + signature, signature
}

// GenerateRefreshToken derives a refresh grant's token from the one it
// spends; the first token of a grant is random. A repeated request
// (RepeatedRefresh) gets the grant's current token as it is.
func (s *formatStrategy) GenerateRefreshToken(ctx context.Context, r fosite.Requester) (string, string, error) {
	ar, ok := r.(fosite.AccessRequester)
	if !ok || !ar.GetGrantTypes().ExactOne("refresh_token") {
		return s.HMACSHAStrategy.GenerateRefreshToken(ctx, r)
	}
	presented := r.GetRequestForm().Get("refresh_token")
	if repeated(ctx) {
		return presented, s.RefreshTokenSignature(ctx, presented), nil
	}
	token, signature := successor(s.secret, presented)
	return token, signature, nil
}

type repeatedKey struct{}

func repeated(ctx context.Context) bool {
	on, _ := ctx.Value(repeatedKey{}).(bool)
	return on
}

// RepeatedRefresh is what a refresh grant runs with: raw itself, unless raw
// was spent less than config.RefreshGrace ago (another tab, a retry after a
// lost answer). Then it is the grant's current token, in a context where
// the grant issues an access token and keeps that refresh token. A token
// spent earlier stays raw, and fosite revokes its family. Run it inside
// WithTokenLock; fosite still authenticates the client and checks the token.
func (s *Store) RepeatedRefresh(ctx context.Context, raw string) (context.Context, string, error) {
	type state struct {
		Active bool `db:"active"`
		Spent  bool `db:"spent"`
		Recent bool `db:"recent"`
	}
	load := func(token string) (st state, err error) {
		err = s.DB.GetContext(ctx, &st, `SELECT active,used_at IS NOT NULL AS spent,COALESCE(used_at>clock_timestamp()-$3*interval '1 second',false) AS recent
			FROM oauth_requests WHERE environment_id=$1 AND kind='refresh' AND signature_hash=$2 AND expires_at>clock_timestamp()`,
			s.Environment, SignatureHash(token[strings.LastIndex(token, ".")+1:]), config.RefreshGrace.Seconds())
		if errors.Is(err, sql.ErrNoRows) {
			return state{}, nil
		}
		return st, wrap(err, "read OAuth refresh token")
	}
	st, err := load(raw)
	if err != nil || st.Active || !st.Recent {
		return ctx, raw, err
	}
	// Each token names the next: stop at the one not spent yet. A revoked
	// grant has none.
	for token := raw; st.Spent; {
		token, _ = successor(s.secret, token)
		if st, err = load(token); err != nil {
			return ctx, raw, err
		}
		if st.Active {
			return context.WithValue(ctx, repeatedKey{}, true), token, nil
		}
	}
	return ctx, raw, nil
}
