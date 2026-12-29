package authclient

import (
	"context"
	"time"
)

// EmailCodeSent is the answer of StartEmailChange.
type EmailCodeSent struct {
	// Destination is the new address, masked.
	Destination string    `json:"destination"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// EmailChanged is the answer of VerifyEmailChange.
type EmailChanged struct {
	Email string `json:"email"`
	// SessionsRevoked is how many of the user's other sessions ended; the
	// session of the token that asked stays.
	SessionsRevoked int `json:"sessions_revoked"`
	// IdentitiesUnlinked is how many social accounts stopped signing the
	// user in.
	IdentitiesUnlinked int `json:"identities_unlinked"`
}

// StartEmailChange emails an 8-digit code to the address the token's user
// wants to change to. The environment's sign-in policy must allow it (403
// EMAIL_CHANGE_DISABLED) and the user must have signed in recently (403
// REAUTHENTICATION_REQUIRED). An email a directory or an organization's
// single sign-on manages is 403 EMAIL_MANAGED, and a user who only signs in
// with social accounts 422 SIGN_IN_METHOD_REQUIRED. locale is the language of
// the email ("" = the environment's).
func (c *Client) StartEmailChange(ctx context.Context, token, environmentID, audience, email, locale string) (*EmailCodeSent, error) {
	var out EmailCodeSent
	err := c.request(ctx, "/me/email", token, map[string]string{"environment_id": environmentID, "audience": audience, "email": email, "locale": locale}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyEmailChange enters the code: the address becomes the user's verified
// email, their other sessions end, their social accounts are unlinked and the
// old address gets a notice (in locale). A wrong or expired code is 422
// INVALID_CODE; an address another account has, 409 EMAIL_TAKEN.
func (c *Client) VerifyEmailChange(ctx context.Context, token, environmentID, audience, code, locale string) (*EmailChanged, error) {
	var out EmailChanged
	err := c.request(ctx, "/me/email/verify", token, map[string]string{"environment_id": environmentID, "audience": audience, "code": code, "locale": locale}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
