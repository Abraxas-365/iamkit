package authentication

import (
	"time"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// Self-service email change (POST /identity/v1/me/email, then …/verify), off
// unless the sign-in policy's allow_email_change is on. The address changes
// once the user enters the code sent to the new one. The session that asked
// stays, every other one ends, social identities are unlinked (they were
// linked for the old address) and the old address gets a notice.

// EmailChange is an address the user asked to change to: the hashed code
// sent to it and the counters that limit sends and guesses. One per user;
// asking for another address replaces address and code but keeps the sending
// counters, so switching addresses does not lift that limit. Attempts count
// the guesses at one code.
type EmailChange struct {
	Email       string     `db:"email"`
	CodeHash    []byte     `db:"code_hash"`
	Expires     *time.Time `db:"expires_at"`
	Sent        *time.Time `db:"sent_at"`
	Attempts    int        `db:"attempts"`
	CodesSent   int        `db:"codes_sent"`
	CodesWindow *time.Time `db:"codes_window"`
}

// Send returns the change that emails a new code (hash, expiring
// config.ChallengeTTL after now) to email, or a 429 error within
// config.FactorCodeCooldown of the last code or past
// config.FactorCodesPerHour.
func (e EmailChange) Send(email string, hash []byte, now time.Time) (EmailChange, error) {
	if e.Sent != nil && now.Sub(*e.Sent) < config.FactorCodeCooldown {
		err := errx.TooManyRequests("a code was just sent; wait a few seconds before asking for another")
		err.Code = "CODE_COOLDOWN"
		return e, err
	}
	sent, window := 0, now
	if e.CodesWindow != nil && now.Sub(*e.CodesWindow) < time.Hour {
		sent, window = e.CodesSent, *e.CodesWindow
	}
	if sent >= config.FactorCodesPerHour {
		err := errx.TooManyRequests("too many codes sent; try again later")
		err.Code = "CODE_LIMIT"
		return e, err
	}
	expires := now.Add(config.ChallengeTTL)
	return EmailChange{Email: email, CodeHash: hash, Expires: &expires, Sent: &now, CodesSent: sent + 1, CodesWindow: &window}, nil
}

// Pending reports whether a code can still be entered at now.
func (e EmailChange) Pending(now time.Time) bool {
	return len(e.CodeHash) > 0 && e.Expires != nil && now.Before(*e.Expires) && e.Attempts < config.MFAAttempts
}

// EmailCodeSent answers a started change; Destination is masked.
type EmailCodeSent struct {
	Destination string    `json:"destination"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// EmailChanged answers a finished change: the new address, how many other
// sessions ended and how many social identities were unlinked.
type EmailChanged struct {
	Email              string `json:"email"`
	SessionsRevoked    int    `json:"sessions_revoked"`
	IdentitiesUnlinked int    `json:"identities_unlinked"`
}

// EmailAccount is what decides whether a user may change their own email.
type EmailAccount struct {
	Email string `db:"email"`
	// Locale is their preferred language ("" when unknown).
	Locale string `db:"locale"`
	// OwnSession: the session is the user's own sign-in to one of the
	// environment's applications, not one a third party (a protected
	// resource's client, or an OAuth client that is external, made from a
	// preset or needs consent), a token exchange or an API key holds.
	OwnSession bool `db:"own_session"`
	// Directory: a SCIM directory manages the user. SSO: an organization's
	// active connection signs them in.
	Directory bool `db:"directory"`
	SSO       bool `db:"sso"`
	// Social is how many social identities the change unlinks; the rest are
	// the ways in that stay.
	Social    int  `db:"social"`
	Password  bool `db:"password"`
	EmailCode bool `db:"email_code"`
	Passkey   bool `db:"passkey"`
}

// Keeps reports whether the user can still sign in with one of methods once
// the social identities are unlinked.
func (a EmailAccount) Keeps(methods Methods) bool {
	return a.Social == 0 || (a.Password && methods.Password) || (a.EmailCode && methods.EmailCode) || (a.Passkey && methods.Passkey)
}

// EmailChangeOn reads AllowEmailChange (nil: off, the default).
func (p SignInPolicy) EmailChangeOn() bool { return p.AllowEmailChange != nil && *p.AllowEmailChange }

// Codes of the email change errors.
const (
	CodeEmailChangeDisabled  = "EMAIL_CHANGE_DISABLED"
	CodeEmailManaged         = "EMAIL_MANAGED"
	CodeEmailTaken           = "EMAIL_TAKEN"
	CodeSignInMethodRequired = "SIGN_IN_METHOD_REQUIRED"
)

// ErrEmailChangeDisabled: the environment does not let users change their
// own email.
func ErrEmailChangeDisabled() error {
	e := errx.Forbidden("changing your email is not available; contact your administrator")
	e.Code = CodeEmailChangeDisabled
	return e
}

// ErrEmailManaged: the address (the current or the new one) belongs to an
// organization that manages it through a directory or single sign-on.
func ErrEmailManaged() error {
	e := errx.Forbidden("this email is managed by an organization; contact its administrator")
	e.Code = CodeEmailManaged
	return e
}

// ErrEmailTaken answers a correct code for an address another account has.
// It is never answered before the code: that would tell anyone which
// addresses have an account.
func ErrEmailTaken() error {
	e := errx.Conflict("another account already uses this email")
	e.Code = CodeEmailTaken
	return e
}

// ErrSignInMethodRequired: the user signs in with social identities only,
// which the change unlinks.
func ErrSignInMethodRequired() error {
	e := errx.Business("add a passkey before changing your email: your social sign-in will be unlinked")
	e.Code = CodeSignInMethodRequired
	return e
}

// ErrWrongEmailCode answers a wrong, expired or missing code: 422, so
// clients do not mistake it for an expired access token.
func ErrWrongEmailCode() error {
	e := errx.Business("invalid verification code")
	e.Code = "INVALID_CODE"
	return e
}

// EmailChangeRequest is POST /identity/v1/me/email; Locale is the language
// of the email ("" = the environment's).
type EmailChangeRequest struct {
	Email  string `json:"email"`
	Locale string `json:"locale"`
}

// EmailChangeCode is POST /identity/v1/me/email/verify; Locale is the
// language of the notice to the old address.
type EmailChangeCode struct {
	Code   string `json:"code"`
	Locale string `json:"locale"`
}

// Validate normalizes the address.
func (r EmailChangeRequest) Validate() (string, error) { return identity.Email(r.Email) }
