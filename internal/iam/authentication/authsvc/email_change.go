package authsvc

import (
	"context"
	"crypto/subtle"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/i18n"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// emailCodeHash binds a code to the user and the address it was sent to.
func (s *Service) emailCodeHash(user identity.UserID, email, code string) []byte {
	return s.secrets.Hash("email_change:" + user.String() + ":" + email + ":" + code)
}

// StartEmailChange emails a code to the new address. Whether another account
// has that address is not told here (the code is sent all the same):
// ConfirmEmailChange says so to whoever proves they read its inbox.
func (a *Account) StartEmailChange(ctx context.Context, token authentication.Token, input authentication.EmailChangeRequest) (authentication.EmailCodeSent, error) {
	s := a.Service
	var out authentication.EmailCodeSent
	policy, err := a.emailChange(ctx, token)
	if err != nil {
		return out, err
	}
	email, err := input.Validate()
	if err != nil {
		return out, err
	}
	if s.deliverySvc == nil && s.delivery == nil {
		return out, errx.External("email delivery is not configured")
	}
	// An address that may not sign up here may not be changed to either.
	if err = s.screen(ctx, authentication.Context{EnvironmentID: token.EnvironmentID}, email, risk.MethodSignup); err != nil {
		return out, err
	}
	if err = s.emailAdmitted(ctx, token.EnvironmentID); err != nil {
		return out, err
	}
	tx, err := s.repository.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	account, err := a.emailAccount(ctx, tx, token, policy)
	if err != nil {
		return out, err
	}
	if email == account.Email {
		return out, errx.Validation("this is already your email")
	}
	if err = emailNotManaged(ctx, tx, token, email); err != nil {
		return out, err
	}
	current, err := tx.EmailChange(ctx, token.EnvironmentID, token.Subject)
	if err != nil {
		return out, err
	}
	code, err := s.secrets.Code()
	if err != nil {
		return out, err
	}
	next, err := current.Send(email, s.emailCodeHash(token.Subject, email, code), time.Now())
	if err != nil {
		return out, err
	}
	if err = tx.SaveEmailChange(ctx, token.EnvironmentID, token.Subject, next); err != nil {
		return out, err
	}
	if err = tx.Commit(); err != nil {
		return out, err
	}
	message := authentication.Message{Email: email, Purpose: authentication.PurposeEmailVerification, Code: code, Locale: i18n.Match(input.Locale), UserLocale: account.Locale}
	s.deliverLater(ctx, token.EnvironmentID, message, "environment", token.EnvironmentID, "purpose", message.Purpose)
	out.Destination, out.ExpiresAt = identity.MaskEmail(email), next.Expires.UTC()
	return out, nil
}

// ConfirmEmailChange enters the code: everything StartEmailChange checked is
// checked again (the switch, the directory or the session may have changed
// since), the address changes and the old one gets a notice.
func (a *Account) ConfirmEmailChange(ctx context.Context, token authentication.Token, input authentication.EmailChangeCode) (authentication.EmailChanged, error) {
	s := a.Service
	var out authentication.EmailChanged
	policy, err := a.emailChange(ctx, token)
	if err != nil {
		return out, err
	}
	if len(input.Code) != 8 {
		return out, authentication.ErrWrongEmailCode()
	}
	tx, err := s.repository.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	account, err := a.emailAccount(ctx, tx, token, policy)
	if err != nil {
		return out, err
	}
	pending, err := tx.EmailChange(ctx, token.EnvironmentID, token.Subject)
	if err != nil {
		return out, err
	}
	if !pending.Pending(time.Now()) {
		return out, authentication.ErrWrongEmailCode()
	}
	if subtle.ConstantTimeCompare(pending.CodeHash, s.emailCodeHash(token.Subject, pending.Email, input.Code)) != 1 {
		pending.Attempts++
		if err = tx.SaveEmailChange(ctx, token.EnvironmentID, token.Subject, pending); err != nil {
			return out, err
		}
		return out, commitThen(tx, authentication.ErrWrongEmailCode())
	}
	if err = emailNotManaged(ctx, tx, token, pending.Email); err != nil {
		return out, err
	}
	if out, err = tx.ChangeOwnEmail(ctx, token.EnvironmentID, token.Subject, token.SessionID, pending.Email); err != nil {
		return authentication.EmailChanged{}, err
	}
	if err = tx.Commit(); err != nil {
		return authentication.EmailChanged{}, err
	}
	if account.Email != "" {
		now := time.Now()
		notice := authentication.Message{Email: account.Email, Purpose: authentication.PurposeEmailChanged, NewEmail: identity.MaskEmail(pending.Email),
			OccurredAt: &now, Locale: i18n.Match(input.Locale), UserLocale: account.Locale}
		s.deliverLater(ctx, token.EnvironmentID, notice, "environment", token.EnvironmentID, "purpose", notice.Purpose)
	}
	return out, nil
}

// emailChange checks the caller and the environment's switch, before
// anything about the account is read.
func (a *Account) emailChange(ctx context.Context, token authentication.Token) (authentication.SignInPolicy, error) {
	var policy authentication.SignInPolicy
	if token.Purpose != authentication.PurposeApplication || token.APIKey != nil || token.Subject.IsZero() || token.SessionID.IsZero() {
		return policy, errx.Forbidden("a user access token is required")
	}
	if token.Impersonated() {
		return policy, errx.Forbidden("impersonated sessions cannot change the email")
	}
	policy, err := a.Service.signInPolicy(ctx, token.EnvironmentID)
	if err != nil {
		return policy, err
	}
	if !policy.EmailChangeOn() {
		return policy, authentication.ErrEmailChangeDisabled()
	}
	return policy, authentication.Fresh(token.AuthTime, time.Now(), "sign in again to change your email")
}

// emailAccount locks the user and refuses the ones who may not change their
// own email.
func (a *Account) emailAccount(ctx context.Context, tx authentication.Transaction, token authentication.Token, policy authentication.SignInPolicy) (authentication.EmailAccount, error) {
	account, err := tx.EmailAccount(ctx, token.EnvironmentID, token.Subject, token.SessionID)
	if err != nil {
		if unauthorizedErr(err) {
			// Machine users and deactivated accounts.
			return account, errx.Forbidden("a user access token is required")
		}
		return account, err
	}
	// A third party's app must not be able to take the account over.
	if !account.OwnSession {
		return account, errx.Forbidden("connected apps cannot change the email")
	}
	if account.Directory || account.SSO {
		return account, authentication.ErrEmailManaged()
	}
	if account.Email != "" {
		if err = emailNotManaged(ctx, tx, token, account.Email); err != nil {
			return account, err
		}
	}
	methods := policy.Methods()
	if !token.OrganizationID.IsZero() {
		// The way in that stays must work where the user is signed in.
		organization, err := tx.OrganizationMethods(ctx, token.EnvironmentID, token.OrganizationID)
		if err != nil {
			return account, err
		}
		methods.Password = methods.Password && organization.Password
		methods.EmailCode = methods.EmailCode && organization.EmailCode
		methods.Passkey = methods.Passkey && organization.Passkey
	}
	if !account.Keeps(methods) {
		return account, authentication.ErrSignInMethodRequired()
	}
	return account, nil
}

// emailNotManaged refuses an address of a domain whose organization enforces
// single sign-on: leaving it would avoid the SSO, taking it would lock the
// user out.
func emailNotManaged(ctx context.Context, tx authentication.Transaction, token authentication.Token, email string) error {
	enforced, err := tx.EmailRequiresSSO(ctx, token.EnvironmentID, token.Subject, email)
	if err != nil {
		return err
	}
	if enforced {
		return authentication.ErrEmailManaged()
	}
	return nil
}
