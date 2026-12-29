package authsvc

import (
	"context"
	"testing"
	"time"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// emailTransaction adds the email change queries to the shared fake.
type emailTransaction struct {
	*testTransaction
	account authentication.EmailAccount
	pending authentication.EmailChange
	// enforced is the email whose organization enforces single sign-on.
	enforced  string
	changedTo string
	changeErr error
}

func (t *emailTransaction) EmailAccount(context.Context, identity.EnvironmentID, identity.UserID, identity.SessionID) (authentication.EmailAccount, error) {
	return t.account, t.lookup
}
func (t *emailTransaction) EmailRequiresSSO(_ context.Context, _ identity.EnvironmentID, _ identity.UserID, email string) (bool, error) {
	return email == t.enforced, nil
}
func (t *emailTransaction) EmailChange(context.Context, identity.EnvironmentID, identity.UserID) (authentication.EmailChange, error) {
	return t.pending, nil
}
func (t *emailTransaction) SaveEmailChange(_ context.Context, _ identity.EnvironmentID, _ identity.UserID, c authentication.EmailChange) error {
	t.pending = c
	return nil
}
func (t *emailTransaction) ChangeOwnEmail(_ context.Context, _ identity.EnvironmentID, _ identity.UserID, _ identity.SessionID, email string) (authentication.EmailChanged, error) {
	if t.changeErr != nil {
		return authentication.EmailChanged{}, t.changeErr
	}
	t.changedTo = email
	return authentication.EmailChanged{Email: email, SessionsRevoked: 1}, nil
}

type emailRepository struct{ tx *emailTransaction }

func (r emailRepository) Begin(context.Context) (authentication.Transaction, error) { return r.tx, nil }

func newEmailChange(allowed bool) (*Account, *emailTransaction, *recordingDelivery) {
	tx := &emailTransaction{testTransaction: &testTransaction{}, account: authentication.EmailAccount{Email: "old@example.com", OwnSession: true, Password: true}}
	mail := &recordingDelivery{}
	s := New(emailRepository{tx}, testPasswords{}, testSecrets{}, mail)
	policy := authentication.DefaultSignInPolicy()
	policy.AllowEmailChange = &allowed
	s.SetSignInPolicies(NewSignInPolicies(signInRepository{policy: &policy}))
	return s.Accounts(), tx, mail
}

func TestEmailChange(t *testing.T) {
	ctx := context.Background()
	request := authentication.EmailChangeRequest{Email: " New@Example.org "}
	code := authentication.EmailChangeCode{Code: "12345678"}

	t.Run("changes after the code and tells the old address", func(t *testing.T) {
		a, tx, mail := newEmailChange(true)
		sent, err := a.StartEmailChange(ctx, accountToken(), request)
		if err != nil || sent.Destination != "n•••@example.org" || !tx.committed || tx.changedTo != "" {
			t.Fatalf("sent=%+v err=%v changed=%q", sent, err, tx.changedTo)
		}
		a.WaitDeliveries(time.Second)
		if len(mail.got) != 1 || mail.got[0].Email != "new@example.org" || mail.got[0].Code != "12345678" || mail.got[0].Purpose != authentication.PurposeEmailVerification {
			t.Fatalf("code mail = %+v", mail.got)
		}
		out, err := a.ConfirmEmailChange(ctx, accountToken(), code)
		if err != nil || out.Email != "new@example.org" || tx.changedTo != "new@example.org" {
			t.Fatalf("out=%+v err=%v", out, err)
		}
		a.WaitDeliveries(time.Second)
		if len(mail.got) != 2 || mail.got[1].Email != "old@example.com" || mail.got[1].Purpose != authentication.PurposeEmailChanged || mail.got[1].NewEmail != "n•••@example.org" || mail.got[1].Code != "" {
			t.Fatalf("notice = %+v", mail.got)
		}
	})

	t.Run("refusals, at the start and at the code", func(t *testing.T) {
		managed := authentication.CodeEmailManaged
		for name, c := range map[string]struct {
			off    bool
			change func(*emailTransaction, *authentication.Token)
			code   string
		}{
			"switch off":    {off: true, code: authentication.CodeEmailChangeDisabled},
			"stale sign-in": {change: func(_ *emailTransaction, k *authentication.Token) { k.AuthTime = time.Now().Add(-time.Hour).Unix() }, code: "REAUTHENTICATION_REQUIRED"},
			"api key":       {change: func(_ *emailTransaction, k *authentication.Token) { k.APIKey = &authentication.APIKeyClaims{} }, code: "FORBIDDEN"},
			"impersonated": {change: func(_ *emailTransaction, k *authentication.Token) {
				k.ActorID = identity.MustParseOperatorID(accountUser.String())
			}, code: "FORBIDDEN"},
			"connected app":    {change: func(tx *emailTransaction, _ *authentication.Token) { tx.account.OwnSession = false }, code: "FORBIDDEN"},
			"directory":        {change: func(tx *emailTransaction, _ *authentication.Token) { tx.account.Directory = true }, code: managed},
			"organization sso": {change: func(tx *emailTransaction, _ *authentication.Token) { tx.account.SSO = true }, code: managed},
			"old domain":       {change: func(tx *emailTransaction, _ *authentication.Token) { tx.enforced = "old@example.com" }, code: managed},
			"new domain":       {change: func(tx *emailTransaction, _ *authentication.Token) { tx.enforced = "new@example.org" }, code: managed},
			"only social": {change: func(tx *emailTransaction, _ *authentication.Token) {
				tx.account.Social, tx.account.Password = 1, false
			}, code: authentication.CodeSignInMethodRequired},
			"password the organization refuses": {change: func(tx *emailTransaction, _ *authentication.Token) {
				tx.account.Social, tx.methods = 1, &authentication.Methods{Social: true}
			}, code: authentication.CodeSignInMethodRequired},
		} {
			a, tx, mail := newEmailChange(!c.off)
			tx.pending, _ = authentication.EmailChange{}.Send("new@example.org", a.emailCodeHash(accountUser, "new@example.org", code.Code), time.Now().Add(-time.Minute))
			token := accountToken()
			if c.change != nil {
				c.change(tx, &token)
			}
			t.Log(name)
			_, err := a.StartEmailChange(ctx, token, request)
			accountErr(t, err, map[bool]int{true: 422, false: 403}[c.code == authentication.CodeSignInMethodRequired], c.code)
			_, err = a.ConfirmEmailChange(ctx, token, code)
			accountErr(t, err, map[bool]int{true: 422, false: 403}[c.code == authentication.CodeSignInMethodRequired], c.code)
			a.WaitDeliveries(time.Second)
			if tx.changedTo != "" || len(mail.got) != 0 {
				t.Fatalf("%s: changed=%q mail=%d", name, tx.changedTo, len(mail.got))
			}
		}
	})

	t.Run("wrong codes run out", func(t *testing.T) {
		a, tx, _ := newEmailChange(true)
		if _, err := a.StartEmailChange(ctx, accountToken(), request); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < config.MFAAttempts; i++ {
			_, err := a.ConfirmEmailChange(ctx, accountToken(), authentication.EmailChangeCode{Code: "00000000"})
			accountErr(t, err, 422, "INVALID_CODE")
		}
		_, err := a.ConfirmEmailChange(ctx, accountToken(), code)
		accountErr(t, err, 422, "INVALID_CODE")
		if tx.changedTo != "" {
			t.Fatal("changed after the attempts ran out")
		}
	})

	t.Run("expired code", func(t *testing.T) {
		a, tx, _ := newEmailChange(true)
		tx.pending, _ = authentication.EmailChange{}.Send("new@example.org", a.emailCodeHash(accountUser, "new@example.org", code.Code), time.Now().Add(-config.ChallengeTTL))
		_, err := a.ConfirmEmailChange(ctx, accountToken(), code)
		accountErr(t, err, 422, "INVALID_CODE")
	})

	t.Run("same address and cooldown", func(t *testing.T) {
		a, _, _ := newEmailChange(true)
		_, err := a.StartEmailChange(ctx, accountToken(), authentication.EmailChangeRequest{Email: "OLD@example.com"})
		accountErr(t, err, 400, "")
		if _, err = a.StartEmailChange(ctx, accountToken(), request); err != nil {
			t.Fatal(err)
		}
		_, err = a.StartEmailChange(ctx, accountToken(), authentication.EmailChangeRequest{Email: "another@example.org"})
		accountErr(t, err, 429, "CODE_COOLDOWN")
	})

	t.Run("taken only after the code", func(t *testing.T) {
		a, tx, mail := newEmailChange(true)
		tx.changeErr = authentication.ErrEmailTaken()
		if _, err := a.StartEmailChange(ctx, accountToken(), request); err != nil {
			t.Fatal(err)
		}
		_, err := a.ConfirmEmailChange(ctx, accountToken(), code)
		accountErr(t, err, 409, authentication.CodeEmailTaken)
		a.WaitDeliveries(time.Second)
		if len(mail.got) != 1 {
			t.Fatalf("a refused change was announced: %+v", mail.got)
		}
	})
}

// Switching addresses keeps the counters, and an hour resets them.
func TestEmailChangeLimits(t *testing.T) {
	now := time.Now()
	var c authentication.EmailChange
	var err error
	for i := 0; i < config.FactorCodesPerHour; i++ {
		if c, err = c.Send("a@example.org", []byte("x"), now); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		now = now.Add(time.Minute)
	}
	_, err = c.Send("b@example.org", []byte("x"), now)
	accountErr(t, err, 429, "CODE_LIMIT")
	if c, err = c.Send("b@example.org", []byte("x"), now.Add(time.Hour)); err != nil || c.CodesSent != 1 {
		t.Fatalf("after an hour: %+v %v", c, err)
	}
}
