package authsvc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

type testRepository struct{ tx *testTransaction }

func (r testRepository) Begin(context.Context) (authentication.Transaction, error) { return r.tx, nil }

type testTransaction struct {
	authentication.Transaction
	lookup                error
	resolve               error
	user                  identity.UserID
	sso                   bool
	committed, rolledBack bool
	// account state for lockout/expiry tests
	failures    int
	lockedUntil *time.Time
	changed     time.Time
	newHash     string
	rehashed    []string
	rehashErr   error
	audited     []string
	// methods the boundary organization allows (nil: all)
	methods *authentication.Methods
	// users domain join was asked about
	joined []identity.UserID
}

func (t *testTransaction) JoinByDomain(_ context.Context, _ identity.EnvironmentID, user identity.UserID) error {
	t.joined = append(t.joined, user)
	return nil
}

func (t *testTransaction) OrganizationMethods(context.Context, identity.EnvironmentID, identity.OrganizationID) (authentication.Methods, error) {
	if t.methods == nil {
		return authentication.AllMethods(), nil
	}
	return *t.methods, nil
}

func (t *testTransaction) SSORequired(context.Context, authentication.Context, string) (bool, error) {
	return t.sso, nil
}

func (t *testTransaction) PasswordUser(context.Context, authentication.Context, string) (authentication.PasswordAccount, error) {
	changed := t.changed
	if changed.IsZero() {
		changed = time.Now()
	}
	return authentication.PasswordAccount{ID: t.user, Email: "user@example.com", Hash: "hash", Failures: t.failures, LockedUntil: t.lockedUntil, Changed: changed}, t.lookup
}
func (t *testTransaction) SetLoginFailures(_ context.Context, _ identity.UserID, failures int, until *time.Time) error {
	t.failures, t.lockedUntil = failures, until
	return nil
}
func (t *testTransaction) SetPassword(_ context.Context, _ identity.EnvironmentID, _ identity.UserID, hash string) error {
	t.newHash, t.changed, t.failures, t.lockedUntil = hash, time.Now(), 0, nil
	return nil
}
func (t *testTransaction) RehashPassword(_ context.Context, _ identity.EnvironmentID, _ identity.UserID, old, hash string) error {
	t.rehashed = append(t.rehashed, old+"→"+hash)
	return t.rehashErr
}
func (t *testTransaction) Audit(_ context.Context, m authentication.Mutation) error {
	t.audited = append(t.audited, m.Action)
	return nil
}
func (t *testTransaction) Refresh(context.Context, authentication.Context, []byte) (authentication.Session, error) {
	return authentication.Session{ID: identity.MustParseSessionID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"), User: t.user, Expires: time.Now().Add(time.Hour), Authenticated: time.Now()}, t.lookup
}
func (t *testTransaction) Challenge(context.Context, identity.ChallengeID, identity.UserID, string) (authentication.Challenge, error) {
	return authentication.Challenge{}, t.lookup
}
func (t *testTransaction) EligibleChallengeUser(context.Context, identity.EnvironmentID, string, string) (identity.UserID, string, error) {
	return t.user, "user@example.com", t.lookup
}
func (t *testTransaction) RecentChallenges(context.Context, identity.UserID, string) (int, error) {
	return 0, nil
}
func (t *testTransaction) CreateChallenge(context.Context, identity.ChallengeID, identity.UserID, string, identity.EnvironmentID, []byte) error {
	return nil
}
func (t *testTransaction) Resolve(context.Context, authentication.Context, identity.UserID) (authentication.Access, error) {
	return authentication.Access{Audience: "api"}, t.resolve
}
func (t *testTransaction) CreateSession(context.Context, authentication.Context, identity.UserID, identity.SessionID, time.Time, time.Time, []string) error {
	return nil
}
func (t *testTransaction) SaveRefresh(context.Context, []byte, identity.UserID, identity.SessionID, time.Time) error {
	return nil
}
func (t *testTransaction) UseRefresh(context.Context, []byte, []byte) error          { return nil }
func (t *testTransaction) Commit() error                                             { t.committed = true; return nil }
func (t *testTransaction) Rollback() error                                           { t.rolledBack = true; return nil }
func (t *testTransaction) RevokeSession(context.Context, identity.SessionID) error   { return nil }
func (t *testTransaction) FailChallenge(context.Context, identity.ChallengeID) error { return nil }
func (t *testTransaction) CompleteChallenge(context.Context, identity.ChallengeID, identity.UserID, string, identity.EnvironmentID, string) error {
	return nil
}

type testPasswords struct{ mismatch, stale bool }

func (testPasswords) Hash(string) (string, error) { return "hash", nil }
func (p testPasswords) Compare(string, string) (bool, bool) {
	return !p.mismatch, !p.mismatch && p.stale
}

type testSecrets struct{}

func (testSecrets) Generate(string) (string, []byte, error) { return "refresh", []byte("hash"), nil }
func (testSecrets) Hash(s string) []byte                    { return []byte(s) }
func (testSecrets) Code() (string, error)                   { return "12345678", nil }
func (testSecrets) Salt() ([]byte, error)                   { return []byte("salt"), nil }
func (testSecrets) Successor(_, raw string, _ []byte) (string, []byte) {
	return raw + "+", []byte(raw + "+")
}

type failedDelivery struct{}

func (failedDelivery) Send(context.Context, authentication.Message) error {
	return errx.External("unavailable")
}
func testBoundary() authentication.Context {
	id := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	return authentication.Context{
		EnvironmentID:  identity.MustParseEnvironmentID(id),
		OrganizationID: identity.MustParseOrganizationID(id),
		ApplicationID:  identity.MustParseApplicationID(id),
		ResourceID:     identity.MustParseResourceID(id),
	}
}
func TestLookupFailuresRemainInternal(t *testing.T) {
	failure := errx.Internal("database unavailable")
	for _, op := range []string{"login", "refresh", "challenge"} {
		t.Run(op, func(t *testing.T) {
			tx := &testTransaction{lookup: failure}
			s := New(testRepository{tx}, testPasswords{}, testSecrets{}, nil)
			var err error
			switch op {
			case "login":
				_, err = s.Login(context.Background(), testBoundary(), "user@example.com", "password", "")
			case "refresh":
				_, err = s.Refresh(context.Background(), testBoundary(), "ik_refresh_test")
			case "challenge":
				_, err = s.VerifyChallenge(context.Background(), testBoundary(), identity.MustParseChallengeID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"), "12345678", "login", "")
			}
			if !errors.Is(err, failure) {
				t.Fatalf("lost persistence error: %v", err)
			}
			if tx.committed || !tx.rolledBack {
				t.Fatal("lookup failure must roll back")
			}
		})
	}
}
func TestDeliveryFailureDoesNotRevealEligibility(t *testing.T) {
	for _, raw := range []string{"", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"} {
		var user identity.UserID
		if raw != "" {
			user = identity.MustParseUserID(raw)
		}
		tx := &testTransaction{user: user}
		s := New(testRepository{tx}, testPasswords{}, testSecrets{}, failedDelivery{})
		id, err := s.InitiateChallenge(context.Background(), testBoundary().EnvironmentID, "user@example.com", "login", "")
		if err != nil || id.IsZero() {
			t.Fatalf("eligibility leaked: %q %v", raw, err)
		}
		// The email goes out after the answer: an account's challenge is
		// kept (it expires unused when the email fails); nothing is kept for
		// an unknown address.
		if !s.WaitDeliveries(time.Second) {
			t.Fatal("delivery still running")
		}
		if tx.committed != (raw != "") || !tx.rolledBack {
			t.Fatalf("committed=%v rolledBack=%v", tx.committed, tx.rolledBack)
		}
	}
}
func TestIssuedBoundaryIsCanonical(t *testing.T) {
	b := testBoundary()
	for _, op := range []string{"login", "refresh"} {
		user := identity.MustParseUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
		tx := &testTransaction{user: user}
		s := New(testRepository{tx}, testPasswords{}, testSecrets{}, nil)
		var out authentication.Issued
		var err error
		if op == "login" {
			var result authentication.Result
			result, err = s.Login(context.Background(), b, "user@example.com", "password", "")
			out = result.Issued
		} else {
			out, err = s.Refresh(context.Background(), b, "ik_refresh_test")
		}
		if err != nil {
			t.Fatal(err)
		}
		if out.Context != testBoundary() {
			t.Fatalf("noncanonical %s: %+v", op, out.Context)
		}
	}
}

// A username login is held to the account email's SSO enforcement only once
// the password matched, so SSO_REQUIRED never reveals that a username exists.
func TestEnforcedSSOBlocksUsernameLoginAfterPassword(t *testing.T) {
	user := identity.MustParseUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	for _, c := range []struct {
		name   string
		tx     *testTransaction
		wrong  bool
		status int
	}{
		{"unknown", &testTransaction{sso: true, lookup: errx.Unauthorized("no such user")}, true, 401},
		{"wrong password", &testTransaction{sso: true, user: user}, true, 401},
		{"right password", &testTransaction{sso: true, user: user}, false, 403},
	} {
		s := New(testRepository{c.tx}, testPasswords{mismatch: c.wrong}, testSecrets{}, nil)
		_, err := s.Login(context.Background(), testBoundary(), "Someone", "password", "")
		var e *errx.Error
		if !errx.As(err, &e) || e.HTTPStatus != c.status {
			t.Fatalf("%s: want %d, got %v", c.name, c.status, err)
		}
		if c.status == 403 && e.Code != "SSO_REQUIRED" {
			t.Fatalf("%s: want SSO_REQUIRED, got %v", c.name, err)
		}
	}
}

// A login where the organization enforces SSO fails with 403 SSO_REQUIRED
// whether or not the account exists or the password matches.
func TestEnforcedSSOBlocksPasswordLogin(t *testing.T) {
	for _, tx := range []*testTransaction{
		{sso: true, user: identity.MustParseUserID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")},
		{sso: true, lookup: errx.Unauthorized("no such user")},
	} {
		s := New(testRepository{tx}, testPasswords{mismatch: true}, testSecrets{}, nil)
		_, err := s.Login(context.Background(), testBoundary(), "user@example.com", "password", "")
		var e *errx.Error
		if !errx.As(err, &e) || e.HTTPStatus != 403 || e.Code != "SSO_REQUIRED" {
			t.Fatalf("want SSO_REQUIRED, got %v", err)
		}
		if tx.committed {
			t.Fatal("blocked login committed")
		}
	}
}
