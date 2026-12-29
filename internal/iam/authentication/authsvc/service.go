package authsvc

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Abraxas-365/iamkit/internal/config"
	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/i18n"
	"github.com/Abraxas-365/iamkit/internal/iam/action"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/iam/usage"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

type Service struct {
	repository  authentication.Repository
	passwords   authentication.Passwords
	secrets     authentication.Secrets
	delivery    authentication.Delivery
	deliverySvc *DeliveryService
	second      authentication.SecondFactor
	passkeys    authentication.Passkeys
	policies    *PasswordPolicies
	signIns     *SignInPolicies
	signups     authentication.SignupRepository
	profiles    authentication.SignupProfiles
	actions     authentication.Actions
	usage       authentication.Usage
	risk        authentication.Risk
	// mail tracks code emails still being sent after their response
	// (deliverLater).
	mail sync.WaitGroup
	// signupFloor is the least time a successful Signup takes.
	signupFloor time.Duration
}

// deliverLater sends a code email after the caller answered: how long the
// provider takes must not tell an account from an unknown address, whose
// answer comes as soon as the lookup is done. A failure is logged; the code
// never arrives and its challenge expires unused.
func (s *Service) deliverLater(ctx context.Context, environment identity.EnvironmentID, message authentication.Message, attrs ...any) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), config.ExternalHTTPTimeout)
	s.mail.Add(1)
	go func() {
		defer s.mail.Done()
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				slog.ErrorContext(ctx, "code delivery panicked", append(attrs, "panic", r)...)
			}
		}()
		if err := s.send(ctx, environment, message); err != nil {
			slog.ErrorContext(ctx, "code delivery failed", append(attrs, "err", err)...)
		}
	}()
}

// WaitDeliveries waits up to timeout for code emails still being sent
// (shutdown, tests); false when some are left.
func (s *Service) WaitDeliveries(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() { s.mail.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// SetActions runs the environment's sign-in and signup hooks.
func (s *Service) SetActions(actions authentication.Actions) { s.actions = actions }

// SetUsage enforces the users limit on signups and emails_per_day on code
// requests.
func (s *Service) SetUsage(u authentication.Usage) { s.usage = u }

// emailAdmitted refuses a code email once the environment reached its
// emails_per_day limit (429 QUOTA_EXCEEDED). Code delivery failures are
// otherwise silent, so the caller would wait for a code that never comes;
// the refusal depends only on the environment and reveals no account.
func (s *Service) emailAdmitted(ctx context.Context, environment identity.EnvironmentID) error {
	if s.usage == nil {
		return nil
	}
	return s.usage.Admit(ctx, environment, usage.LimitEmails)
}

func New(repository authentication.Repository, passwords authentication.Passwords, secrets authentication.Secrets, delivery authentication.Delivery) *Service {
	return &Service{repository: repository, passwords: passwords, secrets: secrets, delivery: delivery, signupFloor: config.SignupAnswerFloor}
}
func (s *Service) SetDeliveryService(ds *DeliveryService) { s.deliverySvc = ds }

// SetPasswordPolicies applies environment password policies (without them
// every environment uses the default).
func (s *Service) SetPasswordPolicies(p *PasswordPolicies) { s.policies = p }

// SetSignInPolicies applies environment sign-in policies (without them
// every method is allowed).
func (s *Service) SetSignInPolicies(p *SignInPolicies) { s.signIns = p }

// SetPasskeys enables passkey sign-in.
func (s *Service) SetPasskeys(passkeys authentication.Passkeys) { s.passkeys = passkeys }

// SetSecondFactor enables multi-factor authentication of logins.
func (s *Service) SetSecondFactor(second authentication.SecondFactor) { s.second = second }

var _ authentication.MFACommands = (*Service)(nil)

func (s *Service) Login(ctx context.Context, boundary authentication.Context, login, password, newPassword string) (authentication.Result, error) {
	// Before the password (and before any account lookup), so a refused
	// sign-in reveals nothing about the account.
	if err := s.screen(ctx, boundary, login, authentication.MethodPassword); err != nil {
		return authentication.Result{}, err
	}
	out, err := s.login(ctx, boundary, login, password, newPassword)
	if err != nil {
		s.credentialFailed(ctx, boundary, login, authentication.MethodPassword, err)
	}
	return out, err
}

func (s *Service) login(ctx context.Context, boundary authentication.Context, login, password, newPassword string) (authentication.Result, error) {
	var out authentication.Result
	email, username, err := identity.Login(login)
	if err != nil || boundary.Validate() != nil || len(password) > config.PasswordMaxLength {
		return out, invalidCredentials()
	}
	policy, err := s.policy(ctx, boundary.EnvironmentID)
	if err != nil {
		return out, err
	}
	tx, err := s.repository.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	// Checked before the password so a blocked login reveals neither whether
	// the account exists nor whether the password was right.
	if err = s.allowed(ctx, tx, boundary, authentication.MethodPassword); err != nil {
		return out, err
	}
	if err = requireNoSSO(ctx, tx, boundary, email); err != nil {
		return out, err
	}
	account, lookup := tx.PasswordUser(ctx, boundary, email+username)
	// Compare always runs (dummy hash when unknown) so timing is uniform.
	matches, stale := s.passwords.Compare(account.Hash, password)
	if lookup != nil {
		return out, credentialFailure(lookup)
	}
	if err = s.checkPassword(ctx, tx, boundary.EnvironmentID, policy, account, matches); err != nil {
		return out, credentialFailure(err)
	}
	if err = requireNoSSOAfter(ctx, tx, boundary, username, account.Email); err != nil {
		return out, err
	}
	// Expiry and new passwords follow the user's organizations too; lockout
	// (above) only the environment.
	if policy, err = s.memberPolicy(ctx, boundary.EnvironmentID, account.ID, policy); err != nil {
		return out, err
	}
	var hash string
	mustChange := account.MustChange(policy, time.Now())
	if matches && stale && !mustChange {
		s.rehash(ctx, tx, boundary.EnvironmentID, account, password)
	}
	if mustChange {
		if newPassword == "" {
			return out, commitThen(tx, authentication.ErrPasswordChangeRequired())
		}
		if hash, err = s.newPassword(ctx, policy, account.Hash, newPassword); err != nil {
			return out, commitThen(tx, err)
		}
	}
	out, err = s.signIn(ctx, tx, boundary, account.ID, authentication.MethodPassword, false, hash, login)
	return out, credentialFailure(err)
}

// commitThen keeps what tx recorded (a cleared failure count) and returns
// err.
func commitThen(tx authentication.Transaction, err error) error {
	if cerr := tx.Commit(); cerr != nil {
		return cerr
	}
	return err
}

// SignIn finishes a login whose first factor passed: it checks access to
// the boundary, then either parks the login for its second factor or
// creates the session. tx is committed or left for the caller to roll back.
func (s *Service) SignIn(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, user identity.UserID, method string) (authentication.Result, error) {
	return s.signIn(ctx, tx, boundary, user, method, false, "", "")
}

// SignInFederated finishes a headless single sign-on. Only an
// organization's own connection (organizationSSO) satisfies its SSO
// enforcement and may stand in for its second factor; a user of an
// environment (social) connection is held to both like a password login.
func (s *Service) SignInFederated(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, user identity.UserID, email string, organizationSSO bool) (authentication.Result, error) {
	if err := s.screen(ctx, boundary, email, authentication.MethodSSO); err != nil {
		return authentication.Result{}, err
	}
	if !organizationSSO {
		if err := s.allowed(ctx, tx, boundary, authentication.MethodSocial); err != nil {
			return authentication.Result{}, err
		}
		if err := requireNoSSO(ctx, tx, boundary, email); err != nil {
			return authentication.Result{}, err
		}
	}
	return s.signIn(ctx, tx, boundary, user, authentication.MethodSSO, organizationSSO, "", email)
}

// SocialAllowed refuses an environment (social) connection's login before
// the provider round trip and before its account is linked or created.
func (s *Service) SocialAllowed(ctx context.Context, boundary authentication.Context) error {
	tx, err := s.repository.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return s.allowed(ctx, tx, boundary, authentication.MethodSocial)
}

// signIn finishes the login. passwordHash replaces an expired password: in
// tx before the session (so a refused session keeps the old one), or once
// the second factor passed.
func (s *Service) signIn(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, user identity.UserID, method string, federated bool, passwordHash, login string) (authentication.Result, error) {
	// Domain capture runs where every headless method converges and before
	// access is resolved, so a just-joined organization counts at once.
	if err := tx.JoinByDomain(ctx, boundary.EnvironmentID, user); err != nil {
		return authentication.Result{}, err
	}
	amr := authentication.FirstFactorAMR(method)
	// Access first, so neither the risk decision nor the MFA answer ever
	// reveals a membership the user does not have.
	if s.risk != nil || (s.second != nil && !authentication.HasMFA(amr)) {
		if _, err := tx.Resolve(ctx, boundary, user); err != nil {
			return authentication.Result{}, err
		}
	}
	sig := s.signal(boundary, user, login, method, authentication.HasMFA(amr))
	var profile authentication.Profile
	if s.risk != nil {
		// The account's own address: email domain restrictions hold for
		// usernames, passkeys and federation too (a failed read is "").
		profile, _ = tx.ActiveProfile(ctx, boundary.EnvironmentID, user)
		sig.Email = profile.Email
	}
	decision := s.assess(ctx, sig)
	var req authentication.Requirement
	// A passkey verified the user on the key: it is multi-factor already.
	if s.second != nil && !authentication.HasMFA(amr) {
		var err error
		if req, err = s.second.Requirement(ctx, boundary, user, federated, amr); err != nil {
			return authentication.Result{}, err
		}
	}
	sig.MFA = sig.MFA || req.Needed
	if decision.Action == risk.ActionChallenge && decision.SatisfiedBy == "" && !sig.MFA && !sig.EmailProof {
		decision = decision.Resolve(sig.MFA, sig.EmailProof, s.second != nil && profile.EmailVerified && profile.Email != "")
	} else {
		decision = decision.Resolve(sig.MFA, sig.EmailProof, true)
	}
	if decision.SatisfiedBy == "mfa" && method == authentication.MethodPasskey {
		decision.SatisfiedBy = "passkey"
	}
	if decision.Block() {
		s.record(ctx, sig, risk.OutcomeBlocked, decision)
		return authentication.Result{}, risk.ErrSignInBlocked()
	}
	if decision.Challenge() {
		out, ok, err := s.parkChallenge(ctx, tx, boundary, user, amr, passwordHash, sig, decision)
		if err != nil || ok {
			return out, err
		}
		decision.SatisfiedBy = "unverifiable"
		return s.sessionAfter(ctx, nil, boundary, user, amr, passwordHash, sig, decision)
	}
	if req.Needed {
		// Commit first: it keeps a consumed challenge consumed and
		// releases row locks the pending-login insert would wait on.
		if err := tx.Commit(); err != nil {
			return authentication.Result{}, err
		}
		// Like the hosted enrollment page: a login that must add a
		// factor but may add none would park a login nothing finishes.
		if req.Enroll && len(req.Factors) == 0 {
			e := errx.Forbidden("no second factor this sign-in may add is allowed; contact your administrator")
			e.Code = "FACTOR_NOT_ALLOWED"
			return authentication.Result{}, e
		}
		token, err := s.second.Begin(ctx, boundary, user, amr, req.Enroll, passwordHash)
		if err != nil {
			return authentication.Result{}, err
		}
		return authentication.Result{MFA: &authentication.MFA{Token: token, Factors: req.Factors, EnrollmentRequired: req.Enroll}}, nil
	}
	return s.sessionAfter(ctx, tx, boundary, user, amr, passwordHash, sig, decision)
}

// sessionAfter creates the session of a login whose first factor (and
// risk evaluation) passed. tx is the sign-in transaction, or nil when it
// was committed already (a challenge that could not be asked): a new one
// is opened. A pre_sign_in action asking for a challenge parks one.
func (s *Service) sessionAfter(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, user identity.UserID, amr []string, passwordHash string, sig risk.Signal, decision risk.Decision) (authentication.Result, error) {
	if tx == nil {
		var err error
		if tx, err = s.repository.Begin(ctx); err != nil {
			return authentication.Result{}, err
		}
		defer tx.Rollback()
	}
	issued, err := s.newSession(risk.WithDecision(ctx, decision), tx, boundary, user, amr, passwordHash)
	if err != nil && riskChallenge(err) && s.risk != nil {
		// The action asked: the password (if new) is stored with the
		// pending login and applied once the code passed.
		out, ok, perr := s.parkChallenge(ctx, tx, boundary, user, amr, passwordHash, sig, decision)
		if perr != nil || ok {
			return out, perr
		}
		decision.SatisfiedBy = "unverifiable"
		tx2, berr := s.repository.Begin(ctx)
		if berr != nil {
			return authentication.Result{}, berr
		}
		defer tx2.Rollback()
		issued, err = s.newSession(risk.WithDecision(ctx, decision), tx2, boundary, user, amr, passwordHash)
	}
	if err == nil {
		s.record(ctx, sig, risk.OutcomeSuccess, decision)
	}
	return authentication.Result{Issued: issued}, err
}

// VerifyMFA completes a login with its second factor.
func (s *Service) VerifyMFA(ctx context.Context, token string, proof authentication.Proof) (authentication.Issued, error) {
	if s.second == nil {
		return authentication.Issued{}, errx.NotFound("multi-factor authentication is not enabled")
	}
	var out authentication.Issued
	// The session is created before the second-factor transaction commits:
	// when it fails, the pending login, the confirmed factor and its
	// recovery codes roll back and the user can try again.
	done, err := s.second.Complete(ctx, token, proof, func(done authentication.Completed) error {
		tx, err := s.repository.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if done.PasswordHash != "" {
			if err = tx.SetPassword(ctx, done.Boundary.EnvironmentID, done.User, done.PasswordHash); err != nil {
				return err
			}
		}
		sctx, decision, sig := s.completed(ctx, tx, done)
		sctx = authentication.WithFederationLink(sctx, done.Federation)
		if out, err = s.NewSession(sctx, tx, done.Boundary, done.User, done.AMR); err != nil {
			return credentialFailure(err)
		}
		s.record(ctx, sig, risk.OutcomeSuccess, decision)
		return nil
	})
	if err != nil {
		return authentication.Issued{}, err
	}
	out.RecoveryCodes = done.RecoveryCodes
	return out, nil
}

// completed is the risk context of a login finished by its second factor
// or a risk challenge: the decision for the session and pre_sign_in (a
// completed challenge carries the detections that asked for it; an
// ordinary second factor is assessed again, a challenge satisfied by it).
func (s *Service) completed(ctx context.Context, tx authentication.Transaction, done authentication.Completed) (context.Context, risk.Decision, risk.Signal) {
	sig := s.signal(done.Boundary, done.User, "", methodOf(done.AMR), true)
	var decision risk.Decision
	if done.Challenge {
		decision = risk.Decision{Action: risk.ActionNone, Detections: done.RiskDetections, Challenged: true}
		if decision.Detections == nil {
			decision.Detections = []string{}
		}
		if s.risk != nil {
			decision.Country = s.assess(ctx, sig).Country
		}
	} else {
		decision = s.assess(ctx, sig).Resolve(true, false, true)
	}
	return risk.WithDecision(ctx, decision), decision, sig
}

// EnrollMFA starts the authenticator of a login whose organization requires
// a second factor the user does not have yet.
func (s *Service) EnrollMFA(ctx context.Context, token string) (authentication.Enrollment, error) {
	if s.second == nil {
		return authentication.Enrollment{}, errx.NotFound("multi-factor authentication is not enabled")
	}
	return s.second.Enroll(ctx, token)
}

// ChallengeMFA sends the emailed or texted code of a pending login.
func (s *Service) ChallengeMFA(ctx context.Context, token, factor string) (authentication.CodeSent, error) {
	if s.second == nil {
		return authentication.CodeSent{}, errx.NotFound("multi-factor authentication is not enabled")
	}
	return s.second.Challenge(ctx, token, factor)
}

// AssertMFA starts the security key prompt of a pending login.
func (s *Service) AssertMFA(ctx context.Context, token string) (authentication.WebAuthnOptions, error) {
	if s.second == nil {
		return authentication.WebAuthnOptions{}, errx.NotFound("multi-factor authentication is not enabled")
	}
	return s.second.Assert(ctx, token)
}

// invalidCredentials is the single response for every login credential
// failure — unknown email, wrong password, or no access to the boundary — so
// callers cannot enumerate accounts or memberships.
func invalidCredentials() error { return errx.Unauthorized("invalid credentials or access token") }

// credentialFailure collapses 401 authorization errors into invalidCredentials
// and passes every other error (403, internal, …) through unchanged.
func credentialFailure(err error) error {
	var e *errx.Error
	if errx.As(err, &e) && e.Type == errx.TypeAuthorization && e.HTTPStatus == 401 {
		return invalidCredentials()
	}
	return err
}

// requireNoSSOAfter enforces SSO for a username login once the password
// matched: before, SSO_REQUIRED would reveal that the username exists. An
// email login (username "") was checked before the lookup.
func requireNoSSOAfter(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, username, email string) error {
	if username == "" {
		return nil
	}
	return requireNoSSO(ctx, tx, boundary, email)
}

// requireNoSSO rejects password and email-code login where the boundary
// organization enforces SSO. Clients find the connection with /discover.
// An empty email (a username login, checked later) passes.
func requireNoSSO(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, email string) error {
	if email == "" {
		return nil
	}
	required, err := tx.SSORequired(ctx, boundary, email)
	if err != nil {
		return err
	}
	if required {
		return errSSORequired()
	}
	return nil
}

// errSSORequired refuses an email whose organization requires single
// sign-on.
func errSSORequired() error {
	e := errx.Forbidden("this organization requires single sign-on")
	e.Code = "SSO_REQUIRED"
	return e
}

func (s *Service) NewSession(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, user identity.UserID, amr []string) (authentication.Issued, error) {
	return s.newSession(ctx, tx, boundary, user, amr, "")
}

// newSession creates the session; passwordHash (an expired password's
// replacement) is stored after the pre_sign_in hook, which may refuse or
// ask for a challenge, and before the session.
func (s *Service) newSession(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, user identity.UserID, amr []string, passwordHash string) (authentication.Issued, error) {
	sessionID := identity.NewSessionID()
	// Whole seconds: auth_time is a Unix time, and the stored value must
	// match the first token's claim exactly.
	now := time.Now().Truncate(time.Second)
	out := authentication.Issued{Context: boundary, User: user, Session: sessionID, AMR: amr, Authenticated: now}
	access, err := tx.Resolve(ctx, boundary, user)
	if err != nil {
		return out, err
	}
	out.Access = access
	if err = s.preSignIn(ctx, tx, boundary, user, amr); err != nil {
		return out, err
	}
	if passwordHash != "" {
		if err = tx.SetPassword(ctx, boundary.EnvironmentID, user, passwordHash); err != nil {
			return out, err
		}
	}
	policy, err := s.signInPolicy(ctx, boundary.EnvironmentID)
	if err != nil {
		return out, err
	}
	expires := now.Add(policy.SessionMax())
	if err = tx.CreateSession(ctx, boundary, user, sessionID, now, expires, amr); err != nil {
		return out, err
	}
	out.Refresh, err = s.saveRefresh(ctx, tx, user, sessionID, policy.RefreshExpiry(now, now, expires))
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}

// preSignIn runs function:pre_sign_in, which may refuse the session or,
// when the sign-in has neither a second factor nor an inbox proof, ask
// for a risk challenge (ErrRiskChallenge: the caller parks it). The risk
// decision in ctx (risk.WithDecision) is the action's Input.Risk.
func (s *Service) preSignIn(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, user identity.UserID, amr []string) error {
	if s.actions == nil {
		return nil
	}
	decision, decided := risk.DecisionFrom(ctx)
	result, err := s.actions.Run(ctx, boundary.EnvironmentID, action.PreSignIn, func() action.Input {
		in := action.Input{Organization: &boundary.OrganizationID, Application: &boundary.ApplicationID, Method: amr, User: &action.UserInput{ID: &user}}
		if profile, err := tx.ActiveProfile(ctx, boundary.EnvironmentID, user); err == nil {
			in.User.Email, in.User.Name, in.User.Username = profile.Email, profile.Name, profile.Username
		}
		if decided && !decision.Off {
			info := identity.ClientInfoFrom(ctx)
			in.Risk = &action.RiskInput{IP: info.IP, UserAgent: info.UserAgent, Country: decision.Country, Detections: append([]string{}, decision.Detections...),
				Action: decision.Action, DeviceKnown: decision.DeviceKnown, Challenged: decision.Challenged, Surface: risk.RequestFrom(ctx).Surface}
			if in.Risk.Action == "" {
				in.Risk.Action = risk.ActionNone
			}
		}
		return in
	})
	if err != nil {
		return err
	}
	if result.Challenge && s.risk != nil && s.second != nil && challengeAsked(amr, decision) {
		return authentication.ErrRiskChallenge()
	}
	return nil
}

func (s *Service) saveRefresh(ctx context.Context, tx authentication.Transaction, user identity.UserID, session identity.SessionID, expires time.Time) (string, error) {
	raw, hash, err := s.secrets.Generate(refreshPrefix)
	if err != nil {
		return "", err
	}
	if err = tx.SaveRefresh(ctx, hash, user, session, expires); err != nil {
		return "", err
	}
	return raw, nil
}

const refreshPrefix = "ik_refresh_"

// rotateRefresh spends token and saves the one that replaces it, derived
// from it so that a repeated request can be answered with it again.
func (s *Service) rotateRefresh(ctx context.Context, tx authentication.Transaction, token string, row authentication.Session, expires time.Time) (string, error) {
	salt, err := s.secrets.Salt()
	if err != nil {
		return "", err
	}
	next, hash := s.secrets.Successor(refreshPrefix, token, salt)
	if err = tx.UseRefresh(ctx, s.secrets.Hash(token), salt); err != nil {
		return "", err
	}
	return next, tx.SaveRefresh(ctx, hash, row.User, row.ID, expires)
}

// presentedRefresh reads the live session of a refresh token. A token spent
// less than config.RefreshGrace ago (another tab, a retry after a lost
// answer) comes with current, the session's unspent token; one spent
// earlier is a replay and ends the session.
func (s *Service) presentedRefresh(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, token string) (row authentication.Session, current string, err error) {
	row, err = tx.Refresh(ctx, boundary, s.secrets.Hash(token))
	if err != nil {
		return row, "", err
	}
	if row.Revoked || !row.Expires.After(time.Now()) {
		return row, "", errx.Unauthorized("invalid refresh token")
	}
	if !row.Used {
		return row, "", nil
	}
	if row.UsedRecently {
		if current, err = s.currentRefresh(ctx, tx, token, row); current != "" || err != nil {
			return row, current, err
		}
	}
	if err = tx.RevokeSession(ctx, row.ID); err != nil {
		return row, "", err
	}
	if err = tx.Commit(); err != nil {
		return row, "", err
	}
	return row, "", errx.Unauthorized("refresh token replay revoked session")
}

// currentRefresh follows the tokens that replaced a spent one (row's) to
// the one not spent yet; empty when there is none.
func (s *Service) currentRefresh(ctx context.Context, tx authentication.Transaction, token string, row authentication.Session) (string, error) {
	for used, salt := true, row.Salt; used; {
		if len(salt) == 0 {
			return "", nil
		}
		var hash []byte
		var err error
		token, hash = s.secrets.Successor(refreshPrefix, token, salt)
		if used, salt, err = tx.SpentRefresh(ctx, row.ID, hash); err != nil {
			if unauthorizedErr(err) {
				return "", nil
			}
			return "", err
		}
	}
	return token, nil
}

func (s *Service) Refresh(ctx context.Context, boundary authentication.Context, token string) (authentication.Issued, error) {
	out := authentication.Issued{Context: boundary}
	if boundary.Validate() != nil || !strings.HasPrefix(token, refreshPrefix) {
		return out, errx.Unauthorized("invalid refresh token")
	}
	policy, err := s.signInPolicy(ctx, boundary.EnvironmentID)
	if err != nil {
		return out, err
	}
	tx, err := s.repository.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	row, current, err := s.presentedRefresh(ctx, tx, boundary, token)
	if err != nil {
		return out, err
	}
	now := time.Now()
	expires := policy.RefreshExpiry(now, row.Authenticated, row.Expires)
	if !expires.After(now) {
		return out, errx.Unauthorized("invalid refresh token")
	}
	out.Access, err = tx.Resolve(ctx, boundary, row.User)
	if err != nil {
		return out, err
	}
	out.User, out.Session, out.AMR, out.Authenticated = row.User, row.ID, row.AMR, row.Authenticated
	if out.Refresh = current; current == "" {
		if out.Refresh, err = s.rotateRefresh(ctx, tx, token, row, expires); err != nil {
			return out, err
		}
	}
	return out, tx.Commit()
}

func (s *Service) InitiateChallenge(ctx context.Context, environment identity.EnvironmentID, login, purpose, locale string) (identity.ChallengeID, error) {
	email, username, err := identity.Login(login)
	if err != nil || environment.IsZero() || (purpose != "login" && purpose != "password_reset" && purpose != "email_verification") {
		return identity.ChallengeID{}, errx.Validation("invalid challenge request")
	}
	// An unavailable language is ignored: the environment default applies.
	locale = i18n.Match(locale)
	if s.deliverySvc == nil && s.delivery == nil {
		return identity.ChallengeID{}, errx.External("email delivery is not configured")
	}
	if purpose == "login" || purpose == "password_reset" {
		// A denied address or country gets no code, whoever it asks for
		// (a reset is a password sign-in's recovery).
		method := authentication.MethodCode
		if purpose == "password_reset" {
			method = authentication.MethodPassword
		}
		if err = s.screen(ctx, authentication.Context{EnvironmentID: environment}, login, method); err != nil {
			return identity.ChallengeID{}, err
		}
	}
	// Refused before any account lookup: the answer reveals none.
	switch purpose {
	case "password_reset":
		if err = s.resetAllowed(ctx, environment); err != nil {
			return identity.ChallengeID{}, err
		}
	case "login":
		if err = s.environmentAllows(ctx, environment, authentication.MethodCode); err != nil {
			return identity.ChallengeID{}, err
		}
	}
	if err = s.emailAdmitted(ctx, environment); err != nil {
		return identity.ChallengeID{}, err
	}
	id := identity.NewChallengeID()
	tx, err := s.repository.Begin(ctx)
	if err != nil {
		return identity.ChallengeID{}, err
	}
	defer tx.Rollback()
	// A username's code goes to the account's email.
	user, email, err := tx.EligibleChallengeUser(ctx, environment, email+username, purpose)
	if err != nil {
		return identity.ChallengeID{}, err
	}
	if user.IsZero() {
		return id, nil
	}
	recent, err := tx.RecentChallenges(ctx, user, purpose)
	if err != nil {
		return identity.ChallengeID{}, err
	}
	if recent >= 5 {
		return id, nil
	}
	code, err := s.secrets.Code()
	if err != nil {
		return identity.ChallengeID{}, err
	}
	if err = tx.CreateChallenge(ctx, id, user, purpose, environment, s.secrets.Hash(id.String()+":"+code)); err != nil {
		return identity.ChallengeID{}, err
	}
	if err = tx.Commit(); err != nil {
		return identity.ChallengeID{}, err
	}
	message := authentication.Message{Email: email, Purpose: purpose, Code: code, Locale: locale}
	s.deliverLater(ctx, environment, message, "challenge", id, "environment", environment, "purpose", purpose)
	return id, nil
}

func (s *Service) VerifyChallenge(ctx context.Context, boundary authentication.Context, challengeID identity.ChallengeID, code, purpose, password string) (authentication.Result, error) {
	if purpose == "login" {
		if err := s.screen(ctx, boundary, "", authentication.MethodCode); err != nil {
			return authentication.Result{}, err
		}
	}
	out, err := s.verifyChallenge(ctx, boundary, challengeID, code, purpose, password)
	if purpose == "login" && err != nil {
		s.credentialFailed(ctx, boundary, "", authentication.MethodCode, err)
	}
	return out, err
}

func (s *Service) verifyChallenge(ctx context.Context, boundary authentication.Context, challengeID identity.ChallengeID, code, purpose, password string) (authentication.Result, error) {
	var out authentication.Result
	if boundary.EnvironmentID.IsZero() || challengeID.IsZero() || len(code) != 8 {
		return out, errx.Unauthorized("invalid challenge")
	}
	if purpose == "login" && boundary.Validate() != nil {
		return out, errx.Validation("login context required")
	}
	var hash string
	var err error
	if purpose == "password_reset" {
		if err = s.resetAllowed(ctx, boundary.EnvironmentID); err != nil {
			return out, err
		}
		// Checked before the transaction: the breach check must not hold row
		// locks. A reset has no current password to compare against. The
		// policy is the user's (their organizations tighten it).
		policy, err := s.policy(ctx, boundary.EnvironmentID)
		if err != nil {
			return out, err
		}
		if s.policies != nil {
			if policy, err = s.policies.ChallengePolicy(ctx, boundary.EnvironmentID, challengeID); err != nil {
				return out, err
			}
		}
		if hash, err = s.newPassword(ctx, policy, "", password); err != nil {
			return out, err
		}
	}
	tx, err := s.repository.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if purpose == "login" {
		if err = s.allowed(ctx, tx, boundary, authentication.MethodCode); err != nil {
			return out, err
		}
	}
	row, err := tx.Challenge(ctx, challengeID, identity.UserID{}, purpose)
	if err != nil {
		return out, err
	}
	if row.Attempts >= 5 {
		return out, errx.Unauthorized("invalid challenge")
	}
	if purpose == "login" {
		if err = requireNoSSO(ctx, tx, boundary, row.Email); err != nil {
			return out, err
		}
	}
	if subtle.ConstantTimeCompare(row.Hash, s.secrets.Hash(challengeID.String()+":"+code)) != 1 {
		if err = tx.FailChallenge(ctx, challengeID); err != nil {
			return out, err
		}
		if err = tx.Commit(); err != nil {
			return out, err
		}
		return out, errx.Unauthorized("invalid challenge")
	}
	if err = tx.CompleteChallenge(ctx, challengeID, row.User, purpose, boundary.EnvironmentID, hash); err != nil {
		return out, err
	}
	if purpose == "login" {
		return s.signIn(ctx, tx, boundary, row.User, authentication.MethodCode, false, "", row.Email)
	}
	return out, tx.Commit()
}
