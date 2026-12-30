package authentication

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Abraxas-365/iamkit/internal/iam/action"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/Abraxas-365/iamkit/internal/query"
)

type Commands interface {
	// Login signs in with a password; login is an email or username. An
	// expired password answers ErrPasswordChangeRequired unless newPassword
	// replaces it.
	Login(ctx context.Context, boundary Context, login, password, newPassword string) (Result, error)
	Refresh(ctx context.Context, boundary Context, token string) (Issued, error)
	// InitiateChallenge emails a code when the account (email or username)
	// is eligible; locale is the requested email language ("" = the
	// environment default).
	InitiateChallenge(ctx context.Context, environment identity.EnvironmentID, login, purpose, locale string) (identity.ChallengeID, error)
	VerifyChallenge(ctx context.Context, boundary Context, challenge identity.ChallengeID, code, purpose, password string) (Result, error)
}

// SecondFactor is the multi-factor step of headless logins, implemented by
// the mfa module. Nil disables MFA.
type SecondFactor interface {
	// Requirement: amr are the first factor's method references (an
	// emailed first factor rules out the email second factor).
	Requirement(ctx context.Context, boundary Context, user identity.UserID, federated bool, amr []string) (Requirement, error)
	// Begin parks the login until its second factor; passwordHash (a
	// replacement for an expired password) is stored once it passes.
	Begin(ctx context.Context, boundary Context, user identity.UserID, amr []string, enroll bool, passwordHash string) (string, error)
	// BeginChallenge parks the login until a risk challenge: a code
	// emailed to the user's verified address (Challenge "email" sends it;
	// Complete with an email proof finishes it). detections go to the
	// session. A user without a verified email cannot be challenged
	// (ErrChallengeUnavailable).
	BeginChallenge(ctx context.Context, boundary Context, user identity.UserID, amr []string, passwordHash string, detections []string) (string, error)
	// Complete verifies the proof of a pending login and runs issue before
	// committing: when issue fails the verification rolls back.
	Complete(ctx context.Context, token string, proof Proof, issue func(done Completed) error) (Completed, error)
	Enroll(ctx context.Context, token string) (Enrollment, error)
	// Challenge sends an email or SMS code for a pending login.
	Challenge(ctx context.Context, token, factor string) (CodeSent, error)
	// Assert starts a security key prompt for a pending login.
	Assert(ctx context.Context, token string) (WebAuthnOptions, error)
}

// MFACommands finish a headless login that answered mfa_required.
type MFACommands interface {
	VerifyMFA(ctx context.Context, token string, proof Proof) (Issued, error)
	EnrollMFA(ctx context.Context, token string) (Enrollment, error)
	// ChallengeMFA sends the code of an email or SMS factor (factor
	// "email" or "sms").
	ChallengeMFA(ctx context.Context, token, factor string) (CodeSent, error)
	// AssertMFA starts the security key prompt of a pending login.
	AssertMFA(ctx context.Context, token string) (WebAuthnOptions, error)
}

// Passkeys verify a passkey (the mfa module); nil disables passkey sign-in.
type Passkeys interface {
	BeginPasskey(ctx context.Context, environment identity.EnvironmentID) (WebAuthnOptions, error)
	FinishPasskey(ctx context.Context, environment identity.EnvironmentID, session string, credential []byte) (identity.UserID, error)
}

// PasskeyCommands sign in headlessly with a passkey.
type PasskeyCommands interface {
	BeginPasskey(ctx context.Context, environment identity.EnvironmentID) (WebAuthnOptions, error)
	// PasskeyLogin verifies the passkey and signs in to the boundary.
	PasskeyLogin(ctx context.Context, boundary Context, session string, credential []byte) (Result, error)
}

// Authenticator splits login in two for the hosted pages: verify who the
// user is (no organization yet), then issue the session once the
// organization is chosen.
type Authenticator interface {
	// VerifyPassword checks a password; login is an email or username.
	VerifyPassword(ctx context.Context, environment identity.EnvironmentID, login, password string) (Verified, error)
	VerifyCode(ctx context.Context, environment identity.EnvironmentID, challenge identity.ChallengeID, code string) (Verified, error)
	// VerifyPasskey verifies a passkey sign-in (the email comes from the
	// account).
	VerifyPasskey(ctx context.Context, environment identity.EnvironmentID, session string, credential []byte) (Verified, error)
	// Organizations lists the organizations in which the user may use the
	// target application and resource with the method they verified with
	// (ErrMethodNotAllowed when only the method keeps them out).
	Organizations(ctx context.Context, target Target, verified Verified) ([]Organization, error)
	// Account is who a verified login belongs to (name, email, avatar) for
	// the pages to show; NotFound unless the user is active.
	Account(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (Profile, error)
	// Issue creates the session; password and code logins are refused where
	// the organization enforces SSO or does not allow the method, and a
	// verified login whose password expired is refused until ChangePassword.
	Issue(ctx context.Context, boundary Context, verified Verified) (Issued, error)
	// ChangePassword replaces the expired password of a verified login
	// (after any second factor) and returns it cleared.
	ChangePassword(ctx context.Context, environment identity.EnvironmentID, verified Verified, password string) (Verified, error)
}

type SessionCommands interface {
	Logout(ctx context.Context, token Token) error
	UpdateProfile(ctx context.Context, token Token, input ProfileUpdate) error
	AddMember(ctx context.Context, token Token, user identity.UserID) error
	// RevokeSession ends one of the token user's sessions (the current one
	// too); unknown or not theirs is 404, an impersonated token 403. The
	// session's children end with it and back-channel logout follows.
	RevokeSession(ctx context.Context, token Token, session identity.SessionID) error
	// RevokeOtherSessions ends every live session of the token user but
	// the token's own (impersonated token: 403) and counts them.
	RevokeOtherSessions(ctx context.Context, token Token) (int, error)
}
type SessionQueries interface {
	Profile(ctx context.Context, token Token) (Profile, error)
	Organizations(ctx context.Context, token Token) ([]Organization, error)
	// Sessions lists the token user's live sessions, newest first.
	Sessions(ctx context.Context, token Token, page query.Pagination) (query.Paginated[UserSession], error)
}

type Delivery interface {
	Send(ctx context.Context, message Message) error
}

// Mailer sends an email IAMKit rendered (SMTP, Resend).
type Mailer interface {
	Deliver(ctx context.Context, email Email) error
}

// Renderer writes the email for a message: the environment's brand
// (Branding), language (message.Locale, else message.UserLocale, else the
// brand's, else the deployment default) and wording (Templates over DefaultCopy). A draft's
// set fields replace the saved wording and brand name, for previews. The
// sender is left empty.
type Renderer interface {
	Render(ctx context.Context, message Message, draft Draft) (Email, error)
}

// Branding reads how an environment's emails look (hosted login branding):
// the environment default, with organization's overrides when it is not
// zero (invitations into it).
type Branding interface {
	Brand(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (Brand, error)
}

// UserLocales reads the preferred language of the user a message goes to
// ("" for nobody's address or a user without one).
type UserLocales interface {
	EmailLocale(ctx context.Context, environment identity.EnvironmentID, email string) (string, error)
	UserLocale(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (string, error)
}

// Templates reads an environment's saved wording for one email in one
// language; ok is false when it keeps IAMKit's defaults.
type Templates interface {
	Copy(ctx context.Context, environment identity.EnvironmentID, purpose, locale string) (copy Copy, ok bool, err error)
}

// Cipher seals delivery secrets (SMTP password, Resend API key) at rest
// (IAMKIT_ENCRYPTION_KEY).
type Cipher interface {
	Seal(plain []byte) (string, error)
	Open(sealed string) ([]byte, error)
}

// DeliveryConfigCommands manages per-environment delivery settings; every
// change is audited (delivery.update, delivery.delete, delivery.test).
type DeliveryConfigCommands interface {
	SetDeliveryConfig(ctx context.Context, m Mutation, input DeliveryConfigInput) error
	DeleteDeliveryConfig(ctx context.Context, m Mutation) error
	// TestDelivery sends a test message through the environment's effective
	// delivery, records and audits the attempt, and returns its outcome.
	TestDelivery(ctx context.Context, m Mutation, input TestInput) (Attempt, error)
}

// DeliveryConfigQueries reads per-environment delivery settings.
type DeliveryConfigQueries interface {
	DeliveryConfig(ctx context.Context, environment identity.EnvironmentID) (DeliveryConfig, error)
	// DeliveryStatus reports the effective source and recent activity.
	DeliveryStatus(ctx context.Context, environment identity.EnvironmentID) (DeliveryStatus, error)
	// Preview renders a sample email as IAMKit would send it for the
	// environment (brand, language, wording); nothing is sent or recorded.
	Preview(ctx context.Context, environment identity.EnvironmentID, input PreviewInput) (Preview, error)
}

// DeliveryConfigRepository is the storage interface for delivery configs.
type DeliveryConfigRepository interface {
	GetDeliveryConfig(ctx context.Context, environment identity.EnvironmentID) (DeliveryConfig, DeliverySecret, error)
	// SetDeliveryConfig stores input without its plaintext secrets: the
	// webhook token as given, sealed as the SMTP password / Resend API key.
	// It and DeleteDeliveryConfig audit m in the same transaction.
	SetDeliveryConfig(ctx context.Context, m Mutation, input DeliveryConfigInput, sealed string) error
	DeleteDeliveryConfig(ctx context.Context, m Mutation) error
	// RecordAttempt stores the environment's latest attempt (and failure).
	RecordAttempt(ctx context.Context, environment identity.EnvironmentID, attempt Attempt) error
	// Activity returns the environment's recorded attempts (empty if none).
	Activity(ctx context.Context, environment identity.EnvironmentID) (Activity, error)
	// Audit writes an audit event for a console action.
	Audit(ctx context.Context, m Mutation) error
}

// SMSDelivery sends one text message (Twilio, the customer's webhook).
type SMSDelivery interface {
	SendSMS(ctx context.Context, message SMS) error
}

// SMSCommands manages an environment's SMS provider; changes and test
// sends are audited (sms.update, sms.delete, sms.test).
type SMSCommands interface {
	SetSMSConfig(ctx context.Context, m Mutation, input SMSConfigInput) error
	DeleteSMSConfig(ctx context.Context, m Mutation) error
	// TestSMS texts a test message and returns the attempt, delivered or not.
	TestSMS(ctx context.Context, m Mutation, input SMSTestInput) (Attempt, error)
	// SendSMS texts user a code (purpose mfa or phone_verification) in their
	// language through the environment's provider and records the attempt.
	SendSMS(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, phone, purpose, code string) error
}

// SMSQueries reads an environment's SMS provider.
type SMSQueries interface {
	SMSConfig(ctx context.Context, environment identity.EnvironmentID) (SMSConfig, error)
	SMSStatus(ctx context.Context, environment identity.EnvironmentID) (SMSStatus, error)
}

// SMSRepository stores SMS providers (secret sealed) and their activity.
type SMSRepository interface {
	GetSMSConfig(ctx context.Context, environment identity.EnvironmentID) (config SMSConfig, sealed string, err error)
	// SetSMSConfig and DeleteSMSConfig audit m in the same transaction.
	SetSMSConfig(ctx context.Context, m Mutation, input SMSConfigInput, sealed string) error
	DeleteSMSConfig(ctx context.Context, m Mutation) error
	RecordSMSAttempt(ctx context.Context, environment identity.EnvironmentID, attempt Attempt) error
	SMSActivity(ctx context.Context, environment identity.EnvironmentID) (Activity, error)
	Audit(ctx context.Context, m Mutation) error
}

// TemplateCommands changes an environment's email wording; audited as
// email_template.updated / email_template.reset.
type TemplateCommands interface {
	// SetTemplate saves wording for one email in one language; empty
	// wording resets it.
	SetTemplate(ctx context.Context, m Mutation, key TemplateKey, input Copy) error
	// ResetTemplate returns one email in one language to IAMKit's wording
	// (idempotent).
	ResetTemplate(ctx context.Context, m Mutation, key TemplateKey) error
}

// TemplateQueries reads an environment's email wording.
type TemplateQueries interface {
	// ListTemplates lists every email in every language, customized or not.
	ListTemplates(ctx context.Context, environment identity.EnvironmentID) ([]TemplateSummary, error)
	Template(ctx context.Context, environment identity.EnvironmentID, key TemplateKey) (TemplateView, error)
}

// TemplateRepository stores email wording; writes audit m in the same
// transaction.
type TemplateRepository interface {
	// ListTemplates returns the environment's saved templates.
	ListTemplates(ctx context.Context, environment identity.EnvironmentID) ([]EmailTemplate, error)
	// GetTemplate returns a saved template; NotFound when there is none.
	GetTemplate(ctx context.Context, environment identity.EnvironmentID, key TemplateKey) (EmailTemplate, error)
	SetTemplate(ctx context.Context, m Mutation, key TemplateKey, input Copy) error
	DeleteTemplate(ctx context.Context, m Mutation, key TemplateKey) error
}
type Passwords interface {
	Hash(password string) (string, error)
	// Compare reports whether password matches hash. stale (only with a
	// match) means the hash is an imported format or an outdated bcrypt and
	// should be replaced by Hash(password). An empty or unknown hash never
	// matches but costs the same.
	Compare(hash, password string) (matches, stale bool)
}

// PasswordPolicyCommands manage an environment's password policy and the
// requirements organizations add to it; every change is audited.
type PasswordPolicyCommands interface {
	SetPasswordPolicy(ctx context.Context, m Mutation, input PasswordPolicy) (PasswordPolicy, error)
	// DeletePasswordPolicy returns the environment to the default policy.
	DeletePasswordPolicy(ctx context.Context, m Mutation) error
	SetOrganizationPasswordPolicy(ctx context.Context, m Mutation, organization identity.OrganizationID, input PasswordRequirements) (PasswordRequirements, error)
	// DeleteOrganizationPasswordPolicy drops the organization's requirements.
	DeleteOrganizationPasswordPolicy(ctx context.Context, m Mutation, organization identity.OrganizationID) error
}

// PasswordPolicyQueries read password policies and check new passwords.
type PasswordPolicyQueries interface {
	// PasswordPolicy is the effective policy (Custom false for the default).
	PasswordPolicy(ctx context.Context, environment identity.EnvironmentID) (PasswordPolicy, error)
	// OrganizationPasswordPolicy is what the organization adds (Custom
	// false when nothing).
	OrganizationPasswordPolicy(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (PasswordRequirements, error)
	// CheckPassword applies the environment's policy to a new password,
	// breach check included.
	CheckPassword(ctx context.Context, environment identity.EnvironmentID, password string) error
	// CheckMemberPassword applies the environment's policy tightened by the
	// organization's requirements (a new account joining it).
	CheckMemberPassword(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, password string) error
}

// PasswordPolicyRepository stores password policies; writes audit m in the
// same transaction.
type PasswordPolicyRepository interface {
	// GetPasswordPolicy returns the saved policy; NotFound when there is none.
	GetPasswordPolicy(ctx context.Context, environment identity.EnvironmentID) (PasswordPolicy, error)
	SetPasswordPolicy(ctx context.Context, m Mutation, input PasswordPolicy) error
	DeletePasswordPolicy(ctx context.Context, m Mutation) error
	// GetOrganizationPasswordPolicy returns the organization's saved
	// requirements (Custom false when none); NotFound for an unknown
	// organization.
	GetOrganizationPasswordPolicy(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (PasswordRequirements, error)
	// SetOrganizationPasswordPolicy saves them; NotFound for an unknown
	// organization.
	SetOrganizationPasswordPolicy(ctx context.Context, m Mutation, organization identity.OrganizationID, input PasswordRequirements) error
	DeleteOrganizationPasswordPolicy(ctx context.Context, m Mutation, organization identity.OrganizationID) error
	// MemberRequirements lists the requirements of every active
	// organization the user is an active member of.
	MemberRequirements(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) ([]PasswordRequirements, error)
	// ChallengeRequirements is MemberRequirements for the user of a
	// challenge (empty for an unknown one); read without locks.
	ChallengeRequirements(ctx context.Context, environment identity.EnvironmentID, challenge identity.ChallengeID) ([]PasswordRequirements, error)
}

// SignInPolicyCommands manage an environment's sign-in policy; audited.
type SignInPolicyCommands interface {
	SetSignInPolicy(ctx context.Context, m Mutation, input SignInPolicy) (SignInPolicy, error)
	// DeleteSignInPolicy returns the environment to the default policy.
	DeleteSignInPolicy(ctx context.Context, m Mutation) error
}

// SignInPolicyQueries read an environment's sign-in policy.
type SignInPolicyQueries interface {
	// SignInPolicy is the effective policy (Custom false for the default).
	SignInPolicy(ctx context.Context, environment identity.EnvironmentID) (SignInPolicy, error)
}

// SignInPolicyRepository stores sign-in policies; writes audit m in the
// same transaction.
type SignInPolicyRepository interface {
	// GetSignInPolicy returns the saved policy; NotFound when there is none.
	GetSignInPolicy(ctx context.Context, environment identity.EnvironmentID) (SignInPolicy, error)
	SetSignInPolicy(ctx context.Context, m Mutation, input SignInPolicy) error
	DeleteSignInPolicy(ctx context.Context, m Mutation) error
	// SignupTarget reports whether organization is an active organization
	// of the environment and group (when not zero) an operator-managed
	// (not SCIM) group of it.
	SignupTarget(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID, group identity.GroupID) (organizationOK, groupOK bool, err error)
	// SignupOriginAllowed reports whether origin (normalized: lowercase
	// scheme://host[:port], default port dropped) is listed in
	// allowed_origins of an active OAuth client of an active application
	// of the environment.
	SignupOriginAllowed(ctx context.Context, environment identity.EnvironmentID, origin string) (bool, error)
}

// SignupCommands are self-registration: a person asks for an account and
// confirms their email with a code before it exists.
type SignupCommands interface {
	// Signup emails a code to confirm the address; it answers the same
	// for an email that already has an account (nothing is sent then).
	// With the environment's waitlist on, an address that is not approved
	// joins the waitlist instead (status waitlisted, no code), with the
	// same answer for new entries, existing entries and existing accounts.
	Signup(ctx context.Context, input Signup) (SignupResult, error)
	// CompleteSignup checks the code and creates the account, its
	// membership in the sign-up organization and its group membership.
	CompleteSignup(ctx context.Context, environment identity.EnvironmentID, signup identity.ChallengeID, code string) (SignedUp, error)
	// WaitlistEmail is the address an approval token was issued to (the
	// hosted sign-up page prefills it); an unknown, used, expired or
	// malformed token is ErrWaitlistToken, whatever the reason.
	WaitlistEmail(ctx context.Context, environment identity.EnvironmentID, token string) (string, error)
}

// WaitlistCommands are the operator's decisions on the sign-up waitlist.
type WaitlistCommands interface {
	// Approve issues the entry's sign-up token (valid
	// config.WaitlistApprovalTTL) and emails it; approving an approved
	// entry issues a new token. A rejected or completed entry answers 409
	// WAITLIST_ENTRY_NOT_PENDING.
	Approve(ctx context.Context, m Mutation, id identity.WaitlistEntryID) (WaitlistEntry, error)
	// ApproveMany approves the listed entries or the oldest pending ones,
	// at most config.WaitlistMaxApprove per call.
	ApproveMany(ctx context.Context, m Mutation, input WaitlistApprove) (WaitlistBulkResult, error)
	// Reject refuses a pending or approved entry (its token stops
	// working); the person is emailed only with input.Notify.
	Reject(ctx context.Context, m Mutation, id identity.WaitlistEntryID, input WaitlistRejection) (WaitlistEntry, error)
	// Delete removes an entry, so its email may join again.
	Delete(ctx context.Context, m Mutation, id identity.WaitlistEntryID) error
	// Prune deletes up to config.WaitlistPruneBatch completed and rejected
	// entries decided longer ago than the retention (see
	// WaitlistRepository.PruneWaitlist) and reports how many went; a full
	// batch means more may be left. Pending and approved entries stay.
	Prune(ctx context.Context) (int, error)
}

// WaitlistQueries read the waitlist.
type WaitlistQueries interface {
	List(ctx context.Context, environment identity.EnvironmentID, filter WaitlistFilter, page query.Pagination) (query.Paginated[WaitlistEntry], error)
	Find(ctx context.Context, environment identity.EnvironmentID, id identity.WaitlistEntryID) (WaitlistEntry, error)
}

// WaitlistRepository stores the waitlist; decisions audit m in their
// transaction.
type WaitlistRepository interface {
	ListWaitlist(ctx context.Context, environment identity.EnvironmentID, filter WaitlistFilter, page query.Pagination) (query.Paginated[WaitlistEntry], error)
	FindWaitlist(ctx context.Context, environment identity.EnvironmentID, id identity.WaitlistEntryID) (WaitlistEntry, error)
	// PendingWaitlist lists the oldest pending entries.
	PendingWaitlist(ctx context.Context, environment identity.EnvironmentID, limit int) ([]WaitlistEntry, error)
	// ApproveWaitlist approves a pending or approved entry with a new
	// token; NotFound, or ErrWaitlistNotDecidable for a rejected or
	// completed one.
	ApproveWaitlist(ctx context.Context, m Mutation, a WaitlistApproval) (WaitlistEntry, error)
	// RejectWaitlist rejects a pending or approved entry and drops its
	// token; errors as ApproveWaitlist.
	RejectWaitlist(ctx context.Context, m Mutation, id identity.WaitlistEntryID) (WaitlistEntry, error)
	DeleteWaitlist(ctx context.Context, m Mutation, id identity.WaitlistEntryID) error
	// PruneWaitlist deletes up to limit completed or rejected entries
	// whose decided_at (the approval time for completed ones, as
	// completing sets none; created_at when absent) is before the cutoff.
	// No audit row, no event.
	PruneWaitlist(ctx context.Context, before time.Time, limit int) (int, error)
}

// SignupTransaction is the storage of self-registration, one transaction.
type SignupTransaction interface {
	// AccountExists reports whether the environment has a user with email.
	AccountExists(ctx context.Context, environment identity.EnvironmentID, email string) (bool, error)
	// JoinWaitlist adds a pending entry for j.Email unless the address
	// has an open (pending, approved or rejected) entry or the
	// environment holds config.WaitlistMaxPending pending ones (logged);
	// an approval that expired unused goes back to pending. created
	// reports a new entry (and records waitlist.joined).
	JoinWaitlist(ctx context.Context, j WaitlistJoin) (created bool, err error)
	// WaitlistToken resolves the hash of an approval token to its live
	// (approved, unexpired) entry; ErrWaitlistToken otherwise.
	WaitlistToken(ctx context.Context, environment identity.EnvironmentID, hash []byte) (WaitlistToken, error)
	// RecentSignups counts sign-ups for email in the last ten minutes.
	RecentSignups(ctx context.Context, environment identity.EnvironmentID, email string) (int, error)
	// CreateSignup stores p and consumes older sign-ups for its email.
	CreateSignup(ctx context.Context, p PendingSignup) error
	// PendingSignup locks the live (unconsumed, unexpired) sign-up;
	// Unauthorized "invalid challenge" when there is none.
	PendingSignup(ctx context.Context, environment identity.EnvironmentID, signup identity.ChallengeID) (PendingSignup, error)
	FailSignup(ctx context.Context, signup identity.ChallengeID) error
	// Join consumes the sign-up and creates its account, membership and
	// group membership, audited with actor = the new user. An account
	// with the email answers ErrAccountExists; an inactive organization
	// ErrSignupDisabled.
	Join(ctx context.Context, j Joining) error
	// SSORequired is Transaction.SSORequired for an environment and email.
	SSORequired(ctx context.Context, environment identity.EnvironmentID, email string) (bool, error)
	// SignupMethods are the methods the sign-up organization allows; none
	// when it is not an active organization of the environment.
	SignupMethods(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (Methods, error)
	Commit() error
	Rollback() error
}

// SignupRepository begins self-registration transactions.
type SignupRepository interface {
	BeginSignup(ctx context.Context) (SignupTransaction, error)
}

// SignupProfiles checks the profile given at sign-up against the
// environment's user schema and returns it as stored. Its refusals depend
// only on the schema and the profile, never on the address.
type SignupProfiles interface {
	SignupProfile(ctx context.Context, environment identity.EnvironmentID, profile json.RawMessage) (json.RawMessage, error)
}

// Breaches reports whether a password appears in known data breaches.
// Errors mean the answer is unknown; callers let the password through.
type Breaches interface {
	Breached(ctx context.Context, password string) (bool, error)
}

// Actions runs the environment's hooks (action.Runner): pre_sign_in before
// every user session and pre_registration before a signup.
type Actions interface {
	Run(ctx context.Context, environment identity.EnvironmentID, condition string, build func() action.Input) (action.Result, error)
}

// Risk is risk evaluation of sign-ins (risk.Evaluator): Screen before
// any credential (a deny restriction → risk.ErrSignInBlocked), Assess
// after the first factor, Record once the outcome is known. nil (the
// default) skips all of it.
type Risk interface {
	Screen(ctx context.Context, signal risk.Signal) error
	Assess(ctx context.Context, signal risk.Signal) risk.Decision
	Record(ctx context.Context, signal risk.Signal, outcome string, decision risk.Decision)
}

// Captcha verifies the headless captcha_token of /login, /challenges,
// /signup and the LDAP login (risk.CaptchaQueries.CheckCaptcha): "" when
// no CAPTCHA applies, risk.CaptchaPassed / CaptchaUnavailable, or
// risk.ErrCaptchaRequired.
type Captcha interface {
	CheckCaptcha(ctx context.Context, check risk.CaptchaCheck) (string, error)
}

// Usage meters the environment (usage.Commands): Admit checks the users
// limit before a signup creates an account (422 QUOTA_EXCEEDED) and the
// daily email/SMS limits before a send (429); Count adds issued access
// tokens and sent emails/SMS to today's usage.
type Usage interface {
	Admit(ctx context.Context, environment identity.EnvironmentID, limit string) error
	Count(ctx context.Context, environment identity.EnvironmentID, metric string, n int64)
}
type Secrets interface {
	Generate(prefix string) (string, []byte, error)
	Hash(raw string) []byte
	Code() (string, error)
	// Salt is the random part of Successor.
	Salt() ([]byte, error)
	// Successor derives the credential that replaces raw, and its hash: the
	// same raw and salt give the same one, and neither is enough alone.
	Successor(prefix, raw string, salt []byte) (string, []byte)
}

type TokenIssuer interface {
	Issue(ctx context.Context, token Token, audience string) (string, error)
	JWKS(ctx context.Context) (any, error)
	Machine(ctx context.Context, raw string) (string, error)
	// MachineAccount issues the machine token of a service account that
	// already authenticated (OAuth client_credentials): the same token
	// Machine issues for its secret.
	MachineAccount(ctx context.Context, account identity.AccountID) (string, error)
	// ExchangeAPIKey trades a machine user's API key for an ordinary
	// application access token backed by a session (no refresh token) that
	// ends when the key is revoked; user and organization keys are refused.
	ExchangeAPIKey(ctx context.Context, raw string) (string, error)
	// KeyGrant answers the RFC 7523 JWT-bearer grant: an assertion signed
	// with a machine user's key (kid = key ID, iss = sub = user ID, aud =
	// the issuer or its token endpoint, single-use jti) becomes an
	// application access token backed by a session in boundary (whose
	// environment is the key's), ended when the key is removed.
	KeyGrant(ctx context.Context, assertion string, boundary Context) (string, error)
}
type TokenValidator interface {
	Validate(ctx context.Context, raw string, audience string, environment identity.EnvironmentID) (Token, error)
	// ValidateSelf verifies a JWT that IAMKit itself issued, without requiring
	// the caller to specify audience/environment upfront. Used by /api/v1/*
	// where the token's own claims determine the environment scope.
	ValidateSelf(ctx context.Context, raw string) (Token, error)
	// ValidateAPIKey resolves an API key (ik_key_: user, organization or
	// machine user) used directly as a bearer; its audience is its
	// resource's.
	ValidateAPIKey(ctx context.Context, raw string) (Token, error)
}

// TokenCodec signs with the environment's signing key (signing.Keyring)
// and verifies by kid.
type TokenCodec interface {
	Sign(ctx context.Context, token Token) (string, error)
	Verify(ctx context.Context, raw, audience string) (Token, error)
	// VerifySelf checks signature, issuer, and expiry without audience enforcement.
	VerifySelf(ctx context.Context, raw string) (Token, error)
	JWKS(ctx context.Context) (any, error)
	// AssertionKey reads, unverified, the kid naming the key an RFC 7523
	// assertion claims to be signed with.
	AssertionKey(raw string) (identity.UserKeyID, error)
	// VerifyAssertion checks the assertion's signature with key and its
	// claims: iss = sub = the key's user, aud = the issuer or its token
	// endpoint, exp at most config.ClientAssertionMaxAge ahead, a jti.
	VerifyAssertion(ctx context.Context, raw string, key MachineKey) (Assertion, error)
}

// OAuthTokens reports whether an OAuth-issued access token is still live.
// The OAuth adapter owns token storage (and its signature hashing), so the
// authentication service asks it rather than reading OAuth tables itself.
// signature is the JWT's third segment.
type OAuthTokens interface {
	Active(ctx context.Context, environment identity.EnvironmentID, client identity.ClientID, signature string) (bool, error)
}

// Transactions retain the original user/session/challenge lock ordering.
type Repository interface {
	Begin(ctx context.Context) (Transaction, error)
}
type Transaction interface {
	// PasswordUser locks the active user signing in with a password; login
	// is a normalized email or username (identity.Login).
	PasswordUser(ctx context.Context, boundary Context, login string) (PasswordAccount, error)
	// ActiveEmail is the address of an active user (passkey sign-in);
	// Unauthorized when there is none.
	ActiveEmail(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (string, error)
	// ActiveProfile is the id, email, name and avatar of an active user.
	ActiveProfile(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (Profile, error)
	// SetLoginFailures records wrong passwords in a row and the lock they
	// caused (nil clears it).
	SetLoginFailures(ctx context.Context, user identity.UserID, failures int, lockedUntil *time.Time) error
	// SetPassword stores a new password hash, restarts its age and clears
	// the lockout.
	SetPassword(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, hash string) error
	// RehashPassword replaces the user's stale hash old by hash for the same
	// password, only while the stored hash is still old. It is not a password
	// change: sessions and challenges stay, password_changed_at and the
	// lockout are untouched, and no event is emitted.
	RehashPassword(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, old, hash string) error
	// AccountPassword locks the active human user's password state by id
	// (self-service password change); Unauthorized when there is none.
	AccountPassword(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (PasswordAccount, error)
	// ChangeOwnPassword stores the user's new password hash (restarts its
	// age, clears the lockout and password_change_required) without ending
	// the session current (nor its token-exchange children): every other
	// session of the user ends and unused emailed codes are spent. It records
	// user.password_changed (data.method self_service, sessions_revoked) and
	// returns how many sessions ended.
	ChangeOwnPassword(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, current identity.SessionID, hash string) (int, error)
	// EmailAccount locks the active human user and reads what decides
	// whether they may change their own email from session; Unauthorized
	// when there is none.
	EmailAccount(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, session identity.SessionID) (EmailAccount, error)
	// EmailRequiresSSO reports whether an organization that verified email's
	// domain enforces single sign-on, unless user bypasses it there.
	EmailRequiresSSO(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, email string) (bool, error)
	// EmailChange and SaveEmailChange read (zero when there is none) and
	// store the user's pending change, under EmailAccount's lock.
	EmailChange(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (EmailChange, error)
	SaveEmailChange(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, change EmailChange) error
	// ChangeOwnEmail makes email the user's verified address without ending
	// the session current: every other session and pending sign-in of the
	// user ends, emailed codes are spent and social identities unlinked. It
	// records user.email_changed. An address another user has is
	// ErrEmailTaken.
	ChangeOwnEmail(ctx context.Context, environment identity.EnvironmentID, user identity.UserID, current identity.SessionID, email string) (EmailChanged, error)
	// SwitchSession moves a live, non-impersonated session into another
	// organization of the user: it opens session there (same application,
	// resource, amr, authenticated_at and expiry as from) and ends from, in
	// one step with event user.organization_switched. The caller checked
	// access, methods, SSO and MFA.
	SwitchSession(ctx context.Context, from identity.SessionID, to Context, user identity.UserID, session identity.SessionID) error
	Audit(ctx context.Context, m Mutation) error
	// SSORequired reports whether the boundary organization requires SSO for
	// the email: it has an active enforced connection, has verified the
	// email's domain, and the email's user has no sso_bypass membership.
	SSORequired(ctx context.Context, boundary Context, email string) (bool, error)
	// OrganizationMethods are the sign-in methods the organization allows;
	// Unauthorized (like a wrong password) for an unknown organization.
	OrganizationMethods(ctx context.Context, environment identity.EnvironmentID, organization identity.OrganizationID) (Methods, error)
	// JoinByDomain makes the user a member of the active organization that
	// turned on domain_join and verified the domain of the user's email, when
	// the user is an active human with a verified email and has no
	// membership row there yet (a removed or deactivated membership stays
	// as it is, so an explicit removal is respected). A group set as the
	// organization's domain_join_group_id is joined with it. Records
	// membership.created (source domain_join) and group.members_changed
	// with the user as actor; a no-op for everyone else.
	JoinByDomain(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) error
	// AccessibleOrganizations lists active organizations where the user is an
	// active member with grants on the target resource of an active
	// application linked to it, with the methods each allows.
	AccessibleOrganizations(ctx context.Context, target Target, user identity.UserID) ([]Organization, error)
	Resolve(ctx context.Context, boundary Context, user identity.UserID) (Access, error)
	// CreateSession stores the session; authenticated is its auth_time,
	// kept across refreshes.
	CreateSession(ctx context.Context, boundary Context, user identity.UserID, session identity.SessionID, authenticated, expires time.Time, amr []string) error
	SaveRefresh(ctx context.Context, hash []byte, user identity.UserID, session identity.SessionID, expires time.Time) error
	// Refresh reads a refresh token and its session, and locks both rows.
	Refresh(ctx context.Context, boundary Context, hash []byte) (Session, error)
	// SpentRefresh reads whether another live token of a session Refresh
	// locked was used, and its salt. It takes no lock: the session's
	// serializes rotations, and a request that presents this token locks its
	// row before the session's.
	SpentRefresh(ctx context.Context, session identity.SessionID, hash []byte) (used bool, salt []byte, err error)
	RevokeSession(ctx context.Context, session identity.SessionID) error
	// UseRefresh spends the token; salt derives the one that replaces it.
	UseRefresh(ctx context.Context, hash, salt []byte) error
	// EligibleChallengeUser finds the user a challenge may be sent to by
	// normalized email or username, and their email; zero when none.
	EligibleChallengeUser(ctx context.Context, environment identity.EnvironmentID, login, purpose string) (identity.UserID, string, error)
	RecentChallenges(ctx context.Context, user identity.UserID, purpose string) (int, error)
	CreateChallenge(ctx context.Context, challenge identity.ChallengeID, user identity.UserID, purpose string, environment identity.EnvironmentID, hash []byte) error
	Challenge(ctx context.Context, challenge identity.ChallengeID, user identity.UserID, purpose string) (Challenge, error)
	FailChallenge(ctx context.Context, challenge identity.ChallengeID) error
	// CompleteChallenge consumes the challenge and verifies the email; a
	// password reset also stores password (a hash) like SetPassword.
	CompleteChallenge(ctx context.Context, challenge identity.ChallengeID, user identity.UserID, purpose string, environment identity.EnvironmentID, password string) error
	Commit() error
	Rollback() error
}

type TokenRepository interface {
	Current(ctx context.Context, token Token, environment identity.EnvironmentID) ([]string, error)
	ActorActive(ctx context.Context, token Token) (bool, error)
	Machine(ctx context.Context, hash []byte) (Token, string, error)
	MachineAccount(ctx context.Context, account identity.AccountID) (Token, string, error)
	// APIKey resolves a live API key by its hash (not revoked or expired;
	// policy allows its kind; organization, owner, membership and, for
	// machine users, application and link live) with the permissions it
	// has now (none = no key), and records the use.
	APIKey(ctx context.Context, hash []byte) (ResolvedAPIKey, error)
	// APIKeySession returns a live session of the machine key lasting past
	// after, else opens session ending at expires.
	APIKeySession(ctx context.Context, key ResolvedAPIKey, session identity.SessionID, after, expires time.Time) (identity.SessionID, error)
	// MachineKey resolves a live key (not expired, user an active machine
	// user).
	MachineKey(ctx context.Context, key identity.UserKeyID) (MachineKey, error)
	// KeySession remembers the assertion's jti (a replay is refused),
	// resolves the machine user's access in the boundary like a sign-in,
	// and reuses the key's live session there lasting past after, else
	// opens session ending at expires; it records the use.
	KeySession(ctx context.Context, grant KeyGrant, session identity.SessionID, after, expires time.Time) (KeySession, error)
	Revoke(ctx context.Context, environment identity.EnvironmentID, session identity.SessionID) error
	Profile(ctx context.Context, token Token) (Profile, error)
	Organizations(ctx context.Context, token Token) ([]Organization, error)
	UpdateProfile(ctx context.Context, token Token, input ProfileUpdate) error
	AddMember(ctx context.Context, token Token, user identity.UserID) error
	// ListSessions: the live (not revoked, not expired) root sessions of
	// the token's user in its environment, newest first.
	ListSessions(ctx context.Context, token Token, page query.Pagination) (query.Paginated[UserSession], error)
	// RevokeUserSession ends one live root session of the token's user,
	// audited with the user as actor; any other id is 404. Its token
	// exchange children end with it (trigger).
	RevokeUserSession(ctx context.Context, token Token, session identity.SessionID) error
	// RevokeOtherUserSessions ends the user's live root sessions except
	// the token's own (a child token stands for its parent) and counts them.
	RevokeOtherUserSessions(ctx context.Context, token Token) (int, error)
}
