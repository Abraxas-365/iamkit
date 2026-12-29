package authsvc

import (
	"context"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// SignInPolicies implements the sign-in policy use cases.
type SignInPolicies struct {
	repository authentication.SignInPolicyRepository
	// issuerOrigin is IAMKit's own origin, always allowed as the
	// waitlist sign-up page ("" when the issuer is unknown: tests).
	issuerOrigin string
}

func NewSignInPolicies(repository authentication.SignInPolicyRepository) *SignInPolicies {
	return &SignInPolicies{repository: repository}
}

// SetIssuer tells the service IAMKit's issuer, whose origin a
// waitlist_signup_url may point at without being an OAuth client origin.
func (p *SignInPolicies) SetIssuer(issuer string) {
	p.issuerOrigin, _ = authentication.URLOrigin(issuer)
}

// SignupURLAllowed reports whether raw may be the waitlist sign-up page of
// the environment: its origin is IAMKit's own or listed in allowed_origins
// of an active OAuth client of an active application. An approval link to
// anywhere else would hand sign-up tokens to a foreign host.
func (p *SignInPolicies) SignupURLAllowed(ctx context.Context, environment identity.EnvironmentID, raw string) (bool, error) {
	origin, ok := authentication.URLOrigin(raw)
	if !ok {
		return false, nil
	}
	if origin == p.issuerOrigin {
		return true, nil
	}
	return p.repository.SignupOriginAllowed(ctx, environment, origin)
}

var (
	_ authentication.SignInPolicyCommands = (*SignInPolicies)(nil)
	_ authentication.SignInPolicyQueries  = (*SignInPolicies)(nil)
)

func (p *SignInPolicies) SignInPolicy(ctx context.Context, environment identity.EnvironmentID) (authentication.SignInPolicy, error) {
	if environment.IsZero() {
		return authentication.SignInPolicy{}, errx.NotFound("environment not found")
	}
	policy, err := p.repository.GetSignInPolicy(ctx, environment)
	var e *errx.Error
	if errx.As(err, &e) && e.Type == errx.TypeNotFound {
		return authentication.DefaultSignInPolicy(), nil
	}
	return policy, err
}

func (p *SignInPolicies) SetSignInPolicy(ctx context.Context, m authentication.Mutation, input authentication.SignInPolicy) (authentication.SignInPolicy, error) {
	// The sign-up page's origin is checked when it is set or changed: a
	// stored page whose origin was later dropped must not block unrelated
	// edits (approval emails re-check it and leave the link out).
	checkURL := input.WaitlistSignupURL != nil && *input.WaitlistSignupURL != ""
	if checkURL || input.AllowedFactors == nil || input.AllowPasskey == nil || input.RequireTerms == nil || input.AllowEmailChange == nil ||
		input.Waitlist == nil || input.WaitlistAutoApproveDomains == nil || input.WaitlistSignupURL == nil ||
		input.SessionIdleTTLSeconds == nil || input.SessionMaxTTLSeconds == nil {
		current, err := p.SignInPolicy(ctx, m.Environment)
		if err != nil {
			return authentication.SignInPolicy{}, err
		}
		if input.AllowedFactors == nil {
			input.AllowedFactors = current.AllowedFactors
		}
		if input.AllowPasskey == nil {
			passkey := current.PasskeyAllowed()
			input.AllowPasskey = &passkey
		}
		if input.RequireTerms == nil {
			terms := current.TermsRequired()
			input.RequireTerms = &terms
		}
		if input.AllowEmailChange == nil {
			change := current.EmailChangeOn()
			input.AllowEmailChange = &change
		}
		// Omitting the waitlist keeps it: a client unaware of the field
		// must never turn the gate off.
		if input.Waitlist == nil {
			waitlist := current.WaitlistOn()
			input.Waitlist = &waitlist
		}
		if input.WaitlistAutoApproveDomains == nil {
			input.WaitlistAutoApproveDomains = append([]string{}, current.WaitlistAutoApproveDomains...)
		}
		if input.WaitlistSignupURL == nil {
			url := current.WaitlistURL()
			input.WaitlistSignupURL = &url
		} else if *input.WaitlistSignupURL == current.WaitlistURL() {
			checkURL = false
		}
		if input.SessionIdleTTLSeconds == nil {
			input.SessionIdleTTLSeconds = current.SessionIdleTTLSeconds
		}
		if input.SessionMaxTTLSeconds == nil {
			input.SessionMaxTTLSeconds = current.SessionMaxTTLSeconds
		}
	}
	if err := input.Validate(); err != nil {
		return authentication.SignInPolicy{}, err
	}
	if !input.SignupOrganization.IsZero() {
		organization, group, err := p.repository.SignupTarget(ctx, m.Environment, input.SignupOrganization, input.SignupGroup)
		if err != nil {
			return authentication.SignInPolicy{}, err
		}
		if !organization {
			return authentication.SignInPolicy{}, errx.Validation("signup_organization_id must be an active organization")
		}
		if !group {
			return authentication.SignInPolicy{}, errx.Validation("signup_group_id must be an operator-managed group of the sign-up organization")
		}
	}
	m.Action, m.Target = authentication.ActionSignInPolicyUpdated, signInTarget(m.Environment)
	if u := input.WaitlistURL(); checkURL && u != "" {
		allowed, err := p.SignupURLAllowed(ctx, m.Environment, u)
		if err != nil {
			return authentication.SignInPolicy{}, err
		}
		if !allowed {
			return authentication.SignInPolicy{}, errx.Business("waitlist_signup_url must be IAMKit's origin or an allowed_origins entry of one of the environment's OAuth clients")
		}
	}
	if err := p.repository.SetSignInPolicy(ctx, m, input); err != nil {
		return authentication.SignInPolicy{}, err
	}
	return p.SignInPolicy(ctx, m.Environment)
}

func (p *SignInPolicies) DeleteSignInPolicy(ctx context.Context, m authentication.Mutation) error {
	m.Action, m.Target = authentication.ActionSignInPolicyDeleted, signInTarget(m.Environment)
	return p.repository.DeleteSignInPolicy(ctx, m)
}

func signInTarget(environment identity.EnvironmentID) string {
	return "/environments/" + environment.String() + "/sign-in-policy"
}

// signInPolicy is the environment's sign-in policy, the default when the
// service has no policy store (tests).
func (s *Service) signInPolicy(ctx context.Context, environment identity.EnvironmentID) (authentication.SignInPolicy, error) {
	if s.signIns == nil {
		return authentication.DefaultSignInPolicy(), nil
	}
	return s.signIns.SignInPolicy(ctx, environment)
}

// allowed refuses a method the environment, or the boundary's organization
// when set, does not allow. It reads nothing about the account, so a refusal
// reveals none. An unknown organization answers like a wrong password.
func (s *Service) allowed(ctx context.Context, tx authentication.Transaction, boundary authentication.Context, method string) error {
	policy, err := s.signInPolicy(ctx, boundary.EnvironmentID)
	if err != nil {
		return err
	}
	if !policy.Methods().Allows(method) {
		return authentication.ErrMethodNotAllowed()
	}
	if boundary.OrganizationID.IsZero() {
		return nil
	}
	methods, err := tx.OrganizationMethods(ctx, boundary.EnvironmentID, boundary.OrganizationID)
	if err != nil {
		return err
	}
	if !methods.Allows(method) {
		return authentication.ErrMethodNotAllowed()
	}
	return nil
}

// environmentAllows refuses a method the environment does not allow.
func (s *Service) environmentAllows(ctx context.Context, environment identity.EnvironmentID, method string) error {
	policy, err := s.signInPolicy(ctx, environment)
	if err != nil {
		return err
	}
	if !policy.Methods().Allows(method) {
		return authentication.ErrMethodNotAllowed()
	}
	return nil
}

// resetAllowed refuses a password reset the environment does not offer.
func (s *Service) resetAllowed(ctx context.Context, environment identity.EnvironmentID) error {
	policy, err := s.signInPolicy(ctx, environment)
	if err != nil {
		return err
	}
	if !policy.AllowPassword || !policy.AllowPasswordReset {
		return authentication.ErrPasswordResetDisabled()
	}
	return nil
}
