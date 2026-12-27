package hostedsvc

import (
	"context"
	"net/url"
	"strings"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/hosted"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// DeviceLookup is the first step of a custom device approval page: the
// typed user code opens the authorization ticket the page signs the user
// in on (and the browser binding to keep as a cookie), described like
// GET /identity/v1/authorize/:ticket with the device's request added.
//
// Every refusal of a code looks alike (oauth.ErrDeviceCodeInvalid:
// unknown, expired, decided, a client that no longer has the grant). A
// code of a client approved on the hosted page is answered with that
// page's URL (ErrDeviceUIHosted). Once the code is live the environment's
// headless CAPTCHA is asked, before a ticket exists.
func (s *Service) DeviceLookup(ctx context.Context, lookup hosted.DeviceLookup) (hosted.DeviceLookupResult, string, error) {
	if s.devices == nil {
		return hosted.DeviceLookupResult{}, "", oauth.ErrDeviceCodeInvalid()
	}
	request, err := s.devices.CustomDevice(ctx, lookup.UserCode)
	if err != nil {
		return hosted.DeviceLookupResult{}, "", s.hostedDeviceRefusal(err, lookup.UserCode)
	}
	if err := s.deviceCaptcha(ctx, request.Environment, lookup.CaptchaToken); err != nil {
		return hosted.DeviceLookupResult{}, "", err
	}
	approval, err := s.devices.StartCustomDevice(ctx, lookup.UserCode)
	if err != nil {
		return hosted.DeviceLookupResult{}, "", s.hostedDeviceRefusal(err, lookup.UserCode)
	}
	p, err := s.authorizations.Pending(ctx, approval.Ticket, approval.Binding)
	if err != nil {
		return hosted.DeviceLookupResult{}, "", err
	}
	out, err := s.describe(ctx, hosted.Request{Ticket: approval.Ticket, Binding: approval.Binding}, p, &approval.Request, lookup.AcceptLanguage)
	if err != nil {
		return hosted.DeviceLookupResult{}, "", err
	}
	out.Device.UserCode = oauth.FormatUserCode(oauth.NormalizeUserCode(lookup.UserCode))
	return hosted.DeviceLookupResult{Ticket: approval.Ticket, Authorization: out}, approval.Binding, nil
}

// deviceCaptcha checks the headless CAPTCHA of the environment, when it
// has one.
func (s *Service) deviceCaptcha(ctx context.Context, environment identity.EnvironmentID, token string) error {
	if s.captcha == nil {
		return nil
	}
	_, err := s.captcha.CheckCaptcha(ctx, risk.CaptchaCheck{Environment: environment, Surface: risk.SurfaceHeadless, Token: token,
		Action: risk.CaptchaDevice, RemoteIP: identity.ClientInfoFrom(ctx).IP})
	return err
}

// hostedDeviceRefusal tells the hosted-page refusal where the hosted page
// is.
func (s *Service) hostedDeviceRefusal(err error, userCode string) error {
	var e *errx.Error
	if errx.As(err, &e) && e.Code == oauth.CodeDeviceUIHosted {
		return oauth.ErrDeviceUIHosted(strings.TrimSuffix(s.issuer, "/") + oauth.DeviceVerificationPath + "?" + url.Values{"user_code": {oauth.FormatUserCode(oauth.NormalizeUserCode(userCode))}}.Encode())
	}
	return err
}

// DeviceDeny refuses the device authorization a ticket approves.
func (s *Service) DeviceDeny(ctx context.Context, r hosted.Request) error {
	if s.devices == nil {
		return oauth.ErrNotDeviceTicket()
	}
	return s.devices.DenyDeviceTicket(ctx, r.Ticket, r.Binding)
}
