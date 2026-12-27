package hostedsvc

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/hosted"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/iam/risk"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// fakeApprovals answers the custom device approvals a lookup asks.
type fakeApprovals struct {
	err      error // CustomDevice's refusal
	startErr error
	started  int
	denied   []string
	request  oauth.DeviceRequest
}

func (f *fakeApprovals) CustomDevice(context.Context, string) (oauth.DeviceRequest, error) {
	return f.request, f.err
}
func (f *fakeApprovals) StartCustomDevice(context.Context, string) (oauth.DeviceApproval, error) {
	f.started++
	return oauth.DeviceApproval{Ticket: "ik_authorize_t", Binding: "bind", Request: f.request}, f.startErr
}
func (f *fakeApprovals) TicketDevice(context.Context, string, string) (oauth.DeviceRequest, error) {
	return f.request, f.err
}
func (f *fakeApprovals) DenyDeviceTicket(_ context.Context, ticket, binding string) error {
	f.denied = append(f.denied, ticket+"/"+binding)
	return f.err
}

// deviceAuthorizations is a ticket of a custom device approval.
type deviceAuthorizations struct{ hostedLogin bool }

func (f deviceAuthorizations) Pending(context.Context, string, string) (oauth.Pending, error) {
	c := &oauth.Client{ID: client, Environment: env, Application: app, Resource: res, HostedLogin: f.hostedLogin, DeviceUI: oauth.DeviceUICustom}
	return oauth.Pending{Client: c, Ticket: oauth.Ticket{Device: []byte("device")}}, nil
}
func (deviceAuthorizations) ConsentPrompt(context.Context, string, string) (oauth.ConsentPrompt, error) {
	return oauth.ConsentPrompt{}, oauth.ErrConsentNotPending()
}

type fakeDeviceCaptcha struct {
	hosted.Captcha
	checks []risk.CaptchaCheck
	err    error
}

func (f *fakeDeviceCaptcha) CheckCaptcha(_ context.Context, c risk.CaptchaCheck) (string, error) {
	f.checks = append(f.checks, c)
	return "", f.err
}
func (f *fakeDeviceCaptcha) PublicCaptcha(context.Context, identity.EnvironmentID, string) (risk.PublicCaptcha, error) {
	return risk.PublicCaptcha{}, nil
}

func deviceService(t *testing.T, approvals *fakeApprovals, hostedLogin bool) *Service {
	t.Helper()
	s, auth, repo, fed := setup(orgA)
	s = New(repo, hashSecrets{}, deviceAuthorizations{hostedLogin: hostedLogin}, auth, nil, fed, nil)
	s.SetIssuer("https://iam.example.com/")
	s.SetDevices(approvals)
	return s
}

func approvals() *fakeApprovals {
	return &fakeApprovals{request: oauth.DeviceRequest{Client: client, Environment: env, Application: "Ahoy", Scopes: []string{"openid"}, Expires: time.Now().Add(5 * time.Minute)}}
}

func TestDeviceLookupDescribesTheDevice(t *testing.T) {
	a := approvals()
	s := deviceService(t, a, false)
	out, binding, err := s.DeviceLookup(context.Background(), hosted.DeviceLookup{UserCode: "bcdfghjk"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Ticket != "ik_authorize_t" || binding != "bind" || a.started != 1 {
		t.Fatalf("ticket %q binding %q started %d", out.Ticket, binding, a.started)
	}
	d := out.Device
	if d == nil || d.Application != "Ahoy" || d.UserCode != "BCDF-GHJK" || len(d.Scopes) != 1 || d.ExpiresIn <= 0 || d.ExpiresIn > 300 {
		t.Fatalf("device = %+v", d)
	}
	if out.Client != client || out.Environment != env {
		t.Fatalf("authorization = %+v", out.Authorization)
	}
}

func TestDeviceLookupRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("without approvals every code is invalid", func(t *testing.T) {
		s := deviceService(t, approvals(), false)
		s.SetDevices(nil)
		_, _, err := s.DeviceLookup(ctx, hosted.DeviceLookup{UserCode: "BCDF-GHJK"})
		if code(t, err) != oauth.CodeDeviceCodeInvalid {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("an invalid code starts no ticket", func(t *testing.T) {
		a := approvals()
		a.err = oauth.ErrDeviceCodeInvalid()
		s := deviceService(t, a, false)
		_, _, err := s.DeviceLookup(ctx, hosted.DeviceLookup{UserCode: "BCDF-GHJK"})
		if code(t, err) != oauth.CodeDeviceCodeInvalid || a.started != 0 {
			t.Fatalf("err = %v, started %d", err, a.started)
		}
	})
	t.Run("a hosted client is sent to the hosted page", func(t *testing.T) {
		a := approvals()
		a.err = oauth.ErrDeviceUIHosted("")
		s := deviceService(t, a, true)
		_, _, err := s.DeviceLookup(ctx, hosted.DeviceLookup{UserCode: "bcdf ghjk"})
		var e *errx.Error
		if !errx.As(err, &e) || e.Code != oauth.CodeDeviceUIHosted || e.HTTPStatus != 403 || !e.Public {
			t.Fatalf("err = %#v", err)
		}
		u, perr := url.Parse(e.Details["hosted_url"].(string))
		if perr != nil || u.Host != "iam.example.com" || u.Path != "/hosted/device" || u.Query().Get("user_code") != "BCDF-GHJK" {
			t.Fatalf("hosted_url = %v", e.Details)
		}
	})
}

func TestDeviceLookupAsksTheCaptchaOnlyForLiveCodes(t *testing.T) {
	ctx := context.Background()
	a := approvals()
	s := deviceService(t, a, false)
	c := &fakeDeviceCaptcha{}
	s.SetCaptcha(c)
	if _, _, err := s.DeviceLookup(ctx, hosted.DeviceLookup{UserCode: "BCDF-GHJK", CaptchaToken: "solved"}); err != nil {
		t.Fatal(err)
	}
	if len(c.checks) != 1 || c.checks[0].Token != "solved" || c.checks[0].Action != risk.CaptchaDevice || c.checks[0].Surface != risk.SurfaceHeadless || c.checks[0].Environment != env {
		t.Fatalf("checks = %+v", c.checks)
	}

	// A refused CAPTCHA opens no ticket.
	a.started = 0
	c.err = errx.Forbidden("captcha required")
	if _, _, err := s.DeviceLookup(ctx, hosted.DeviceLookup{UserCode: "BCDF-GHJK"}); err == nil || a.started != 0 {
		t.Fatalf("err = %v, started %d", err, a.started)
	}

	// A code that is not live is refused before the CAPTCHA is asked.
	c.checks, c.err = nil, nil
	a.err = oauth.ErrDeviceCodeInvalid()
	if _, _, err := s.DeviceLookup(ctx, hosted.DeviceLookup{UserCode: "BCDF-GHJK"}); err == nil || len(c.checks) != 0 {
		t.Fatalf("err = %v, checks %d", err, len(c.checks))
	}
}

func TestDeviceDeny(t *testing.T) {
	a := approvals()
	s := deviceService(t, a, false)
	if err := s.DeviceDeny(context.Background(), hosted.Request{Ticket: "ik_authorize_t", Binding: "bind"}); err != nil || len(a.denied) != 1 || a.denied[0] != "ik_authorize_t/bind" {
		t.Fatalf("denied %v, err %v", a.denied, err)
	}
	s.SetDevices(nil)
	if err := s.DeviceDeny(context.Background(), hosted.Request{Ticket: "ik_authorize_t", Binding: "bind"}); code(t, err) != oauth.CodeNotDeviceTicket {
		t.Fatalf("without approvals: %v", err)
	}
}

// The ticket of a custom device approval is described with its device on
// the custom sign-in endpoint (even for a client with hosted login too)
// and is not signed in on the hosted pages.
func TestDeviceTicketIsTheCustomPages(t *testing.T) {
	ctx := context.Background()
	for _, hostedLogin := range []bool{false, true} {
		s := deviceService(t, approvals(), hostedLogin)
		out, err := s.Authorization(ctx, request, "")
		if err != nil || out.Device == nil || out.Device.Application != "Ahoy" {
			t.Fatalf("hosted login %v: %+v, %v", hostedLogin, out, err)
		}
		if _, err := s.Password(ctx, request, "a@example.com", "right"); err == nil && !hostedLogin {
			t.Fatal("a headless client's device ticket signed in on a hosted page")
		}
	}
	// A hosted-login client's custom device ticket is not the hosted
	// pages' either.
	s := deviceService(t, approvals(), true)
	if _, err := s.Page(ctx, request, ""); err == nil {
		t.Fatal("hosted page served a custom device ticket")
	}
}

func code(t *testing.T, err error) string {
	t.Helper()
	var e *errx.Error
	if !errx.As(err, &e) {
		t.Fatalf("err = %v, want errx", err)
	}
	return e.Code
}

func (*fakeRepository) ScopeTexts(context.Context, identity.EnvironmentID, hosted.TextScope, string) ([]hosted.Texts, error) {
	return nil, nil
}
