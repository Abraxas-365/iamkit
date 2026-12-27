package oauthsvc

import (
	"context"
	"testing"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// fakeDevices is the repository of the device approval tests: one client,
// one pending device and the calls the service makes on them.
type fakeDevices struct {
	oauth.Repository
	client  *oauth.Client
	device  oauth.Device
	pending bool // PendingDevice finds the device
	ticket  oauth.Ticket

	created []string
	saved   int
	denied  []string
	spent   int
}

func (f *fakeDevices) Environment(context.Context, identity.ClientID) (identity.EnvironmentID, error) {
	return f.client.Environment, nil
}
func (f *fakeDevices) FindActive(context.Context, identity.EnvironmentID, identity.ClientID) (*oauth.Client, error) {
	c := *f.client
	return &c, nil
}
func (f *fakeDevices) FindHolder(ctx context.Context, e identity.EnvironmentID, id identity.ClientID) (*oauth.Client, error) {
	return f.FindActive(ctx, e, id)
}
func (f *fakeDevices) PendingDevice(context.Context, []byte) (oauth.Device, error) {
	if !f.pending {
		return oauth.Device{}, errx.NotFound("device code not found")
	}
	d := f.device
	d.UI = f.client.DeviceUI
	return d, nil
}
func (f *fakeDevices) DeviceByHash(context.Context, []byte) (oauth.Device, error) {
	if !f.pending {
		return oauth.Device{}, errx.NotFound("device not found")
	}
	return f.device, nil
}
func (f *fakeDevices) SaveDeviceTicket(context.Context, []byte, []byte, *oauth.Client, []byte) error {
	f.saved++
	return nil
}
func (f *fakeDevices) PendingTicket(context.Context, []byte) (oauth.Ticket, error) {
	return f.ticket, nil
}
func (f *fakeDevices) DenyDevice(_ context.Context, hash []byte) error {
	f.denied = append(f.denied, string(hash))
	return nil
}
func (f *fakeDevices) DenyDeviceTicket(context.Context, []byte, []byte) error {
	f.spent++
	return nil
}
func (f *fakeDevices) CreateDevice(_ context.Context, c *oauth.Client, _, _ []byte, scope string, _, _ time.Duration) error {
	f.created = append(f.created, scope)
	return nil
}

func newFakeDevices(t *testing.T, ui string, hosted bool) (*Service, *fakeDevices) {
	t.Helper()
	env := identity.NewEnvironmentID()
	client := &oauth.Client{ID: identity.NewClientID(), Environment: env, DeviceUI: ui, HostedLogin: hosted,
		DeviceVerificationURI: "https://app.example.com/device", GrantTypes: []string{oauth.GrantDeviceCode}}
	repo := &fakeDevices{client: client, pending: true}
	repo.device = oauth.Device{Hash: []byte("device"), Client: client.ID, Environment: env, Scope: "openid offline_access", Expires: time.Now().Add(time.Minute), ApplicationName: "Ahoy"}
	secrets := generatingSecrets{}
	repo.ticket = oauth.Ticket{Client: client.ID, Binding: secrets.Hash("binding"), Device: repo.device.Hash}
	return New(repo, secrets, nil, nil), repo
}

func code(t *testing.T, err error) string {
	t.Helper()
	var e *errx.Error
	if !errx.As(err, &e) {
		t.Fatalf("err = %v, want an errx error", err)
	}
	return e.Code
}

func TestAuthorizeDeviceNeedsAPlaceToApprove(t *testing.T) {
	for name, c := range map[string]struct {
		ui     string
		hosted bool
		ok     bool
	}{
		"hosted with hosted login":    {oauth.DeviceUIHosted, true, true},
		"hosted without hosted login": {oauth.DeviceUIHosted, false, false},
		"custom without hosted login": {oauth.DeviceUICustom, false, true},
		"custom with hosted login":    {oauth.DeviceUICustom, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			s, repo := newFakeDevices(t, c.ui, c.hosted)
			_, err := s.AuthorizeDevice(context.Background(), repo.client, "openid")
			if c.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

// The hosted page does not find the codes of a custom client, and acts on
// none of them: no ticket, no denial.
func TestHostedPageDoesNotFindCustomCodes(t *testing.T) {
	s, repo := newFakeDevices(t, oauth.DeviceUICustom, false)
	ctx := context.Background()
	if _, err := s.DeviceRequest(ctx, "BCDF-GHJK"); !notFound(err) {
		t.Fatalf("DeviceRequest = %v", err)
	}
	if _, _, err := s.StartDevice(ctx, "BCDF-GHJK"); !notFound(err) {
		t.Fatalf("StartDevice = %v", err)
	}
	if err := s.DenyDevice(ctx, "BCDF-GHJK"); !notFound(err) {
		t.Fatalf("DenyDevice = %v", err)
	}
	if repo.saved != 0 || len(repo.denied) != 0 {
		t.Fatalf("saved %d tickets, denied %d", repo.saved, len(repo.denied))
	}
}

func TestHostedClientKeepsTheHostedPage(t *testing.T) {
	s, repo := newFakeDevices(t, oauth.DeviceUIHosted, true)
	ctx := context.Background()
	req, err := s.DeviceRequest(ctx, "BCDF-GHJK")
	if err != nil || req.Application != "Ahoy" || req.UI != oauth.DeviceUIHosted {
		t.Fatalf("DeviceRequest = %+v, %v", req, err)
	}
	if _, _, err := s.StartDevice(ctx, "BCDF-GHJK"); err != nil || repo.saved != 1 {
		t.Fatalf("StartDevice = %v, saved %d", err, repo.saved)
	}
	if err := s.DenyDevice(ctx, "BCDF-GHJK"); err != nil || len(repo.denied) != 1 {
		t.Fatalf("DenyDevice = %v, denied %d", err, len(repo.denied))
	}
}

func TestCustomDeviceRefusals(t *testing.T) {
	ctx := context.Background()
	t.Run("a custom code opens a ticket", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUICustom, false)
		a, err := s.StartCustomDevice(ctx, "bcdf ghjk")
		if err != nil || a.Ticket == "" || a.Binding == "" || repo.saved != 1 {
			t.Fatalf("StartCustomDevice = %+v, %v (saved %d)", a, err, repo.saved)
		}
		if a.Request.Application != "Ahoy" || len(a.Request.Scopes) != 2 {
			t.Fatalf("request = %+v", a.Request)
		}
	})
	t.Run("unknown, expired and decided codes look alike", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUICustom, false)
		repo.pending = false
		for _, userCode := range []string{"BCDF-GHJK", "", "---"} {
			if _, err := s.CustomDevice(ctx, userCode); code(t, err) != oauth.CodeDeviceCodeInvalid {
				t.Fatalf("%q: %v", userCode, err)
			}
		}
		if _, err := s.StartCustomDevice(ctx, "BCDF-GHJK"); code(t, err) != oauth.CodeDeviceCodeInvalid || repo.saved != 0 {
			t.Fatalf("StartCustomDevice = %v (saved %d)", err, repo.saved)
		}
	})
	t.Run("a hosted client's code is refused", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUIHosted, true)
		if _, err := s.CustomDevice(ctx, "BCDF-GHJK"); code(t, err) != oauth.CodeDeviceUIHosted {
			t.Fatalf("CustomDevice = %v", err)
		}
		if _, err := s.StartCustomDevice(ctx, "BCDF-GHJK"); code(t, err) != oauth.CodeDeviceUIHosted || repo.saved != 0 {
			t.Fatalf("StartCustomDevice = %v (saved %d)", err, repo.saved)
		}
	})
	t.Run("a client that lost the grant no longer approves", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUICustom, false)
		repo.client.GrantTypes = nil
		if _, err := s.CustomDevice(ctx, "BCDF-GHJK"); code(t, err) != oauth.CodeDeviceCodeInvalid {
			t.Fatalf("CustomDevice = %v", err)
		}
	})
}

func TestDeviceTicketSteps(t *testing.T) {
	ctx := context.Background()
	ticket := "ik_authorize_x"
	t.Run("describes and denies a custom device ticket", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUICustom, false)
		req, err := s.TicketDevice(ctx, ticket, "binding")
		if err != nil || req.Application != "Ahoy" {
			t.Fatalf("TicketDevice = %+v, %v", req, err)
		}
		if err := s.DenyDeviceTicket(ctx, ticket, "binding"); err != nil || repo.spent != 1 {
			t.Fatalf("DenyDeviceTicket = %v (spent %d)", err, repo.spent)
		}
	})
	t.Run("another browser binding is refused", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUICustom, false)
		if _, err := s.TicketDevice(ctx, ticket, "other"); err == nil {
			t.Fatal("TicketDevice accepted another binding")
		}
		if err := s.DenyDeviceTicket(ctx, ticket, "other"); err == nil || repo.spent != 0 {
			t.Fatalf("DenyDeviceTicket = %v (spent %d)", err, repo.spent)
		}
	})
	t.Run("a ticket that is not a device's", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUICustom, false)
		repo.ticket.Device = nil
		if _, err := s.TicketDevice(ctx, ticket, "binding"); code(t, err) != oauth.CodeNotDeviceTicket {
			t.Fatalf("TicketDevice = %v", err)
		}
		if err := s.DenyDeviceTicket(ctx, ticket, "binding"); code(t, err) != oauth.CodeNotDeviceTicket || repo.spent != 0 {
			t.Fatalf("DenyDeviceTicket = %v (spent %d)", err, repo.spent)
		}
	})
	t.Run("the mode is read when the user acts", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUIHosted, true)
		if _, err := s.TicketDevice(ctx, ticket, "binding"); code(t, err) != oauth.CodeDeviceUIHosted {
			t.Fatalf("TicketDevice = %v", err)
		}
		if err := s.DenyDeviceTicket(ctx, ticket, "binding"); code(t, err) != oauth.CodeDeviceUIHosted || repo.spent != 0 {
			t.Fatalf("DenyDeviceTicket = %v (spent %d)", err, repo.spent)
		}
	})
	t.Run("a device that was decided meanwhile", func(t *testing.T) {
		s, repo := newFakeDevices(t, oauth.DeviceUICustom, false)
		repo.pending = false
		if _, err := s.TicketDevice(ctx, ticket, "binding"); code(t, err) != oauth.CodeDeviceCodeInvalid {
			t.Fatalf("TicketDevice = %v", err)
		}
	})
}

// generatingSecrets also draws tokens (a counter keeps them distinct).
type generatingSecrets struct{ sha256Secrets }

var drawn int

func (generatingSecrets) Generate(prefix string) (string, []byte, error) {
	drawn++
	raw := prefix + string(rune('a'+drawn%26))
	return raw, sha256Secrets{}.Hash(raw), nil
}

func notFound(err error) bool {
	var e *errx.Error
	return errx.As(err, &e) && e.Type == errx.TypeNotFound
}
