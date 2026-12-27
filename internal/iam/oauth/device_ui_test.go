package oauth

import (
	"net/url"
	"strings"
	"testing"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

func TestDeviceSettings(t *testing.T) {
	cases := []struct {
		name, ui, uri string
		ok            bool
	}{
		{"default", "", "", true},
		{"hosted", DeviceUIHosted, "", true},
		{"hosted keeps a saved URI", DeviceUIHosted, "https://ahoy.network/device", true},
		{"custom", DeviceUICustom, "https://ahoy.network/device", true},
		{"custom with a query", DeviceUICustom, "https://ahoy.network/device?lang=es", true},
		{"loopback http", DeviceUICustom, "http://localhost:3000/device", true},
		{"loopback ip", DeviceUICustom, "http://127.0.0.1:3000/device", true},
		{"loopback v6", DeviceUICustom, "http://[::1]:3000/device", true},
		{"custom without URI", DeviceUICustom, "", false},
		{"unknown mode", "iframe", "https://ahoy.network/device", false},
		{"http", DeviceUICustom, "http://ahoy.network/device", false},
		{"credentials", DeviceUICustom, "https://u:p@ahoy.network/device", false},
		{"fragment", DeviceUICustom, "https://ahoy.network/device#a", false},
		{"relative", DeviceUICustom, "/device", false},
		{"javascript", DeviceUICustom, "javascript:alert(1)", false},
		{"data", DeviceUICustom, "data:text/html,x", false},
		{"overlong", DeviceUICustom, "https://ahoy.network/" + strings.Repeat("a", MaxDeviceVerificationURI), false},
		{"bad URI even when hosted", DeviceUIHosted, "http://ahoy.network/device", false},
	}
	for _, c := range cases {
		err := ValidateDeviceSettings(c.ui, c.uri)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil {
			var e *errx.Error
			if !errx.As(err, &e) || e.Type != errx.TypeValidation {
				t.Errorf("%s: not a validation error: %v", c.name, err)
			}
		}
	}
}

func TestDeviceUIClientShape(t *testing.T) {
	grants := []string{GrantDeviceCode, GrantRefreshToken}
	// A device client needs hosted login or its own approval page.
	if err := ValidateClientShape(grants, false, DeviceUIHosted, nil); err == nil {
		t.Error("device grant without any approval page")
	}
	if err := ValidateClientShape(grants, false, "", nil); err == nil {
		t.Error("device grant, default UI, no hosted login")
	}
	if err := ValidateClientShape(grants, true, DeviceUIHosted, nil); err != nil {
		t.Errorf("hosted: %v", err)
	}
	if err := ValidateClientShape(grants, false, DeviceUICustom, nil); err != nil {
		t.Errorf("custom page without hosted login: %v", err)
	}
	if err := ValidateClientShape([]string{GrantAuthorizationCode}, false, DeviceUICustom, nil); err == nil {
		t.Error("code client without redirects")
	}

	base := Registration{Application: identity.NewApplicationID(), Resource: identity.NewResourceID(), Public: true, GrantTypes: grants}
	custom := base
	custom.DeviceUI, custom.DeviceVerificationURI = DeviceUICustom, "https://ahoy.network/device"
	if err := custom.Validate(); err != nil {
		t.Fatalf("custom device-only client: %v", err)
	}
	noURI := custom
	noURI.DeviceVerificationURI = ""
	if err := noURI.Validate(); err == nil {
		t.Error("custom without URI registered")
	}
	if err := base.Validate(); err == nil {
		t.Error("device-only client with no UI registered")
	}
}

func TestDeviceUIUpdate(t *testing.T) {
	custom, hosted, uri, bad := DeviceUICustom, DeviceUIHosted, "https://ahoy.network/device", "http://ahoy.network/device"
	for name, u := range map[string]ClientUpdate{
		"ui":  {DeviceUI: &custom},
		"uri": {DeviceVerificationURI: &uri},
		"off": {DeviceUI: &hosted},
	} {
		if err := u.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (ClientUpdate{DeviceVerificationURI: &bad}).Validate(); err == nil {
		t.Error("http URI accepted")
	}
	wrong := "iframe"
	if err := (ClientUpdate{DeviceUI: &wrong}).Validate(); err == nil {
		t.Error("unknown mode accepted")
	}
}

func TestDeviceVerification(t *testing.T) {
	const issuer = "https://iam.example.com"
	hosted := &Client{}
	uri, complete, err := DeviceVerification(hosted, issuer, "BCDF-GHJK")
	if err != nil || uri != issuer+"/hosted/device" || complete != issuer+"/hosted/device?user_code=BCDF-GHJK" {
		t.Fatalf("hosted: %q %q %v", uri, complete, err)
	}
	custom := &Client{DeviceUI: DeviceUICustom, DeviceVerificationURI: "https://ahoy.network/device"}
	uri, complete, err = DeviceVerification(custom, issuer, "BCDF-GHJK")
	if err != nil || uri != "https://ahoy.network/device" || complete != "https://ahoy.network/device?user_code=BCDF-GHJK" {
		t.Fatalf("custom: %q %q %v", uri, complete, err)
	}
	// Its query is kept; a user_code of its own is replaced, never doubled.
	custom.DeviceVerificationURI = "https://ahoy.network/device?lang=es&user_code=evil"
	_, complete, err = DeviceVerification(custom, issuer, "BCDF-GHJK")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(complete)
	if u.Query().Get("lang") != "es" || len(u.Query()["user_code"]) != 1 || u.Query().Get("user_code") != "BCDF-GHJK" {
		t.Fatalf("complete = %q", complete)
	}
	custom.DeviceVerificationURI = "not a url"
	if _, _, err = DeviceVerification(custom, issuer, "BCDF-GHJK"); err == nil {
		t.Error("an invalid stored URI produced a verification URI")
	}
}

func TestDeviceApprovable(t *testing.T) {
	cases := []struct {
		name   string
		client Client
		want   bool
	}{
		{"hosted device client", Client{HostedLogin: true, GrantTypes: []string{GrantDeviceCode}}, true},
		{"custom device client", Client{DeviceUI: DeviceUICustom, GrantTypes: []string{GrantDeviceCode}}, true},
		{"no device grant", Client{HostedLogin: true, DeviceUI: DeviceUICustom, GrantTypes: []string{GrantAuthorizationCode}}, false},
		{"no approval page", Client{GrantTypes: []string{GrantDeviceCode}}, false},
	}
	for _, c := range cases {
		if got := c.client.DeviceApprovable(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestDeviceRefusalErrors(t *testing.T) {
	var e *errx.Error
	if err := ErrDeviceUIHosted("https://iam.example.com/hosted/device?user_code=X"); !errx.As(err, &e) || e.Code != CodeDeviceUIHosted || e.HTTPStatus != 403 || !e.Public || e.Details["hosted_url"] == nil {
		t.Errorf("hosted refusal: %+v", e)
	}
	// Without a URL there is nothing to expose.
	if err := ErrDeviceUIHosted(""); !errx.As(err, &e) || e.Public || len(e.Details) != 0 {
		t.Errorf("hosted refusal without URL: %+v", e)
	}
	if err := ErrDeviceCodeInvalid(); !errx.As(err, &e) || e.Code != CodeDeviceCodeInvalid || e.HTTPStatus != 404 {
		t.Errorf("invalid code: %+v", e)
	}
	if err := ErrNotDeviceTicket(); !errx.As(err, &e) || e.Code != CodeNotDeviceTicket {
		t.Errorf("not a device ticket: %+v", e)
	}
}
