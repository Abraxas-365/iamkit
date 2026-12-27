package oauth

import (
	"net/url"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/identity"
)

// Where a user approves a client's device authorizations
// (oauth_clients.device_ui). Hosted, the default, is IAMKit's own
// /hosted/device; custom is the client's page at its
// device_verification_uri, which approves through the identity API
// (POST /identity/v1/device/lookup, then the custom sign-in journey and
// POST /oauth/authorize/complete).
const (
	DeviceUIHosted = "hosted"
	DeviceUICustom = "custom"
)

// MaxDeviceVerificationURI bounds the stored verification URI.
const MaxDeviceVerificationURI = 2048

// Codes of the custom device approval's refusals (pages branch on them).
const (
	CodeDeviceUIHosted    = "DEVICE_UI_HOSTED"
	CodeDeviceCodeInvalid = "DEVICE_CODE_INVALID"
	CodeNotDeviceTicket   = "NOT_A_DEVICE_AUTHORIZATION"
)

const deviceUserCodeParameter = "user_code"

// ValidateDeviceUI accepts hosted and custom.
func ValidateDeviceUI(ui string) error {
	if ui != DeviceUIHosted && ui != DeviceUICustom {
		return errx.Validation("device_ui must be hosted or custom")
	}
	return nil
}

// ValidateDeviceVerificationURI accepts empty or an absolute https URL
// (http only on a loopback host) without credentials or fragment. A query
// is allowed: IAMKit keeps it and adds user_code.
func ValidateDeviceVerificationURI(uri string) error {
	if uri == "" {
		return nil
	}
	if len(uri) > MaxDeviceVerificationURI || identity.ValidateRedirects([]string{uri}) != nil {
		return errx.Validation("device_verification_uri must be an absolute HTTPS URL (http only for localhost, 127.0.0.1 or [::1]) without credentials or fragment")
	}
	return nil
}

// ValidateDeviceSettings checks a client's device_ui with its
// device_verification_uri ("" ui reads as hosted): the custom page needs
// its URI; a hosted client keeps whatever URI was saved (unused).
func ValidateDeviceSettings(ui, uri string) error {
	if ui == "" {
		ui = DeviceUIHosted
	}
	if err := ValidateDeviceUI(ui); err != nil {
		return err
	}
	if err := ValidateDeviceVerificationURI(uri); err != nil {
		return err
	}
	if ui == DeviceUICustom && uri == "" {
		return errx.Validation("device_ui custom requires device_verification_uri")
	}
	return nil
}

// DeviceUIOf is ui, hosted when empty.
func DeviceUIOf(ui string) string {
	if ui == "" {
		return DeviceUIHosted
	}
	return ui
}

// CustomDeviceUI reports whether the client's users approve devices on
// the client's own page.
func (c *Client) CustomDeviceUI() bool { return c.DeviceUI == DeviceUICustom }

// DeviceApprovable reports whether a client may start device
// authorizations: it has the device grant and somewhere to approve them.
func (c *Client) DeviceApprovable() bool {
	return c.Allows(GrantDeviceCode) && (c.HostedLogin || c.CustomDeviceUI())
}

// DeviceVerification are the verification_uri and
// verification_uri_complete (RFC 8628 §3.2) of a device authorization of
// client: IAMKit's hosted page under issuer, or the client's own page
// (its query kept, user_code added).
func DeviceVerification(client *Client, issuer, userCode string) (string, string, error) {
	if !client.CustomDeviceUI() {
		uri := issuer + DeviceVerificationPath
		return uri, uri + "?" + url.Values{deviceUserCodeParameter: {userCode}}.Encode(), nil
	}
	u, err := url.Parse(client.DeviceVerificationURI)
	if err != nil || u.Host == "" {
		return "", "", errx.Internal("the client's device_verification_uri is invalid")
	}
	q := u.Query()
	q.Set(deviceUserCodeParameter, userCode)
	complete := *u
	complete.RawQuery = q.Encode()
	return u.String(), complete.String(), nil
}

// ErrDeviceUIHosted refuses the custom approval API for a client whose
// users approve on the hosted page; hostedURL (when known) is where.
func ErrDeviceUIHosted(hostedURL string) error {
	e := errx.Forbidden("this client approves devices on the hosted page")
	e.Code = CodeDeviceUIHosted
	if hostedURL != "" {
		e.Details = map[string]any{"hosted_url": hostedURL}
		e.Public = true
	}
	return e
}

// ErrDeviceCodeInvalid answers a user code that is unknown, expired or
// already decided (the three look alike on purpose).
func ErrDeviceCodeInvalid() error {
	e := errx.NotFound("device code not found, expired or already used")
	e.Code = CodeDeviceCodeInvalid
	return e
}

// ErrNotDeviceTicket refuses a device step on an authorization that is
// not a device's.
func ErrNotDeviceTicket() error {
	e := errx.Conflict("this authorization is not a device authorization")
	e.Code = CodeNotDeviceTicket
	return e
}
