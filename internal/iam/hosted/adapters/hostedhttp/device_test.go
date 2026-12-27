package hostedhttp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/hosted"
	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/gofiber/fiber/v2"
)

// deviceFlow records what the handlers hand to the flow.
type deviceFlow struct {
	hosted.Flow
	lookup  hosted.DeviceLookup
	denied  hosted.Request
	err     error
	binding string
}

func (f *deviceFlow) DeviceLookup(_ context.Context, l hosted.DeviceLookup) (hosted.DeviceLookupResult, string, error) {
	f.lookup = l
	if f.err != nil {
		return hosted.DeviceLookupResult{}, "", f.err
	}
	out := hosted.DeviceLookupResult{Ticket: "ik_authorize_t"}
	out.Device = &hosted.DeviceInfo{Application: "Ahoy", UserCode: "BCDF-GHJK", ExpiresAt: time.Now().Add(time.Minute)}
	return out, f.binding, nil
}

func (f *deviceFlow) DeviceDeny(_ context.Context, r hosted.Request) error {
	f.denied = r
	return f.err
}

func deviceApp(flow hosted.Flow) *fiber.App {
	h := New(flow, nil, nil, nil, nil, nil)
	app := fiber.New(fiber.Config{ErrorHandler: func(c *fiber.Ctx, err error) error {
		var e *errx.Error
		if errx.As(err, &e) {
			body := fiber.Map{"code": e.Code}
			if e.Public && len(e.Details) > 0 {
				body["details"] = e.Details
			}
			return c.Status(e.HTTPStatus).JSON(body)
		}
		return c.SendStatus(500)
	}})
	app.Post("/device/lookup", h.DeviceLookup)
	app.Post("/device/deny", h.DeviceDeny)
	return app
}

func post(t *testing.T, app *fiber.App, path, body, cookie string) (*http.Response, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		req.Header.Set("Cookie", authorizationCookie+"="+cookie)
	}
	res, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return res, out
}

func TestDeviceLookupSetsTheBindingCookie(t *testing.T) {
	flow := &deviceFlow{binding: "ik_browser_b"}
	res, out := post(t, deviceApp(flow), "/device/lookup", `{"user_code":"bcdf-ghjk","captcha_token":"solved"}`, "")
	if res.StatusCode != 200 || out["authorization_ticket"] != "ik_authorize_t" {
		t.Fatalf("%d %v", res.StatusCode, out)
	}
	if flow.lookup.UserCode != "bcdf-ghjk" || flow.lookup.CaptchaToken != "solved" {
		t.Fatalf("lookup = %+v", flow.lookup)
	}
	device, _ := out["device"].(map[string]any)
	if device["application_name"] != "Ahoy" {
		t.Fatalf("device = %v", out["device"])
	}
	if _, leaked := out["device_code"]; leaked {
		t.Fatal("the device_code is in the answer")
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", res.Header.Get("Cache-Control"))
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == authorizationCookie {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value != "ik_browser_b" || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.MaxAge <= 0 {
		t.Fatalf("cookie = %+v", cookie)
	}
}

func TestDeviceLookupRefusals(t *testing.T) {
	for name, body := range map[string]string{"no code": `{}`, "empty code": `{"user_code":""}`, "not json": `nope`} {
		flow := &deviceFlow{}
		if res, _ := post(t, deviceApp(flow), "/device/lookup", body, ""); res.StatusCode != 400 || flow.lookup.UserCode != "" {
			t.Fatalf("%s: %d (lookup %+v)", name, res.StatusCode, flow.lookup)
		}
	}
	res, out := post(t, deviceApp(&deviceFlow{err: oauth.ErrDeviceCodeInvalid()}), "/device/lookup", `{"user_code":"BCDF-GHJK"}`, "")
	if res.StatusCode != 404 || out["code"] != oauth.CodeDeviceCodeInvalid || len(res.Cookies()) != 0 {
		t.Fatalf("%d %v cookies %v", res.StatusCode, out, res.Cookies())
	}
	res, out = post(t, deviceApp(&deviceFlow{err: oauth.ErrDeviceUIHosted("https://iam.example.com/hosted/device?user_code=BCDF-GHJK")}), "/device/lookup", `{"user_code":"BCDF-GHJK"}`, "")
	details, _ := out["details"].(map[string]any)
	if res.StatusCode != 403 || out["code"] != oauth.CodeDeviceUIHosted || details["hosted_url"] != "https://iam.example.com/hosted/device?user_code=BCDF-GHJK" {
		t.Fatalf("%d %v", res.StatusCode, out)
	}
}

func TestDeviceDenyUsesTheBindingCookie(t *testing.T) {
	flow := &deviceFlow{}
	res, out := post(t, deviceApp(flow), "/device/deny", `{"authorization_ticket":"ik_authorize_t"}`, "ik_browser_b")
	if res.StatusCode != 200 || out["status"] != "device_denied" {
		t.Fatalf("%d %v", res.StatusCode, out)
	}
	if flow.denied.Ticket != "ik_authorize_t" || flow.denied.Binding != "ik_browser_b" {
		t.Fatalf("denied = %+v", flow.denied)
	}
	cleared := false
	for _, c := range res.Cookies() {
		cleared = cleared || (c.Name == authorizationCookie && c.MaxAge < 0)
	}
	if !cleared {
		t.Fatalf("the binding cookie is kept: %v", res.Cookies())
	}

	// Without the cookie the flow gets an empty binding (and refuses it).
	flow = &deviceFlow{err: errx.Unauthorized("invalid ticket")}
	if res, _ = post(t, deviceApp(flow), "/device/deny", `{"authorization_ticket":"ik_authorize_t"}`, ""); res.StatusCode != 401 || flow.denied.Binding != "" {
		t.Fatalf("%d, binding %q", res.StatusCode, flow.denied.Binding)
	}
	if res, _ = post(t, deviceApp(&deviceFlow{}), "/device/deny", `{}`, "ik_browser_b"); res.StatusCode != 400 {
		t.Fatalf("no ticket: %d", res.StatusCode)
	}
}
