package oauthhttp

import (
	"io"
	"net/http/httptest"
	"testing"

	"github.com/Abraxas-365/iamkit/internal/iam/oauth"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/gofiber/fiber/v2"
)

// deviceApprovedApp serves deviceApproved for client, counting the hosted
// "device connected" page it falls back to.
func deviceApprovedApp(client *oauth.Client, withPage bool) (*fiber.App, *int) {
	pages := 0
	h := &Handler{}
	if withPage {
		h.deviceDone = func(c *fiber.Ctx, _ identity.EnvironmentID) error {
			pages++
			return c.SendString("<html>device connected</html>")
		}
	}
	app := fiber.New()
	app.Post("/done", func(c *fiber.Ctx) error { return h.deviceApproved(c, client) })
	return app, &pages
}

func TestDeviceApprovedAnswersJSONForACustomClient(t *testing.T) {
	app, pages := deviceApprovedApp(&oauth.Client{DeviceUI: oauth.DeviceUICustom}, true)
	res, err := app.Test(httptest.NewRequest("POST", "/done", nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(body) != `{"status":"device_approved"}` || res.Header.Get("Cache-Control") != "no-store" || *pages != 0 {
		t.Fatalf("%d %q cache %q hosted pages %d", res.StatusCode, body, res.Header.Get("Cache-Control"), *pages)
	}
	if ct := res.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestDeviceApprovedKeepsTheHostedPage(t *testing.T) {
	for _, ui := range []string{"", oauth.DeviceUIHosted} {
		app, pages := deviceApprovedApp(&oauth.Client{DeviceUI: ui}, true)
		res, err := app.Test(httptest.NewRequest("POST", "/done", nil))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 || string(body) != "<html>device connected</html>" || *pages != 1 {
			t.Fatalf("ui %q: %d %q hosted pages %d", ui, res.StatusCode, body, *pages)
		}
	}
	// Without the hosted module a hosted client's approval has no page.
	app, _ := deviceApprovedApp(&oauth.Client{}, false)
	res, err := app.Test(httptest.NewRequest("POST", "/done", nil))
	if err != nil || res.StatusCode != 204 {
		t.Fatalf("no page: %v %v", res, err)
	}
}
