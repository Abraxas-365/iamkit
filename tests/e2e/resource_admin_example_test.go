package e2e_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
)

// TestResourceAdminExample runs docs/examples/go-api/resource-admin against a
// live server with a machine key holding only iam:roles:*. The administrator
// of one resource gives and takes its roles without any iam:* permission, and
// is refused for wider roles, other resources, themselves and other
// organizations' members.
func TestResourceAdminExample(t *testing.T) {
	e := newEnv(t)
	url := e.serveIAMKit()
	iam := e.IAMResource()

	e.Must("PUT", e.Base+"/resources/"+e.Res, e.Owner, fiber.Map{"name": "Billing", "permissions": []string{"invoices:read", "invoices:write", "invoices:members:write"}}, 204)
	role := func(name, resource string, permissions ...string) string {
		return e.ID("POST", e.Base+"/roles", fiber.Map{"name": name, "resource_id": resource, "permissions": permissions})
	}
	viewer := role("Viewer", e.Res, "invoices:read")
	editor := role("Editor", e.Res, "invoices:read", "invoices:write")
	admin := role("Admin", e.Res, "invoices:read", "invoices:members:write")
	payroll := e.ID("POST", e.Base+"/resources", fiber.Map{"name": "Payroll", "prefix": "payroll", "audience": "https://payroll.example", "permissions": []string{"payroll:read"}})
	payrollViewer := role("Payroll viewer", payroll, "payroll:read")
	var owner string
	if err := e.DB.Get(&owner, `SELECT id FROM roles WHERE resource_id=$1 AND system_role='org_owner'`, iam); err != nil {
		t.Fatal(err)
	}

	bob := e.User("Bob", "bob@example.com")
	e.Join(e.Org, bob)
	globex := e.ID("POST", e.Base+"/organizations", fiber.Map{"name": "Globex"})
	carol := e.User("Carol", "carol@example.com")
	e.Join(globex, carol)
	e.Must("POST", e.Base+"/role-assignments", e.Owner, fiber.Map{"organization_id": e.Org, "user_id": e.Alice, "role_id": admin}, 204)

	// The service's identity lives in an organization of its own, so its key
	// has to reach the caller's organization.
	platform := e.ID("POST", e.Base+"/organizations", fiber.Map{"name": "Platform"})
	e.Must("POST", e.Base+"/application-resources", e.Owner, fiber.Map{"application_id": e.Client, "resource_id": iam}, 201)
	bot := e.ID("POST", e.Base+"/users", fiber.Map{"kind": "machine", "name": "invoices-access"})
	e.Join(platform, bot)
	e.Grant(platform, bot, iam, "iam:roles:read", "iam:roles:write")
	key := e.Must("POST", e.Base+"/users/"+bot+"/api-keys", e.Owner, fiber.Map{"name": "backend", "organization_id": platform, "application_id": e.Client, "resource_id": iam, "expires_in": "720h"}, 201).JSON

	base := e.startResourceAdmin(url, key["value"].(string))
	call := func(method, path, token string, want int) string {
		t.Helper()
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, res.StatusCode, body, want)
		}
		return string(body)
	}
	assigned := func(user, role string) bool {
		t.Helper()
		var n int
		if err := e.DB.Get(&n, `SELECT count(*) FROM role_assignments WHERE organization_id=$1 AND user_id=$2 AND role_id=$3`, e.Org, user, role); err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	path := func(user, role string) string { return "/members/" + user + "/roles/" + role }

	alice := e.Login(e.AliceEmail)
	list := call("GET", "/roles", alice, 200)
	for id, want := range map[string]bool{viewer: true, admin: true, editor: false, payrollViewer: false, owner: false} {
		if strings.Contains(list, id) != want {
			t.Fatalf("role %s listed = %v, want %v: %s", id, !want, want, list)
		}
	}

	// Refused, and nothing is written.
	call("PUT", path(bob, editor), alice, 403)
	call("PUT", path(bob, payrollViewer), alice, 403)
	call("PUT", path(bob, owner), alice, 403)
	call("PUT", path(e.Alice, viewer), alice, 403)
	if body := call("PUT", path(carol, viewer), alice, 409); strings.Contains(body, "iam:") {
		t.Fatalf("leaks an internal error: %s", body)
	}
	var stray int
	if err := e.DB.Get(&stray, `SELECT count(*) FROM role_assignments WHERE user_id IN ($1,$2)`, bob, carol); err != nil || stray != 0 {
		t.Fatalf("stray assignments = %d, %v", stray, err)
	}

	// Assigned: Bob can sign in for the resource, but not administer it.
	call("PUT", path(bob, viewer), alice, 204)
	if !assigned(bob, viewer) {
		t.Fatal("the role was not assigned")
	}
	bobToken := e.Login("bob@example.com")
	call("GET", "/roles", bobToken, 403)
	call("PUT", path(bob, admin), bobToken, 403)

	// Removed: the role goes, the membership stays.
	call("DELETE", path(bob, viewer), alice, 204)
	if assigned(bob, viewer) || !contains(e.Members(e.Org), bob) {
		t.Fatal("removing the role must keep the membership")
	}
	call("GET", "/roles", bobToken, 401)

	// An administrator who loses the role stops at once.
	e.Must("DELETE", e.Base+"/role-assignments/"+admin+"/"+e.Org+"/"+e.Alice, e.Owner, nil, 204)
	call("GET", "/roles", alice, 401)
}

// startResourceAdmin builds and runs the example, returning its base URL.
func (e *Env) startResourceAdmin(iamkit, key string) string {
	t := e.t
	t.Helper()
	dir, err := filepath.Abs("../../docs/examples/go-api")
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), "resource-admin")
	build := exec.Command("go", "build", "-o", binary, "./resource-admin")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the example: %v\n%s", err, out)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	logs := &syncBuffer{}
	ctx, stop := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = append(os.Environ(),
		"IAMKIT_URL="+iamkit, "JWT_ISSUER="+testIssuer, "AUDIENCE="+e.Audience,
		"ENVIRONMENT_ID="+e.EnvID, "APPLICATION_ID="+e.Client, "RESOURCE_ID="+e.Res,
		"IAMKIT_ROLES_KEY="+key, "ADDR="+addr,
	)
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		stop()
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		stop()
		<-exited
		if t.Failed() {
			t.Logf("example output:\n%s", logs)
		}
	})
	for ready := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if res, err := http.Get("http://" + addr + "/roles"); err == nil {
			res.Body.Close()
			return "http://" + addr
		}
		select {
		case <-exited:
			t.Fatal("the example exited")
		default:
		}
		if time.Now().After(ready) {
			t.Fatal("the example did not start")
		}
	}
}
