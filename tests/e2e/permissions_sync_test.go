package e2e_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
)

// TestPermissionsSyncWithMachineKey runs docs/examples/permissions/sync.sh the
// way a CI pipeline would, with a machine user's API key for the IAM resource
// instead of a management key: it creates the resource, its descriptions and
// roles, is idempotent, prunes, and is refused outside the key's permissions
// and environment. A management key still works.
func TestPermissionsSyncWithMachineKey(t *testing.T) {
	for _, tool := range []string{"bash", "curl", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on PATH", tool)
		}
	}
	h := newEnv(t)
	url := h.serveIAMKit()
	script, err := filepath.Abs("../../docs/examples/permissions/sync.sh")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := filepath.Abs("../../docs/examples/permissions/permissions.json")
	if err != nil {
		t.Fatal(err)
	}

	// An environment of its own: the harness environment already has a
	// resource with the manifest's prefix.
	project := h.ID("POST", "/management/v1/projects", fiber.Map{"name": "Invoices"})
	env := h.ID("POST", "/management/v1/projects/"+project+"/environments", fiber.Map{"name": "production"})
	base := "/management/v1/environments/" + env
	org := h.ID("POST", base+"/organizations", fiber.Map{"name": "Platform"})
	app := h.ID("POST", base+"/applications", fiber.Map{"name": "ci", "redirect_uris": []string{"https://app.example/callback"}})
	var iam string
	if err := h.DB.Get(&iam, `SELECT id FROM resources WHERE environment_id=$1 AND prefix='iam'`, env); err != nil {
		t.Fatal(err)
	}

	// The CI identity: a machine user holding exactly the four permissions the
	// sync needs on the IAM resource, with a key for that resource.
	h.Must("POST", base+"/application-resources", h.Owner, fiber.Map{"application_id": app, "resource_id": iam}, 201)
	bot := h.ID("POST", base+"/users", fiber.Map{"kind": "machine", "name": "ci-permissions-sync"})
	h.Must("POST", base+"/memberships", h.Owner, fiber.Map{"organization_id": org, "user_id": bot}, 201)
	grant := func(permissions ...string) {
		t.Helper()
		h.Must("PUT", base+"/grants", h.Owner, fiber.Map{"organization_id": org, "user_id": bot, "resource_id": iam, "permissions": permissions}, 200)
	}
	needed := []string{"iam:resources:read", "iam:resources:write", "iam:roles:read", "iam:roles:write"}
	grant(needed...)
	created := h.Must("POST", base+"/users/"+bot+"/api-keys", h.Owner, fiber.Map{"name": "ci", "organization_id": org, "application_id": app, "resource_id": iam, "expires_in": "720h"}, 201).JSON
	ci := created["value"].(string)

	run := func(key, env, manifest string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "IAMKIT_URL="+url, "KEY="+key, "MGMT=", "ENVIRONMENT="+env,
			"MANIFEST="+manifest, "AUDIENCE=https://invoices.example",
			"NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	mustRun := func(key, manifest string, args ...string) string {
		t.Helper()
		out, err := run(key, env, manifest, args...)
		if err != nil {
			t.Fatalf("sync %v: %v\n%s", args, err, out)
		}
		return out
	}
	resource := func() map[string]any {
		t.Helper()
		for _, it := range h.Must("GET", base+"/resources?limit=100", h.Owner, nil, 200).JSON["items"].([]any) {
			if r := it.(map[string]any); r["audience"] == "https://invoices.example" {
				return r
			}
		}
		return nil
	}
	roles := func(res string) map[string][]string {
		t.Helper()
		out := map[string][]string{}
		for _, it := range h.Must("GET", base+"/roles?limit=100", h.Owner, nil, 200).JSON["items"].([]any) {
			if r := it.(map[string]any); r["resource_id"] == res {
				out[r["name"].(string)] = strs(r["permissions"])
			}
		}
		return out
	}

	// A dry run changes nothing.
	if out := mustRun(ci, manifest, "--dry-run"); !strings.Contains(out, "[dry-run] created resource Invoices API") || !strings.Contains(out, "dry run: nothing was changed") {
		t.Fatalf("dry run output:\n%s", out)
	}
	if resource() != nil {
		t.Fatal("dry run created the resource")
	}

	// First sync creates the resource, its texts and the three roles.
	out := mustRun(ci, manifest)
	for _, want := range []string{"created resource Invoices API", "descriptions: +", "created role Invoices admin", "created role Reviewer", "created role Viewer"} {
		if !strings.Contains(out, want) {
			t.Fatalf("first sync lacks %q:\n%s", want, out)
		}
	}
	res := resource()
	if res == nil {
		t.Fatalf("resource not created:\n%s", out)
	}
	id := res["id"].(string)
	catalog := []string{"invoices:invoices:read", "invoices:invoices:write", "invoices:invoices:review", "invoices:reports:read", "invoices:reports:export"}
	if got := strs(res["permissions"]); !sameSet(got, catalog) {
		t.Fatalf("catalog = %v", got)
	}
	if got := roles(id); len(got) != 3 || !sameSet(got["Viewer"], []string{"invoices:invoices:read", "invoices:reports:read"}) {
		t.Fatalf("roles = %v", got)
	}
	texts := h.Must("GET", base+"/resources/"+id+"/permission-descriptions", h.Owner, nil, 200).JSON["items"].([]any)
	if len(texts) != 10 {
		t.Fatalf("descriptions = %d, want 10", len(texts))
	}

	// The changes are the machine user's, in the event log.
	events := h.Must("GET", base+"/events?type=role.*", h.Owner, nil, 200).JSON["items"].([]any)
	if len(events) == 0 {
		t.Fatal("no role events")
	}
	for _, it := range events {
		if actor := it.(map[string]any)["actor"].(map[string]any); actor["kind"] != "machine" || actor["id"] != bot {
			t.Fatalf("role event actor = %v", actor)
		}
	}

	// A second run is a no-op.
	if out := mustRun(ci, manifest); !strings.Contains(out, "catalog: unchanged (5 permissions)") || !strings.Contains(out, "descriptions: unchanged (10 texts)") || strings.Contains(out, "created") || strings.Contains(out, "role ") {
		t.Fatalf("second sync changed something:\n%s", out)
	}

	// Removing a permission keeps it until --prune.
	var m map[string]any
	raw, _ := os.ReadFile(manifest)
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["permissions"] = slices.DeleteFunc(m["permissions"].([]any), func(p any) bool { return p.(map[string]any)["name"] == "invoices:reports:export" })
	for _, r := range m["roles"].([]any) {
		role := r.(map[string]any)
		role["permissions"] = slices.DeleteFunc(role["permissions"].([]any), func(p any) bool { return p == "invoices:reports:export" })
	}
	smaller := filepath.Join(t.TempDir(), "permissions.json")
	raw, _ = json.Marshal(m)
	if err := os.WriteFile(smaller, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := mustRun(ci, smaller); !strings.Contains(out, "kept (not in the manifest; --prune once no deployed code checks them): invoices:reports:export") {
		t.Fatalf("sync without prune:\n%s", out)
	}
	if !slices.Contains(strs(resource()["permissions"]), "invoices:reports:export") || !slices.Contains(roles(id)["Invoices admin"], "invoices:reports:export") {
		t.Fatal("permission removed without --prune")
	}
	if out := mustRun(ci, smaller, "--prune"); !strings.Contains(out, "catalog: -invoices:reports:export") || !strings.Contains(out, "pruned: invoices:reports:export") {
		t.Fatalf("sync with prune:\n%s", out)
	}
	if slices.Contains(strs(resource()["permissions"]), "invoices:reports:export") || slices.Contains(roles(id)["Invoices admin"], "invoices:reports:export") {
		t.Fatal("permission kept after --prune")
	}

	// Least privilege: a read-only key runs the dry run (pull requests), and
	// is refused at the first write, before anything changes.
	grant("iam:resources:read", "iam:roles:read")
	if out := mustRun(ci, manifest, "--dry-run"); !strings.Contains(out, "[dry-run] catalog: +invoices:reports:export") {
		t.Fatalf("read-only dry run:\n%s", out)
	}
	if out, err := run(ci, env, manifest); err == nil || !strings.Contains(out, "403") {
		t.Fatalf("sync without write permissions: err=%v\n%s", err, out)
	}
	if slices.Contains(strs(resource()["permissions"]), "invoices:reports:export") {
		t.Fatal("refused sync changed the catalog")
	}
	grant(needed...)

	// The key cannot reach another environment, even one its operator owns.
	if out, err := run(ci, h.EnvID, manifest, "--dry-run"); err == nil || !strings.Contains(out, "403") {
		t.Fatalf("sync into another environment: err=%v\n%s", err, out)
	}

	// Revoking the key stops the pipeline at once.
	h.Must("DELETE", base+"/users/"+bot+"/api-keys/"+created["id"].(string), h.Owner, nil, 204)
	if out, err := run(ci, env, manifest, "--dry-run"); err == nil || !strings.Contains(out, "401") {
		t.Fatalf("sync with a revoked key: err=%v\n%s", err, out)
	}

	// Other credentials are refused before any request; a management key still works.
	if out, err := run("ik_svc_nope", env, manifest); err == nil || !strings.Contains(out, "KEY must start with") {
		t.Fatalf("service key accepted: err=%v\n%s", err, out)
	}
	if out := mustRun(h.Owner, manifest); !strings.Contains(out, "catalog: +invoices:reports:export") {
		t.Fatalf("sync with a management key:\n%s", out)
	}
}
