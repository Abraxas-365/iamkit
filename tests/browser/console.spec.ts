// The operator console in headless Chromium against the real API: CRUD,
// extensibility (actions, webhooks, sign-in texts), features, limits,
// console languages and the org-admin portal.
import { expect, test, type Page } from "@playwright/test";
import { authorize, environmentURL, fixture, signedIn } from "./fixture.js";

const f = fixture();

/** ready waits until the page has loaded its data. */
async function ready(page: Page) {
  await expect(page.getByRole("status").filter({ hasText: /Loading/ })).toHaveCount(0);
}

async function dialog(page: Page, title: string) {
  const d = page.getByRole("dialog", { name: title });
  await expect(d).toBeVisible();
  return d;
}

test.describe.configure({ mode: "serial" });

test("projects, environments and the workspace overview", async ({ page }) => {
  await page.goto(`${f.issuer}/`);
  await expect(page.getByRole("heading", { name: "Workspace overview" })).toBeVisible();
  await page.goto(`${f.issuer}/projects`);
  await page.getByRole("button", { name: "Create project" }).click();
  const d = await dialog(page, "Create project");
  await d.getByLabel("Name", { exact: true }).fill("Browser project");
  await d.locator("button[type=submit]").click();
  await expect(page.locator("#content").getByText("Browser project").first()).toBeVisible();
  await expect(page.locator("#content").getByText("Seeded").first()).toBeVisible();
});

test("users: create, open, edit, history", async ({ page }) => {
  await page.goto(environmentURL(f, "users"));
  await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();
  await expect(page.locator("#content").getByText(f.alice.email)).toBeVisible();
  await page.getByRole("button", { name: "Create user" }).click();
  const d = await dialog(page, "Create user");
  await d.getByLabel("Name", { exact: true }).fill("Console Created");
  await d.getByLabel("Email").fill("console-created@browser.example");
  await d.getByLabel(/Initial password/).fill("Console-created-2026!");
  await d.locator("button[type=submit]").click();
  // Creating a user opens its page.
  await expect(page).toHaveURL(/\/users\/[0-9a-f-]{36}$/);
  await expect(page.locator("#content").getByText("console-created@browser.example").first()).toBeVisible();
  await page.getByRole("button", { name: "Edit" }).first().click();
  const edit = await dialog(page, "Edit user");
  await edit.getByLabel("Name", { exact: true }).fill("Console Renamed");
  await edit.locator("button[type=submit]").click();
  await expect(page.locator("#content").getByText("Console Renamed").first()).toBeVisible();
  // The change history shows the diff (record_changes trigger).
  const history = page.locator("section").filter({ has: page.getByRole("heading", { name: "History", exact: true }) });
  await expect(history.getByText("Console Created").first()).toBeVisible();
  await expect(history.getByText("Console Renamed").first()).toBeVisible();
});

test("user schema: every attribute type of the form is accepted", async ({ page }) => {
  await page.goto(environmentURL(f, "user-schema"));
  await ready(page);
  const kinds = ["Text", "One of a list", "Email address", "Link (https)", "Date", "Whole number", "Decimal number", "Yes or no", "List of texts"];
  for (const [i, kind] of kinds.entries()) {
    await page.getByRole("button", { name: "Add attribute" }).click();
    const d = await dialog(page, "Add attribute");
    await d.getByLabel("Name", { exact: true }).fill(`attribute_${i}`);
    await d.getByLabel("Type", { exact: true }).selectOption({ label: kind });
    if (kind === "Text") await d.getByLabel(/Maximum length/).fill("40");
    if (kind === "One of a list") {
      await d.getByLabel("Allowed values").fill("sales,support");
      await d.getByLabel(/Token claim/).fill("team");
      await d.getByRole("radio", { name: /The user edits it/ }).check();
      await expect(d.getByText(/Never use it to decide permissions/)).toBeVisible();
    }
    await d.locator("button[type=submit]").click();
    await expect(d).toBeHidden();
    await expect(page.locator("#content").getByRole("button", { name: `Edit attribute_${i}` })).toBeVisible();
  }
  // A reserved claim is the server's refusal, shown in the dialog.
  await page.getByRole("button", { name: "Edit attribute_0" }).click();
  const edit = await dialog(page, "Edit attribute_0");
  await expect(edit.getByLabel(/Maximum length/)).toHaveValue("40");
  await edit.getByLabel(/Token claim/).fill("email");
  await edit.locator("button[type=submit]").click();
  await expect(edit.getByRole("alert")).toContainText("unreserved claim name");
  await edit.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Delete attribute_0" }).click();
  await (await dialog(page, "Delete attribute_0?")).getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("button", { name: "Edit attribute_0" })).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("button", { name: "Edit attribute_8" })).toBeVisible();
  // The other journeys expect an environment without a schema.
  await page.getByRole("button", { name: "Delete schema" }).click();
  await (await dialog(page, "Delete the user schema?")).getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText("No user schema")).toBeVisible();
});

test("organizations, applications and resources list the seeded data", async ({ page }) => {
  for (const [path, heading, text] of [["organizations", "Organizations", "Acme"], ["applications", "Applications", "Shop"], ["resources", "Resources & scopes", "Shop API"]]) {
    await page.goto(environmentURL(f, path));
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
    await expect(page.locator("#content").getByText(text, { exact: true }).first()).toBeVisible();
  }
  await page.goto(environmentURL(f, "organizations"));
  await page.getByRole("button", { name: "Create organization" }).click();
  const d = await dialog(page, "Create organization");
  await d.getByLabel("Name", { exact: true }).fill("Console Org");
  await d.locator("button[type=submit]").click();
  await expect(page).toHaveURL(/\/organizations\/[0-9a-f-]{36}/);
  await expect(page.locator("#content").getByText("Console Org").first()).toBeVisible();
});

test("oauth clients list the hosted client", async ({ page }) => {
  await page.goto(environmentURL(f, "oauth-clients"));
  await expect(page.locator("#content").getByText("Hosted page").first()).toBeVisible();
});

test("features: an environment override is saved and reset", async ({ page }) => {
  await page.goto(environmentURL(f, "features"));
  await expect(page.getByRole("heading", { name: "Features (beta)" })).toBeVisible();
  await ready(page);
  const flag = page.getByRole("switch", { name: "beta_languages" });
  await expect(flag).toBeChecked();
  await flag.click();
  await expect(page.getByText("beta_languages turned off")).toBeVisible();
  await expect(flag).not.toBeChecked();
  await page.reload();
  await ready(page);
  await expect(page.getByRole("switch", { name: "beta_languages" })).not.toBeChecked();
  await page.getByRole("button", { name: /Use the default/ }).first().click();
  await expect(page.getByText("beta_languages reset")).toBeVisible();
  await expect(page.getByRole("switch", { name: "beta_languages" })).toBeChecked();
  // Deployment-scoped flags are read-only here.
  await expect(page.getByText("saml_idp")).toBeVisible();
  await expect(page.getByRole("switch", { name: "saml_idp" })).toHaveCount(0);
});

test("sign-in methods: the save bar never covers a switch", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 760 });
  await page.goto(environmentURL(f, "sign-in-policy"));
  await expect(page.getByRole("heading", { name: "Sign-in methods", level: 1 })).toBeVisible();
  await ready(page);
  const terms = page.getByRole("switch", { name: "Require accepting the terms" });
  const was = await terms.isChecked();
  await page.getByRole("switch", { name: "Passkeys", exact: true }).click();
  const bar = page.getByText("Unsaved changes");
  await expect(bar).toBeVisible();
  const barTop = (await page.locator("[data-save-bar]").boundingBox())!.y;
  // Every switch, reached by keyboard focus, sits above the bar.
  for (const s of await page.getByRole("switch").all()) {
    await page.evaluate(() => window.scrollTo(0, 0));
    await s.focus();
    const box = (await s.boundingBox())!;
    expect(box.y + box.height, await s.getAttribute("aria-describedby") ?? "switch").toBeLessThanOrEqual(barTop);
  }
  // A click lands on the switch, not on Save.
  await terms.click();
  await expect(terms).toBeChecked({ checked: !was });
  await page.getByRole("button", { name: "Discard changes" }).click();
  await expect(bar).toHaveCount(0);
});

test("usage and limits: a users cap is enforced, then lifted", async ({ page, request }) => {
  await page.goto(environmentURL(f, "usage"));
  await expect(page.getByRole("heading", { name: "Usage and limits" })).toBeVisible();
  await ready(page);
  await page.getByRole("spinbutton", { name: "Users", exact: true }).fill("1");
  await page.getByRole("button", { name: "Save limits" }).click();
  await expect(page.getByText("Limits saved")).toBeVisible();

  await page.goto(environmentURL(f, "users"));
  await page.getByRole("button", { name: "Create user" }).click();
  const d = await dialog(page, "Create user");
  await d.getByLabel("Name", { exact: true }).fill("Over Quota");
  await d.getByLabel("Email").fill("over-quota@browser.example");
  await d.locator("button[type=submit]").click();
  await expect(d.getByRole("alert")).toContainText("limit");
  await d.getByRole("button", { name: "Cancel" }).click();

  await page.goto(environmentURL(f, "usage"));
  await ready(page);
  await page.getByRole("spinbutton", { name: "Users", exact: true }).fill("");
  await page.getByRole("button", { name: "Save limits" }).click();
  await expect(page.getByText("Limits saved")).toBeVisible();
  void request;
});

test("sign-in texts: a client's wording shows on the hosted page", async ({ page, browser }) => {
  await page.goto(environmentURL(f, "hosted-login/texts"));
  await expect(page.getByRole("heading", { name: "Sign-in texts" })).toBeVisible();
  await page.getByLabel("Filter texts").fill("hosted.title.sign_in");
  await page.getByLabel("hosted.title.sign_in", { exact: true }).fill("Welcome to the Shop");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Sign-in texts saved")).toBeVisible();

  const end = await browser.newContext({ ignoreHTTPSErrors: true });
  const hosted = await end.newPage();
  await authorize(hosted, f);
  await expect(hosted.getByRole("heading", { name: "Welcome to the Shop" })).toBeVisible();

  await page.getByRole("button", { name: "Remove these texts" }).click();
  await (await dialog(page, "Remove these texts?")).getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("Sign-in texts removed")).toBeVisible();
  await hosted.reload();
  await expect(hosted.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
  await end.close();
});

test("actions: a pre-sign-in target denies a user on the hosted page", async ({ page, browser }) => {
  await page.goto(environmentURL(f, "actions"));
  await page.getByRole("button", { name: "Add target" }).first().click();
  const d = await dialog(page, "Add target");
  await d.getByLabel("Name", { exact: true }).fill("Risk check");
  await d.getByLabel("Endpoint URL").fill(`${f.receiver}/action`);
  await d.locator("button[type=submit]").click();
  const secret = await dialog(page, "Signing secret");
  await expect(secret.locator("code")).toContainText("whsec_");
  await secret.getByRole("button", { name: "I have saved the secret" }).click();
  await expect(page.locator("#content").getByText("Risk check").first()).toBeVisible();

  await page.getByRole("button", { name: "Edit function:pre_sign_in" }).click();
  const bind = await dialog(page, "Pre sign in");
  await bind.getByLabel(/Risk check/).check();
  await bind.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved")).toBeVisible();

  const end = await browser.newContext({ ignoreHTTPSErrors: true });
  const hosted = await end.newPage();
  await authorize(hosted, f);
  await hosted.getByLabel("Email or username").fill(f.blocked.email);
  await hosted.getByRole("button", { name: "Continue" }).click();
  await hosted.getByLabel("Password").fill(f.password);
  await hosted.getByRole("button", { name: "Sign in" }).click();
  await expect(hosted.getByRole("alert")).toContainText("Blocked by the browser-test action.");

  // Others still sign in; the target saw both calls.
  await authorize(hosted, f);
  await hosted.getByLabel("Email or username").fill(f.alice.email);
  await hosted.getByRole("button", { name: "Continue" }).click();
  await hosted.getByLabel("Password").fill(f.password);
  await hosted.getByRole("button", { name: "Sign in" }).click();
  await signedIn(hosted);
  await end.close();
  const calls = (await (await fetch(`${f.receiver}/calls`)).json()) as { user?: { email?: string } }[];
  expect(calls.map((c) => c.user?.email)).toEqual(expect.arrayContaining([f.blocked.email, f.alice.email]));

  // Unbind so later journeys are unaffected.
  await page.getByRole("button", { name: "Edit function:pre_sign_in" }).click();
  const unbind = await dialog(page, "Pre sign in");
  await unbind.getByLabel(/Risk check/).uncheck();
  await unbind.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved").first()).toBeVisible();
});

test("webhooks: a test event is delivered and signed", async ({ page }) => {
  await page.goto(environmentURL(f, "webhooks"));
  await page.getByRole("button", { name: "Add webhook" }).first().click();
  const d = await dialog(page, "Add webhook");
  await d.getByLabel("Name", { exact: true }).fill("Audit sink");
  await d.getByLabel("Endpoint URL").fill(`${f.receiver}/hook`);
  await d.locator("button[type=submit]").click();
  const secret = await dialog(page, "Signing secret");
  await secret.getByRole("button", { name: "I have saved the secret" }).click();
  await page.locator("#content").getByText("Audit sink").first().click();
  await expect(page.getByRole("heading", { name: "Audit sink" })).toBeVisible();
  await page.getByRole("button", { name: "Send test event" }).click();
  await expect(page.getByText(/Test event delivered \(HTTP 204\)/)).toBeVisible();
  const hooks = (await (await fetch(`${f.receiver}/hooks`)).json()) as { headers: Record<string, string> }[];
  expect(hooks.length).toBeGreaterThan(0);
  expect(hooks.at(-1)!.headers["webhook-signature"]).toMatch(/^v1,/);
});

test("fields pick entities by name, never by ID", async ({ page }) => {
  // The header names the project and the environment.
  await page.goto(environmentURL(f, "sessions"));
  await expect(page.getByLabel("Project", { exact: true })).toHaveValue("Seeded");
  // A filter searches on the server; the value shown is the name, and the link keeps the ID.
  const organization = page.getByLabel("Filter by organization");
  await organization.click();
  await organization.pressSequentially("acm");
  await page.getByRole("option", { name: /Acme/ }).click();
  await expect(page).toHaveURL(new RegExp(`organization_id=${f.acme}`));
  await expect(organization).toHaveValue(/Acme/);
  // Opened from that link, the name is resolved again.
  await page.reload();
  await expect(organization).toHaveValue(/Acme/);
  await page.getByRole("button", { name: /Clear selection: Acme/ }).click();
  await expect(page).not.toHaveURL(/organization_id/);

  await page.goto(environmentURL(f, "security?tab=attempts"));
  const user = page.getByLabel("Filter by user");
  await user.click();
  await user.pressSequentially(f.alice.email);
  const attempts = page.waitForRequest((r) => r.url().includes("sign-in-attempts") && r.url().includes(`user_id=${f.alice.id}`));
  await page.getByRole("option", { name: new RegExp(f.alice.email) }).click();
  await attempts;

  // The dropdown works inside a dialog: keyboard only, and Escape closes just the list.
  await page.goto(environmentURL(f, "role-assignments"));
  await page.getByRole("button", { name: "Assign role" }).click();
  const d = await dialog(page, "Assign a role");
  const org = d.getByRole("combobox", { name: "Organization" });
  await org.click();
  await expect(page.getByRole("listbox")).toBeVisible();
  await page.screenshot({ path: "test-results/search-select-dialog.png" });
  await page.keyboard.press("Escape");
  await expect(page.getByRole("listbox")).toHaveCount(0);
  await expect(d).toBeVisible();
  await org.pressSequentially("Acme");
  await expect(page.getByRole("option")).toHaveCount(1);
  await page.keyboard.press("Enter");
  await expect(org).toHaveValue(/Acme/);

  // Audit log filters and the webhook replay ask for names and a date.
  await page.goto(environmentURL(f, "audit-logs"));
  await page.getByLabel("Actor", { exact: true }).click();
  await expect(page.getByText("No matches found")).toBeVisible();
  await page.screenshot({ path: "test-results/search-select-audit.png" });
  await page.goto(environmentURL(f, "webhooks"));
  await page.locator("#content").getByText("Audit sink").first().click();
  await page.getByRole("button", { name: /Replay events/ }).click();
  const replay = await dialog(page, "Replay events");
  await replay.getByLabel("Events since").fill("2026-01-01T00:00");
  await replay.locator("button[type=submit]").click();
  await expect(page.getByText(/events queued/)).toBeVisible();
});

test("console language: Spanish is saved and follows the operator", async ({ page }) => {
  await page.goto(`${f.issuer}/`);
  await expect(page.getByRole("heading", { name: "Workspace overview" })).toBeVisible();
  await page.getByLabel("Console language").selectOption("es");
  await expect(page.getByRole("heading", { name: "Resumen del espacio de trabajo" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "es");
  // A fresh browser of the same operator gets it from the server.
  await page.evaluate(() => { localStorage.clear(); sessionStorage.clear(); });
  await page.reload();
  await expect(page.getByRole("heading", { name: "Resumen del espacio de trabajo" })).toBeVisible();
  await page.getByLabel("Idioma de la consola").selectOption("en");
  await expect(page.getByRole("heading", { name: "Workspace overview" })).toBeVisible();
});

test("org-admin portal: turned on, an organization owner manages members", async ({ page, browser }) => {
  await page.goto(environmentURL(f, "hosted-login"));
  await page.getByRole("button", { name: "Turn on" }).click();
  await expect(page.getByText("Organization admin portal turned on")).toBeVisible();
  const link = (await page.locator("code", { hasText: "/org-admin/" }).textContent())!.trim();
  expect(link).toContain(`/org-admin/${f.environment}`);

  const end = await browser.newContext({ ignoreHTTPSErrors: true });
  const portal = await end.newPage();
  await portal.goto(`${link}?organization_id=${f.acme}`);
  await expect(portal.getByRole("heading", { name: "Organization administration" })).toBeVisible();
  await portal.getByRole("button", { name: "Sign in" }).click();
  await portal.getByLabel("Email or username").fill(f.admin.email);
  await portal.getByRole("button", { name: "Continue" }).click();
  await portal.getByLabel("Password").fill(f.password);
  await portal.getByRole("button", { name: "Sign in" }).click();
  await expect(portal).toHaveURL(new RegExp(`/org-admin/${f.environment}`));
  await portal.getByRole("link", { name: "Members" }).click();
  await expect(portal.getByRole("heading", { name: "Members" })).toBeVisible();
  await expect(portal.getByText(f.alice.email).first()).toBeVisible();
  await expect(portal.getByText(f.mfa.email)).toHaveCount(0);
  await portal.getByRole("button", { name: "Sign out" }).click();
  await end.close();

  await page.getByRole("button", { name: "Turn off" }).click();
  await (await dialog(page, "Turn off the organization admin portal?")).getByRole("button", { name: "Turn off" }).click();
  await expect(page.getByText("Organization admin portal turned off")).toBeVisible();
});

test("sign out of the console", async ({ page }) => {
  await page.goto(`${f.issuer}/`);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to IAMKit" })).toBeVisible();
});
