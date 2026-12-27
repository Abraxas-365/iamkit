import { describe, expect, it } from "vitest";
import { createDeviceApproval, ErrorCodes, IAMKitError } from "./index";

interface Call {
  method: string;
  url: string;
  headers: Headers;
  credentials: RequestCredentials;
  body: unknown;
}

function fake(routes: Record<string, (body: any) => Response>) {
  const calls: Call[] = [];
  const fetcher = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = input instanceof Request ? input : new Request(input, init);
    const text = await request.text();
    const url = new URL(request.url);
    const call = { method: request.method, url: url.pathname + url.search, headers: request.headers, credentials: init?.credentials ?? request.credentials, body: text ? JSON.parse(text) : undefined };
    calls.push(call);
    const route = routes[`${request.method} ${url.pathname}`];
    return route ? route(call.body) : json(404, { error: { code: "NOT_FOUND", message: "no route", type: "not_found", http_status: 404 } });
  };
  return { calls, fetch: fetcher as typeof fetch };
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const device = {
  user_code: "BCDF-GHJK",
  application_name: "Ahoy",
  client: { client_id: "c", name: "Ahoy" },
  scopes: [{ scope: "openid", title: "Sign you in", description: "" }],
  expires_at: "2030-01-01T00:00:00Z",
  expires_in: 600,
};
const lookup = { authorization_ticket: "ik_authorize_x", environment_id: "env", application_id: "app", resource_id: "res", client_id: "c", scopes: ["openid"], device };

describe("DeviceApproval", () => {
  it("looks up a user code with the browser's cookies", async () => {
    const f = fake({ "POST /identity/v1/device/lookup": () => json(200, lookup) });
    const iam = createDeviceApproval({ baseUrl: "https://id.example.com/", fetch: f.fetch });
    const out = await iam.lookup("bcdf-ghjk");
    expect(out.authorization_ticket).toBe("ik_authorize_x");
    expect(out.device.application_name).toBe("Ahoy");
    expect(f.calls[0].body).toEqual({ user_code: "bcdf-ghjk" });
    expect(f.calls[0].credentials).toBe("include");
  });

  it("passes the CAPTCHA answer and keeps the widget it was asked for", async () => {
    const f = fake({ "POST /identity/v1/device/lookup": (b) => json(200, { ...lookup, captcha: { provider: "turnstile", site_key: "k" }, echoed: b }) });
    const iam = createDeviceApproval({ baseUrl: "https://id.example.com", fetch: f.fetch });
    const out = await iam.lookup("BCDF-GHJK", { captchaToken: "tok" });
    expect(f.calls[0].body).toEqual({ user_code: "BCDF-GHJK", captcha_token: "tok" });
    expect(out.captcha?.provider).toBe("turnstile");
  });

  it("surfaces the stable refusal codes", async () => {
    const refuse = (status: number, code: string, details?: object) => json(status, { error: { code, message: "no", type: "x", http_status: status, details } });
    let answer = refuse(404, "DEVICE_CODE_INVALID");
    const f = fake({ "POST /identity/v1/device/lookup": () => answer.clone() });
    const iam = createDeviceApproval({ baseUrl: "https://id.example.com", fetch: f.fetch });
    await expect(iam.lookup("NOPE")).rejects.toMatchObject({ status: 404, code: ErrorCodes.DeviceCodeInvalid });
    answer = refuse(403, "DEVICE_UI_HOSTED", { hosted_url: "https://id.example.com/hosted/device?user_code=X" });
    const error = await iam.lookup("X").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(IAMKitError);
    expect((error as IAMKitError).code).toBe(ErrorCodes.DeviceUIHosted);
    expect((error as IAMKitError).details?.hosted_url).toContain("/hosted/device");
  });

  it("describes the ticket again and refuses one that approves no device", async () => {
    let body: object = { ...lookup };
    const f = fake({ "GET /identity/v1/authorize/ik_authorize_x": () => json(200, body) });
    const iam = createDeviceApproval({ baseUrl: "https://id.example.com", fetch: f.fetch });
    expect((await iam.authorization("ik_authorize_x")).device.user_code).toBe("BCDF-GHJK");
    body = { ...lookup, device: undefined };
    await expect(iam.authorization("ik_authorize_x")).rejects.toBeInstanceOf(IAMKitError);
  });

  it("approves with the user's token and asks for JSON", async () => {
    const f = fake({ "POST /oauth/authorize/complete": () => json(200, { status: "device_approved" }) });
    const iam = createDeviceApproval({ baseUrl: "https://id.example.com", fetch: f.fetch });
    expect(await iam.approve("ik_authorize_x", "at")).toEqual({ status: "device_approved" });
    expect(f.calls[0].headers.get("authorization")).toBe("Bearer at");
    expect(f.calls[0].headers.get("accept")).toBe("application/json");
    expect(f.calls[0].body).toEqual({ authorization_ticket: "ik_authorize_x", approve: true });
  });

  it("does not take a redirect for an approval", async () => {
    const f = fake({ "POST /oauth/authorize/complete": () => json(200, { redirect_to: "https://app.example/cb?code=x" }) });
    const iam = createDeviceApproval({ baseUrl: "https://id.example.com", fetch: f.fetch });
    await expect(iam.approve("ik_authorize_x", "at")).rejects.toBeInstanceOf(IAMKitError);
  });

  it("denies without a token", async () => {
    const f = fake({ "POST /identity/v1/device/deny": () => json(200, { status: "device_denied" }) });
    const iam = createDeviceApproval({ baseUrl: "https://id.example.com", fetch: f.fetch });
    expect(await iam.deny("ik_authorize_x")).toEqual({ status: "device_denied" });
    expect(f.calls[0].headers.get("authorization")).toBeNull();
    expect(f.calls[0].body).toEqual({ authorization_ticket: "ik_authorize_x" });
  });
});
