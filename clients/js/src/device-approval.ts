import { IAMKitError } from "./errors.js";
import { transport, unwrap, type TransportOptions } from "./http.js";
import type { Authorization, CaptchaWidget } from "./signin.js";
import type { IAMKitClient, Schema } from "@iamkit/api";

/** What the device asks, as a custom approval page shows it. The device code never appears. */
export type DeviceInfo = Schema<"DeviceInfo">;

/**
 * What `lookup` answers: the ticket (bound to this browser with a cookie)
 * and the sign-in description of `SignIn.authorization`, with `device`
 * naming the application and the scopes the code asks for. Sign in with
 * `SignIn` (`boundaryOf(lookup, organizationId)`), then `approve`.
 */
export type DeviceLookup = Omit<Schema<"DeviceLookupResult">, "captcha" | "device"> & { device: DeviceInfo; captcha?: CaptchaWidget };

/** What `approve` and `deny` answer. */
export type DeviceDecision = { status: "device_approved" | "device_denied" };

export interface DeviceApprovalOptions extends TransportOptions {
  /** Same as `SignInOptions.fetch`: a custom fetch for tests and server runtimes. */
  fetch?: typeof fetch;
}

/**
 * The custom device approval page of a client with `device_ui: "custom"`
 * (RFC 8628): the page the device's `verification_uri` opens. It takes the
 * user code, signs the user in with the custom sign-in journey (`SignIn`)
 * and approves, or denies ("this wasn't me").
 *
 * Every call runs in one browser: the ticket is bound to it with a cookie,
 * so call from the page itself (CORS with credentials needs the page's
 * origin in the client's `allowed_origins`) or from your backend relaying
 * the cookie.
 */
export class DeviceApproval {
  readonly client: IAMKitClient;
  private readonly baseUrl: string;
  private readonly fetcher: typeof fetch;

  constructor(options: DeviceApprovalOptions) {
    this.client = transport(options);
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.fetcher = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  }

  /**
   * Opens the ticket for the code the user typed (or the page read from
   * `verification_uri_complete`'s `user_code`). Unknown, expired and used
   * codes all throw `DEVICE_CODE_INVALID` (404); a client approved on the
   * hosted page throws `DEVICE_UI_HOSTED` (403) with `details.hosted_url`;
   * an environment with a CAPTCHA throws `CAPTCHA_REQUIRED` until
   * `captchaToken` is passed. Throttled per address (429).
   */
  async lookup(userCode: string, input: { captchaToken?: string } = {}): Promise<DeviceLookup> {
    const { captcha, ...rest } = await unwrap(
      this.client.POST("/identity/v1/device/lookup", { body: { user_code: userCode, ...(input.captchaToken ? { captcha_token: input.captchaToken } : {}) } }),
    );
    return (captcha ? { ...rest, captcha } : rest) as DeviceLookup;
  }

  /** Describes the ticket again (a reload of the page); same answer shape as `SignIn.authorization`, with `device`. */
  async authorization(ticket: string): Promise<Authorization & { device: DeviceInfo }> {
    const { captcha, ...rest } = await unwrap(this.client.GET("/identity/v1/authorize/{ticket}", { params: { path: { ticket } } }));
    if (!rest.device) {
      throw new IAMKitError(502, "ERROR", "the ticket does not approve a device");
    }
    return (captcha ? { ...rest, captcha } : rest) as Authorization & { device: DeviceInfo };
  }

  /**
   * Approves the device with the signed-in user's access token (the one
   * `SignIn` returns). The device collects its tokens at the token endpoint
   * on its next poll. Fails when the ticket is spent or expired, the token
   * is not a sign-in of the client's application (403), or the browser
   * binding is missing (401).
   */
  async approve(ticket: string, accessToken: string): Promise<DeviceDecision> {
    const out = await unwrap(
      this.client.POST("/oauth/authorize/complete", {
        body: { authorization_ticket: ticket, approve: true },
        headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
      }),
    );
    if (!out || !("status" in out) || out.status !== "device_approved") {
      throw new IAMKitError(502, "ERROR", "the approval did not approve a device");
    }
    return { status: "device_approved" };
  }

  /** "This wasn't me": the device's next poll gets `access_denied` and the ticket is spent. No sign-in needed. */
  async deny(ticket: string): Promise<DeviceDecision> {
    await unwrap(this.client.POST("/identity/v1/device/deny", { body: { authorization_ticket: ticket } }));
    return { status: "device_denied" };
  }
}

/** Creates the custom device approval flow for an IAMKit deployment. */
export function createDeviceApproval(options: DeviceApprovalOptions): DeviceApproval {
  return new DeviceApproval(options);
}
