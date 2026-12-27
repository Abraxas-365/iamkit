# Custom sign-in UI

Build your application's own sign-in pages instead of IAMKit's
[hosted pages](hosted-login.md). The custom pages run the same journeys:
identifier, password or emailed code, passkey, social and organization
single sign-on, LDAP, second factor and enrollment, expired password, reset,
sign-up and invitations. Your application stays an ordinary OIDC client
(authorization code + S256 PKCE). IAMKit still issues the code, so any OIDC
library works on your side.

Packages (in `clients/`):

| Package | What it is |
| --- | --- |
| `@iamkit/api` | Typed client generated from the [OpenAPI document](../../reference/api/openapi.md) |
| `@iamkit/js` | Browser sign-in SDK: `createSignIn` with authorize, login, codes, MFA, passkeys, federation, sign-up, invitations and complete; PKCE and WebAuthn helpers; `IAMKitError` with stable `code`s |
| `@iamkit/react` | Headless `SignInFlow` state machine, the `useSignIn`/`useInvitation` hooks, and the unstyled `<SignInForm>`/`<AcceptInvitation>` components |

A complete Next.js application with Playwright parity journeys lives in
[`examples/nextjs-login`](../../../examples/nextjs-login/README.md).

## How it works

```text
App → browser: /sign-in?client_id=…&redirect_uri=…&state=…&nonce=…&code_challenge=…
Browser → IAMKit GET /oauth/authorize (credentials: include, Accept: application/json)
IAMKit → browser: {authorization_ticket, client_id, environment_id, …} + __Host-iamkit-authorization cookie
Browser → IAMKit GET /identity/v1/authorize/:ticket   → methods, connections, branding, texts, locale
Browser → IAMKit POST /identity/v1/login (…/challenges, /mfa/verify, /signup, …) → access token
Browser → IAMKit POST /oauth/authorize/complete  Bearer access token + cookie → {redirect_to}
Browser → app redirect_uri?code=…&state=…   → app exchanges the code at /oauth/token
```

The client must **not** use `hosted_login`. For a `hosted_login` client,
`/oauth/authorize` redirects to the hosted pages, and `@iamkit/js` raises
`HOSTED_LOGIN`.

## Set up the client

Register a public client (code + PKCE) with the UI's origin in
`allowed_origins`:

```json
POST /management/v1/environments/ENV/oauth-clients
{
  "application_id": "APP", "resource_id": "RES", "public": true,
  "redirect_uris": ["https://app.example.com/callback"],
  "allowed_origins": ["https://app.example.com"]
}
```

`allowed_origins` holds at most 20 origins. Each is `scheme://host[:port]`
with nothing after it: no path other than `/`, no query, fragment, user
info or wildcard. Origins must be `https`, except `http` on `localhost` or
`127.0.0.1`. IAMKit normalizes them (lowercase host, default port dropped).
IAMKit answers CORS with credentials for these origins **only** on the
browser-facing routes `/identity/v1/*`, `/oauth/*` and the discovery
documents under `/.well-known/` (OpenID configuration, JWKS). It never does so on
`/management/v1` or `/api/v1`. The deployment-wide `CORS_ALLOWED_ORIGINS`
still applies everywhere. Origin answers are cached briefly, so a change
takes effect within about a minute. The same list also authorizes the
`return_to` of [single sign-on back to the UI](../enterprise/federation.md#returning-to-a-custom-sign-in-ui).

For passkeys and security keys on the UI's origin, also add it to
`IAMKIT_WEBAUTHN_ORIGINS` ([configuration](../../reference/configuration.md)).
The relying-party ID stays IAMKit's host, so the UI must be on the same
registrable domain.

## Security model

- **The ticket is browser-bound.** `/oauth/authorize` sets the
  `__Host-iamkit-authorization` cookie (Secure, HttpOnly, `SameSite=Lax`,
  valid for the ticket's 10 minutes). Reading the ticket
  (`GET /identity/v1/authorize/:ticket`) and completing it both require
  that cookie. A ticket copied to another browser is useless, and a
  completed ticket cannot be used again.
- **No cookie authenticates a sign-in call.** `/identity/v1` takes its
  inputs in JSON bodies, and the user's proof is the bearer access token
  that the sign-in returned. A cross-site form or link therefore cannot
  act for the user. That is the CSRF protection: there is no ambient
  credential to ride on. The binding cookie only *restricts* a ticket to
  its browser. It is never sufficient on its own, because completing also
  needs a valid access token for the same application and resource. The
  JSON bodies with `Content-Type: application/json` also force a CORS
  preflight, which only listed origins pass.
- **Tokens stay out of storage and URLs.** The access token from the
  sign-in exists only in memory until `complete`. Your application gets
  its own tokens from the code exchange on its server. Single sign-on
  returns a one-time `federation_result` handle that only the holder of
  the PKCE verifier can redeem, never a token.
- **Same-site deployment.** Because the binding cookie is `SameSite=Lax`,
  browsers send it on the UI's `fetch` calls only when the UI and IAMKit
  are same-site, for example `login.example.com` and `app.example.com`
  (different ports of `localhost` count as well). Browsers that block
  third-party cookies drop it across sites, and the ticket calls then
  answer 401.
- **Same answers as the hosted pages.** Every check happens on IAMKit:
  sign-in methods, SSO enforcement, MFA, lockout, the organization hint,
  and access to the application. The UI renders the outcome but decides
  nothing.

## Read the ticket

`GET /identity/v1/authorize/:ticket` (with the binding cookie) describes the
sign-in, so the UI can render it the way the hosted pages would:

| Field | Meaning |
| --- | --- |
| `client_id`, `environment_id`, `application_id`, `resource_id`, `audience`, `scopes` | The boundary every sign-in call carries |
| `organization_id` | The authorize request's organization hint: the sign-in must end in that organization |
| `login_hint` | Prefills the identifier |
| `locale`, `languages` | The language to show (`ui_locales`, then the branding default, then `Accept-Language`) and the enabled ones |
| `methods` | `password`, `email_code`, `passkey`, `password_reset`, `signup`, `organization_sso`, `terms`; the client's [sign-in options](hosted-login.md) intersected with the [policy](../sign-in/sign-in-methods.md) |
| `connections` | Social and environment connections offered as buttons |
| `branding` | Display name, logo, accent color, theme, legal links (with [organization overrides](hosted-login.md#organization-branding) for the hint) |
| `texts` | [Custom sign-in texts](hosted-login.md) for `locale`, as `hosted.*` catalog keys |
| `captcha` | `{provider, site_key}` when the environment's [bot protection](../sign-in/bot-protection.md) asks headless sign-ins for a CAPTCHA; absent otherwise |

## Complete the authorization

`POST /oauth/authorize/complete` with `Authorization: Bearer <access token>`,
the binding cookie and `{"authorization_ticket": "…", "approve": true}`.
With `Accept: application/json` (and without `text/html`), IAMKit answers
`200 {"redirect_to": "…"}` instead of a 303, and the UI navigates there
itself. The token must come from a sign-in into the ticket's application
and resource. When the request named an organization, it must also be that
organization (otherwise 403 `ORGANIZATION_HINT`).

## With React

```tsx
import { IAMKitProvider, SignInForm } from "@iamkit/react";

<IAMKitProvider baseUrl="https://login.example.com">
  <SignInForm ticket={ticket} organization={defaultOrganizationId} classNames={{ button: "btn btn-primary" }} />
</IAMKitProvider>
```

With [bot protection](../sign-in/bot-protection.md) on, `<SignInForm>` shows the
CAPTCHA step itself and `<Captcha/>` renders the widget in a custom layout.
`@iamkit/js` also sends a stable `device_id` from `localStorage` so
[risk signals](../sign-in/risk-signals.md#devices) can recognise returning
devices; a risk challenge arrives as the email-code second-factor step.

`<SignInForm>` covers every step (`identify`, `password`, `new_password`,
`code`, `reset`, `ldap`, `mfa`, `enroll`, `signup`, `signup_verify`,
`redirecting`, `failed`). It uses the ticket's custom texts, falling back
to English. You can override any key with `texts`. Style it with
`classNames` or `[data-iamkit="<part>"]` selectors. For a fully custom
layout, drive `useSignIn(options)` → `{state, flow}` yourself. The
framework-free `SignInFlow` class works with other frameworks as well.

`organization` decides where a sign-in lands when the authorize request
named no organization and the email's domain has no SSO organization. It
can be a fixed id or a function of the identifier. Without one, the flow
fails with `ORGANIZATION_REQUIRED`.

## Without React

```ts
import { createSignIn } from "@iamkit/js";

const iam = createSignIn({ baseUrl: "https://login.example.com" });
const start = await iam.authorize(location.search);                 // ticket + binding cookie
const authz = await iam.authorization(start.authorization_ticket);  // methods, texts, …
const boundary = { environmentId: authz.environment_id, organizationId, applicationId: authz.application_id, resourceId: authz.resource_id };
const result = await iam.login(boundary, { login: email, password });
if (result.status === "signed_in") {
  const done = await iam.completion(start.authorization_ticket, result.tokens.access_token);
  const consent = done.consent_required ? (await iam.authorization(start.authorization_ticket)).consent : undefined;
  if (consent?.ui === "custom") {
    // Show consent.client, consent.resource_name and consent.scopes, then:
    location.assign(await iam.consent(start.authorization_ticket, userAllowed));
  } else {
    location.assign(done.redirect_to); // the client, or IAMKit's consent page
  }
}
// else result.mfa: verify with iam.mfa.verify(result.mfa.mfa_token, code)
```

`consent_required` comes only from authorizations for an
[MCP server](protect-mcp-server.md#user-consent) by a client that asks its
users. With the environment's `consent_ui` set to `custom`, your UI asks;
otherwise `redirect_to` is IAMKit's consent page. `complete()` returns just
the URL to navigate to, which works with the hosted page.

A request with `prompt=none` has no session to reuse: `authorize` throws
`LOGIN_REQUIRED` with `details.redirect_to`, the client's redirect URI carrying
`error=login_required` and the `state`; navigate there. With `prompt=login` or
`max_age=0`, complete with a token from a sign-in made after `authorize`
(see [`prompt` and `max_age`](oauth-oidc.md#prompt-and-max_age)).

A CAPTCHA-protected environment answers 403 `CAPTCHA_REQUIRED` without a
`captchaToken`, and risk rules can answer 403 `SIGN_IN_BLOCKED` or an
`mfa_required` result with `reason: "risk_challenge"` (the email code step);
see [bot protection](../sign-in/bot-protection.md#headless-custom-sign-in-ui) and
[risk signals](../sign-in/risk-signals.md#the-challenge).

See the package READMEs for every call and error code.

## Custom device approval page

A [device](oauth-oidc.md#devices-without-a-browser-device-authorization-grant)
(TV, CLI, IoT) shows a code and sends the user to a page to approve it.
By default that page is IAMKit's [`/hosted/device`](hosted-login.md#device-approval);
a client can instead send users to **a page of your own** (say
`https://app.example.com/device`) and approve through the identity API, with
the sign-in UI described above. The device flow itself (`/oauth/device_authorization`,
polling `/oauth/token`) is unchanged.

**Set up.** On the client, `device_ui: "custom"` and `device_verification_uri`
(https, or http on loopback; ≤ 2048 characters; no credentials or fragment;
its query is kept) with the `device_code` grant; add the page's origin to
`allowed_origins`. The client needs no `hosted_login`. Console: client page →
**Device approval page**; CLI: `iam oauth-clients create|update --device-ui
custom --device-verification-uri https://app.example.com/device`; SDK:
`iamclient.OAuthClient.DeviceUI`. `device_ui` defaults to `hosted`, which
behaves exactly as before. Devices of a `custom` client are told
`verification_uri` = your URI and `verification_uri_complete` = your URI with
`user_code=BCDF-GHJK` added. Codes of a `custom` client are not found at
`/hosted/device`, and the identity API below refuses a `hosted` client's codes.

```text
Device → IAMKit POST /oauth/device_authorization → user_code + verification_uri (yours)
User → your page /device?user_code=BCDF-GHJK
Page → IAMKit POST /identity/v1/device/lookup {user_code}    (credentials: include)
IAMKit → page: {authorization_ticket, device:{application_name, client, scopes[], expires_in…},
                methods, connections, branding, texts, …} + __Host-iamkit-authorization cookie
Page → shows who asks and what; the user signs in with SignIn (same journeys as above)
Page → IAMKit POST /oauth/authorize/complete  Bearer access token + cookie → {"status":"device_approved"}
   or  POST /identity/v1/device/deny {authorization_ticket}  → {"status":"device_denied"}
Device → polls /oauth/token → tokens (or access_denied)
```

`POST /identity/v1/device/lookup` takes `{"user_code", "captcha_token"?}`
(case, spaces and dashes in the code are ignored). It runs the same checks as
the hosted page: the client must be active and have the device grant, the
code must be live (unknown, expired and already decided codes all answer
the same 404 `DEVICE_CODE_INVALID`), and a CAPTCHA-protected environment
answers 403 `CAPTCHA_REQUIRED` until `captcha_token` is sent (the widget is
in the error, as for [headless sign-in](../sign-in/bot-protection.md#headless-custom-sign-in-ui)).
It answers the [ticket description](#read-the-ticket) plus `device`
(`user_code`, `application_name`, `client` as in consent, `scopes` with display
names and descriptions, `expires_at`, `expires_in`) and the ticket as
`authorization_ticket`; the binding cookie ties the ticket to this browser.
**The device code never leaves IAMKit.** Refusals are stable:

| Status | `error.code` | Meaning |
| --- | --- | --- |
| 404 | `DEVICE_CODE_INVALID` | Unknown, expired, decided, or its client no longer allows it (indistinguishable on purpose) |
| 403 | `DEVICE_UI_HOSTED` | The client approves on the hosted page; `details.hosted_url` is that page |
| 403 | `CAPTCHA_REQUIRED` | Solve the widget, retry with `captcha_token` |
| 409 | `NOT_A_DEVICE_AUTHORIZATION` | `device/deny` with the ticket of an ordinary authorization |
| 429 | — | More than 10 lookups or denials per minute from one address (as `/hosted/device`) |

Then sign the user in exactly as for an ordinary authorization (the ticket
works with every `/identity/v1` step, including organization choice, second
factor, risk challenge and CAPTCHA) and call `POST /oauth/authorize/complete`
with the user's access token: for a device ticket it answers
`200 {"status":"device_approved"}` (never a redirect, with or without
`Accept: application/json`) and the device's next poll gets its tokens, once.
The same checks as the code flow apply (token of the ticket's application and
resource, organization hint, user allowed for the client). Approving is
audited `oauth.device_approved`, exactly as on the hosted page. A backend
that already holds the user's token (BFF) may skip the sign-in steps and
call `complete` directly after `lookup`.

`POST /identity/v1/device/deny` (`authorization_ticket`, binding cookie; no
token) is "this wasn't me": the device's next poll answers `access_denied`
and the ticket is spent. A code can be approved or denied once; a second
decision, a ticket from another browser, or an expired one fails like any
spent ticket (401). An approved code cannot be denied afterwards.

With `@iamkit/js`:

```ts
import { createDeviceApproval, createSignIn, boundaryOf } from "@iamkit/js";

const device = createDeviceApproval({ baseUrl: "https://id.example.com" });
const iam = createSignIn({ baseUrl: "https://id.example.com" });

const found = await device.lookup(userCode); // DEVICE_CODE_INVALID, DEVICE_UI_HOSTED, …
// Show found.device.application_name and found.device.scopes, then sign in:
const result = await iam.login(boundaryOf(found, organizationId), { login, password });
if (result.status === "signed_in") {
  await device.approve(found.authorization_ticket, result.tokens.access_token); // or device.deny(ticket)
}
```

`@iamkit/react`: `<SignInForm ticket={found.authorization_ticket} />` runs the
whole sign-in on the device ticket and ends on step `device_approved`
(`hosted.device.approved_*` texts; nothing is navigated to).

## Verify

`tests/e2e/custom_ui_test.go` covers the server contract: origin
validation, per-route CORS, the ticket description, and JSON completion;
`tests/e2e/device_custom_ui_test.go` the custom device approval page.
`examples/nextjs-login/e2e` replays the hosted journeys through
`<SignInForm>` in Chromium against a real IAMKit (`bash e2e/run.sh`; the
optional `custom-ui-parity` CI job).
