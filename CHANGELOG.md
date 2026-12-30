# Changelog

Changes that can affect existing deployments, newest first. Each entry lists
its **incompatible changes** first: what behaved differently before, and what
to do about it.

## Unreleased — Profile attributes from identity providers

### Added

- An organization's single sign-on and SCIM connections can fill attributes of
  the user profile, such as the department. An operator marks the attribute
  `"x-iamkit-idp": true` in the user schema and the connection's
  `profile_mapping` names its source; nothing is filled until both are done.
  Only the user's home organization writes, and an attribute the provider stops
  sending is cleared.
- `PUT …/provisioning-connections/:connection/profile-mapping` for SCIM, the
  same for organization administrators
  (`…/admin/directory-connections/:connection/profile-mapping`) with
  `GET …/admin/profile-attributes`, console and portal screens,
  `iam federation create|update --map-attribute`, and `ProfileMapping` in the
  Go SDK.
- Events `user.profile_synced` (attribute names, never values) and
  `provisioning_connection.updated`.

### Upgrade

- Migration 034 adds `profile_mapping` to `federation_connections` and
  `provisioning_connections`. A user schema that already carried an
  `x-iamkit-idp` key for something else must rename it.

## Unreleased — Language of each user

### Added

- Users have a preferred language, `locale` (a tag such as `es` or `pt-BR`), in
  the management and organization administration APIs, imports, console, CLI and
  SDKs. Emails and texts IAMKit writes to them use it unless the request asks
  for another language, and it is released as the OIDC `locale` claim with the
  `profile` scope. It is empty for existing users: nothing changes until it is
  set (migration 033).
- Invitations take a `locale` for their email and the account they create.

## Unreleased — Users change their own email

### Added

- Users can change their own email, when the environment allows it: **Change
  their own email** in the sign-in methods, off by default
  (`allow_email_change`, `iam sign-in-policy set --allow-email-change`). It
  asks for a recent sign-in and a code sent to the new address. The current
  session stays, the others end, social accounts are unlinked and the old
  address gets a notice. Users managed by a directory or an organization's
  single sign-on cannot change it.
- `POST /identity/v1/me/email` and `…/verify`, with methods in the Go,
  `@iamkit/js` and `@iamkit/node` SDKs, and `<UserProfile changeEmail>` in
  `@iamkit/react`.
- Event `user.email_changed` and email purpose `email_changed`. A delivery
  webhook receives that purpose only after the switch is on.

### Upgrade

- Migration 032 adds a column to `sign_in_policies` and the table
  `email_changes`.

## Unreleased — Deployment language

### Incompatible changes

- `EMAIL_LOCALE` is replaced by `IAMKIT_DEFAULT_LOCALE`. The server does not
  start while `EMAIL_LOCALE` is set: rename the variable, its values are the
  same.

### Added

- `IAMKIT_DEFAULT_LOCALE` sets the default language of the whole deployment:
  console, organization portal, hosted pages, emails and SMS. It applies after
  the configured language and the reader's browser. `setup.sh` asks for it and
  the Helm chart takes it as `defaultLocale`.
- The console and the organization portal show API errors in their own
  language. The API still answers in English.
- A language picker on the console's sign-in and account setup pages and in the
  organization portal. An operator who picks a language there keeps it as their
  preference after signing in.

## Unreleased — Repeated refreshes keep the session

### Incompatible changes

- **A refresh token presented again within 30 seconds of its use answers 200**,
  at `/identity/v1/refresh` and `/oauth/token`: a new access token and the
  session's current refresh token. It used to end the session at once, so two
  tabs or a retry after a lost answer signed the user out. Presented later it
  still ends the session. Switching organization takes such a token too. There
  is nothing to configure.

### Upgrade

- Migration 031 adds a column to `refresh_tokens` and one to `oauth_requests`.
  Refresh tokens issued before the upgrade keep working.

## Unreleased — rness client preset

### Added

- Client template `rness` for protected MCP servers: a public client that
  returns to `http://127.0.0.1:<port>/callback`. The console shows the plugin
  to paste, like it does for Cursor, Antigravity and Gemini CLI.

## Unreleased — License

### Added

- IAMKit is licensed under AGPL-3.0. The SDKs (`sdk/`, `clients/`) and the
  example code are Apache-2.0, so an application that uses them keeps its own
  license.

## Unreleased — Pick by name, never by ID

### Added

- Every field of the console and the organization admin portal that names an
  IAMKit entity is now a searchable list; none asks for an ID.
- `POST …/webhooks/:id/replay` takes `since` (a timestamp) as an alternative to
  `from` (an event id); sending both is refused.
- `GET …/audit-logs/events/parties`, `GET …/federation-connections/login-clients`
  and, for organization administrators, `GET …/admin/audit-logs/parties`,
  `/admin/login-clients` and `/admin/organization-lookup?domain=` (the exact
  verified domain of another organization) list what those fields offer.
- `GET …/protected-resources` honors `search` (name or URL).

## Unreleased — Organization administrators read profile claims only

### Incompatible changes

- **`GET …/admin/users/:user` no longer returns `profile`.** Organization
  administrators saw a member's whole profile, operator-only attributes
  included, even of users homed elsewhere. The answer now carries
  `profile_claims` (the `x-iamkit-claim` attributes by claim name) instead. To
  show an attribute to organization administrators, annotate it with
  `x-iamkit-claim`; operators still read the whole profile.

## Unreleased — Session length per environment

### Added

- An environment's sign-in policy sets how long user sessions last without use
  (`session_idle_ttl_seconds`, up to 30 days) and in all
  (`session_max_ttl_seconds`, up to 90 days), for `/identity/v1` sessions and
  for OAuth and device grants. Both stay at 24 hours until changed, and a `PUT`
  that omits them keeps the stored values. Raising them does not extend
  sessions already open. Console: **Sign-in methods → Session length**; CLI:
  `iam sign-in-policy set --session-idle --session-max`; Go SDK:
  `SignInPolicy.SessionIdleTTLSeconds` and `SessionMaxTTLSeconds`. Migration
  `030`. See [how long a session lasts](docs/guides/sign-in/sessions.md#how-long-a-session-lasts).

## Unreleased — Profile claims in member lists

### Added

- Organization member lists (management API, `/api/v1` and organization
  administration) carry `profile_claims`: each member's `x-iamkit-claim`
  profile attributes, by claim name. The Go SDK has `Member.ProfileClaims` and
  `OrgMember.ProfileClaims`. Attributes without a claim are not listed.

## Unreleased — User schema form

### Added

- The console's **User schema** page adds, edits and deletes attributes with a
  form, and warns when an attribute is both edited by the user and released as
  a claim. **Edit JSON** (before: **Edit schema**) still opens the whole schema.

## Unreleased — Delivery status of every email

### Fixed

- Security alerts and waitlist emails now appear as the last delivery attempt
  or failure in `GET …/delivery/status` and the console's **Notifications**
  page. The emails were sent, but recording them failed with a warning in the
  log. Migration `029_delivery_activity_purposes` widens the constraints.

## Unreleased — Profile at sign-up

### Incompatible changes

- **`profile` on `POST /identity/v1/signup` is no longer ignored.** An
  attribute the user may not write (or any, without a user schema) is 403 and
  one that does not match the schema is 400. Requests without `profile` behave
  as before.

### Added

- `POST /identity/v1/signup` takes `profile`: `x-iamkit-self: write` attributes
  of the user schema, stored on the account when the emailed code is confirmed
  and checked again at that point. `signup.start` in `@iamkit/js`, the sign-in
  flow's `signup` in `@iamkit/react`, `SignupRequest.Profile` in the Go
  `authclient`. Migration `028_signup_profile` adds the column.
- `profileCompletion()` in `@iamkit/js` and `missing` in `useAccount()`.

## Unreleased — Profiles at creation and profile completion

### Incompatible changes

- **`profile` on user create and import is no longer ignored.** `POST /users`
  and `POST /users/import` store it and check it against the environment's user
  schema: a profile that does not match is 400 (a failed row on import).
  Requests without `profile` behave as before.
- **A user's own profile change is not blocked by what only an operator can
  fill in.** `PATCH /identity/v1/me/profile` answered 400 while a `required`
  attribute the user cannot write was unset; it now accepts the change. The
  rest of the schema applies as before.

### Added

- `GET` and `PATCH /identity/v1/me/profile` answer `missing`: the `required`
  attributes the user may write and has not set, for an onboarding form.
  `missingProperties()` in `@iamkit/js`, `ProfileCompletion` in the Go
  `authclient`.
- `profile` on user creation in the Go `iamclient`, Python `users.create` and
  `iam users import`.

### Fixed

- The user profiles guide said organization metadata is included in tokens. It
  never was; use an action to add such a value.

## Unreleased — Custom device approval page

### Incompatible changes

None. `device_ui` defaults to `hosted`, which behaves exactly as before
(`/hosted/device`, `verification_uri` = `<issuer>/hosted/device`).

### Added

- **OAuth clients choose where users approve device codes** (RFC 8628):
  `device_ui` `hosted` (default) or `custom`, with `device_verification_uri`
  (HTTPS, or http on loopback; required with `custom`). A `custom` client
  needs no `hosted_login`; `/oauth/device_authorization` answers its URI as
  `verification_uri` and with `?user_code=` as `verification_uri_complete`.
  Management API, console (client page → **Device approval page**), CLI
  (`--device-ui`, `--device-verification-uri`), Go SDK (`iamclient`).
  Migration `027_device_approval_ui` adds the two columns.
- **Identity API for the custom page:** `POST /identity/v1/device/lookup`
  (`user_code`, `captcha_token?`) opens the same authorization ticket and
  binding cookie the custom sign-in journey uses and describes the device
  (application, scopes, expiry) plus the usual sign-in description;
  `POST /oauth/authorize/complete` approves it (`200 {"status":"device_approved"}`,
  audited `oauth.device_approved`); `POST /identity/v1/device/deny` refuses it
  (the device's poll gets `access_denied`). Stable error codes
  `DEVICE_CODE_INVALID` (404), `DEVICE_UI_HOSTED` (403, `details.hosted_url`),
  `NOT_A_DEVICE_AUTHORIZATION` (409); 10 requests/min per IP like the hosted
  page; the environment's CAPTCHA applies. Codes of `custom` clients are not
  found on `/hosted/device`.
- `@iamkit/js` `createDeviceApproval` (`lookup`, `authorization`, `approve`,
  `deny`), `ErrorCodes.DeviceCodeInvalid`/`DeviceUIHosted`; `@iamkit/react`
  `SignInFlow` ends on step `device_approved` for a device ticket.
  `POST /oauth/authorize/complete` and the ticket description now include
  the `DeviceApproval` / `device` shapes in the OpenAPI document (generated
  TypeScript unions widen accordingly).

## Unreleased — Resource servers match introspection to the token

### Incompatible changes

- **With introspection on, the resource-server SDKs also compare `client_id`
  and the granted scopes.** `sdk/resourceserver`, `@iamkit/node/resource-server`
  and `iamkit.resource_server` accepted an introspection answer that was
  active, an access token, of the same subject and session and with the
  server in its audience. They now also need the answer's `client_id` to
  equal the token's `client_id` claim and its `scope` to hold exactly the
  token's granted scopes (as a set); otherwise `401 invalid_token`. A token
  without a `client_id` claim is refused while introspection is on.
- **User access tokens from `/oauth/token` carry `client_id`** (RFC 9068):
  the id the client uses, which introspection also answers. For registered
  clients it equals `oauth_client_id`; for clients named by a Client ID
  Metadata Document it is the document URL, for dynamically registered
  clients the `dcr_` id. Tokens issued before this change lack it: with
  introspection on they are refused until the client refreshes (at most the
  server's access token lifetime). Actions could never set `client_id`.
- The verified claims expose it: `Claims.ClientID` (Go), `clientId`
  (Node), `client_id` (Python), next to the unchanged `OAuthClientID` /
  `oauthClientId` / `oauth_client_id` (IAMKit's id of the client).

## Unreleased — Security event retention (D39)

### Incompatible changes

- **Security events live longer than other events.** Events now have a
  `retention_class`: `security` (sign-ins, sessions, tokens, credentials,
  consents, MFA, signing keys, SAML, impersonation, lockouts and password
  changes) is pruned after the new `IAMKIT_SECURITY_EVENT_RETENTION` (default
  `8760h`, 365 days); every other event after `IAMKIT_EVENT_RETENTION`
  (default `2160h`, 90 days, unchanged). Nothing is pruned earlier than
  before; security events are kept up to 275 days longer.
- **`oauth_consent_prune` follows `IAMKIT_SECURITY_EVENT_RETENTION`** instead
  of the fixed 365 days (`config.SecurityRetention` is now
  `config.SecurityEventRetention`; `bootstrap.WithSecurityEventRetention`).
- **Events carry `retention_class`** in `GET …/events`, history, export and
  webhook bodies (`iamclient.Event.RetentionClass`, `@iamkit/node`
  `WebhookEvent`, `sdk/webhook.Event`). An added field only.
- **The `events_created` index is replaced** by `events_retention
  (environment_id, retention_class, created_at)`, so the prune job can walk one
  environment and class at a time. The ceiling index
  `(created_at)` no longer exists: queries by time alone, if you run any
  against the database, scan.

Migration 025 adds `events.retention_class` (set at insert by a trigger from
`event_retention_class(type)`, which an architecture test keeps equal to the
Go catalog; existing rows are classified in the same migration with one
`UPDATE`, so it takes a lock proportional to the size of `events` — run it
in a quiet window on very large logs) and `event_retention_policies`.
Environments may keep either class for less, never more:
`GET`/`PUT …/event-retention` (`GET` also on `/api/v1` with
`iam:events:read`; `PUT` for workspace owners, audited as
`event_retention.updated`), `iam event-retention get|set`, the console page
**Event retention**, `iamclient`/`apiclient`, `@iamkit/node`
(`EventRetentionClient`, `EventRetentionManagement`) and Python
(`iam.event_retention`). `event_prune` deletes in batches of 5000 rows per
statement, so inserts never wait for it. The database is not an archive: use
[log streams](docs/guides/platform/log-streams.md) to keep events longer. See
[Event retention](docs/reference/events.md#retention).

## Unreleased — MCP authorization, phase (d): consent and revocation

### Incompatible changes

- **`scopes` are objects in the consent ticket and in connected apps.**
  `consent.scopes`, `unheld_scopes` and `agreed_scopes` of `GET
  /identity/v1/authorize/:ticket`, and `scopes` of `/identity/v1/me/connected-apps`
  and `…/users/:id/connected-apps`, were arrays of permission names. They are
  now arrays of `{name, display_name, description}` (`display_name` is the name
  when the permission has no text). Read `scope.name` where you read the
  string. `@iamkit/react`, `@iamkit/js`, `@iamkit/node`, the Python package and
  the Go SDKs (`authclient.ConnectedApp.Scopes` is `[]ConnectedScope`) follow.
- **Third-party clients ask for consent.** Clients named by a metadata
  document, registered dynamically or made from a preset template now show
  IAMKit's consent page the next time each user authorizes them for an MCP
  server (`oauth_clients.consent_policy` is `required` for them and cannot be
  changed). Existing authorizations keep working until they end. Clients
  registered by an operator keep signing in without a page (`skip`).
- **Revoking a resource-flow token ends its authorization.** `POST
  /oauth/revoke` of a refresh or access token issued for a protected resource
  now also ends the session behind it, as a client "disconnecting" expects.
  Ordinary OpenID Connect tokens are unchanged.
- **Access-token lifetime per server.** Resource-flow access tokens live the
  protected resource's `access_token_ttl_seconds` (default 900, 60–3600,
  never above `idle_ttl_seconds`), not the client's lifetime.
- **Neutral refusal texts.** The hosted `client` page says "an administrator"
  instead of naming a team (`hosted.client.pending`, `.blocked`,
  `.request_limit`). Custom texts for those keys still win.
- **`/identity/v1/authorize/:ticket` gains `consent_required` and
  `consent`.** `POST /oauth/authorize/complete` may answer
  `consent_required: true` with `redirect_to` = IAMKit's consent page. A
  custom sign-in UI that follows `redirect_to` keeps working.

Permission descriptions (D40, migration 026) give each permission of a
resource a display name (≤ 80 characters) and a description (≤ 300), per
language, with `locale` `""` as the default text: `GET`/`PUT
…/resources/:id/permission-descriptions` (management and `/api/v1` with the
resources permissions), audited as `resource.descriptions_updated`. The hosted
consent page, `GET /identity/v1/authorize/:ticket`, connected apps (`?locale=`
or `Accept-Language`), the console and `<ConnectedApps>` show them with the
permission's name as subtitle; a permission without text keeps showing its
name. Removing a permission from the catalog deletes its texts.
`docs/examples/permissions` syncs them (`description`, `translations`). New:
`iam resources descriptions get|set`, `Environment.PermissionDescriptions`/
`SetPermissionDescriptions` in the Go SDKs, `PermissionDescriptionsClient`
(`@iamkit/node`) and `permission_descriptions` (Python). See
[Protect an MCP server](docs/guides/applications/protect-mcp-server.md#describe-your-permissions).

Migration 024 adds per-client consent policies, per-user consents
(`oauth_consents`), administrator grants with optional expiry
(`oauth_client_grants`, `consent_mode` `admin_granted`), the environment's
`consent_ui` (`hosted` or `custom`) and connected apps for users
(`/identity/v1/me/connected-apps`, `<ConnectedApps>`) and operators
(`…/users/:id/connected-apps`). Revoking a consent or a grant ends the
client's sessions in its scope at once; revoked rows stay as records until
`oauth_consent_prune` (365 days). New events `oauth_consent.granted`,
`.denied`, `.revoked`, `oauth_client.granted`, `.grant_revoked`; new jobs
`client_grant_expire` and `oauth_consent_prune`. The Go, Node and Python resource-server
SDKs can introspect each token (fail closed with 503). See
[User consent](docs/guides/applications/protect-mcp-server.md#user-consent).

### Python resource server

`iamkit.resource_server` (`clients/python`) joins the Go and Node resource-server
SDKs with the same behaviour and the shared canonicalization vectors:
`canonical_resource`, `metadata_url`, `ResourceServer` / `AsyncResourceServer`
(`metadata()`, `verify()`, `require()`, `challenge()`), `ResourceError`,
`IntrospectionOptions`, an ASGI `ResourceServerMiddleware`, a WSGI middleware
and the FastAPI dependency `require_scopes`. `examples/mcp-server-python` is a
FastMCP server protected by it, and an end-to-end test runs it against IAMKit
(including the 401 after a user disconnects the client).

## Unreleased — MCP authorization, phase (c): dynamic client registration

### Incompatible changes

- **External client views carry `source`.** `GET …/protected-resources/:id/clients`
  and `…/clients/:client` add `source` (`cimd` or `dcr`). A `dcr` client has
  an empty `host`: its `client_id` (`dcr_…`) is all there is to show.
  `iamclient.ExternalClient.Source` and the Node/Python types follow; the CLI
  `clients list` adds a `KIND` column and prints `(unverified)` for the host.
- **The `client_documents_reconcile` job follows both features.** It now also
  demotes approved dynamically registered clients of environments whose
  `dynamic_client_registration` feature is off (`feature_disabled`).

Dynamic client registration (RFC 7591, migration 023) is off by default:
the environment feature `dynamic_client_registration` and a server's
`allow_dynamic_registration` turn it on. `POST /oauth/register` and
discovery's `registration_endpoint` exist only while some environment takes
such clients (404 and absent otherwise). Registrations are public,
immutable and inert until a signed-in user asks for a server that allows
them; no allowlist entry or preset admits them. New job
`client_registration_prune`. See
[Protect an MCP server](docs/guides/applications/protect-mcp-server.md#dynamic-client-registration).

## Unreleased — MCP authorization, phase (b): client admission

### Incompatible changes

- **Approving a document client needs `metadata_hash`.** `POST
  …/protected-resources/:id/clients/:client/approve` (management and
  `/api/v1`) now requires `metadata_hash`, the value `GET …/clients/:client`
  (and the list) returns for the redirect URIs, `jwks_uri` and authentication
  method you reviewed. Without it the answer is 400; if the document changed
  since, 409 `CLIENT_METADATA_CHANGED` and nothing is approved. Callers send
  the hash they read: `iamclient.ClientApproval.MetadataHash`,
  `approveClient(…, {metadata_hash})`, `approve_client(…, metadata_hash=…)`,
  `iam protected-resources clients approve --metadata-hash`. The console does
  it itself.
- **Discovery no longer always says `client_id_metadata_document_supported`.**
  It is `true` only when the `client_metadata_documents` feature is on in
  some environment that has an active protected resource allowing metadata
  documents; otherwise `false`.
- **Template and document redirect URIs follow RFC 8252.** A custom scheme
  must be a reverse-domain private-use scheme (`com.example.app:/cb`); bare
  schemes (`cursor:`) are refused. The `cursor`, `antigravity` and
  `gemini_cli` templates use the redirects those tools actually send.
- **Several replicas without Redis are refused when declared.** With
  `IAMKIT_REPLICAS` above 1 and no `REDIS_URL` IAMKit does not start; the
  Helm chart fails to render for `replicaCount` (or `autoscaling.maxReplicas`)
  above 1 without `redis.existingSecret`. Set up Redis, or run one replica.

- **Approvals by policy end with the policy, and turning documents off ends
  them all.** Removing an allowlist entry or preset, or switching a server
  from `open` to `allowlist`, returns the clients only that rule admitted to
  pending and revokes their grants; turning `allow_client_metadata` or the
  `client_metadata_documents` feature off stops every document client of the
  server at once, manual approvals included (they return to pending,
  `oauth_client.demoted`). Before, approvals outlived the rule that gave
  them. Turning documents back on does not restore everything: turning
  `allow_client_metadata` on again re-admits the waiting clients the
  server's policy covers, while clients demoted when the feature went off
  stay pending until IT approves them (or the policy is touched again).
  Manual approvals are never restored. Removing an allowlist entry or preset
  leaves manual approvals alone. New job `client_documents_reconcile`
  (migration 022 adds the supporting indexes and
  `oauth_client_access_requests.organization_id`).
- **New 429 codes.** `CLIENT_ACCESS_REQUEST_LIMIT` (a user keeps 5 requests
  for waiting clients, an organization 50, per 24 h) and
  `CLIENT_METADATA_FETCH_BUDGET` (replaces the generic `TOO_MANY_REQUESTS`
  for document fetches; adds a limit of 10 fetches a minute per client
  address, so set `IAMKIT_TRUSTED_PROXIES` behind a proxy). Approved clients
  whose host is down keep working from stored metadata for up to 48 hours.

Clients named by a Client ID Metadata Document wait for IT before they can
sign anyone in (migrations 020 and 021). See
[Protect an MCP server](docs/guides/applications/protect-mcp-server.md#admit-clients-named-by-a-metadata-document).

- **Deleting a protected resource now deletes its document clients** with
  their grants, sessions and device codes (before, the grants blocked it).
  `…/impact` adds `external_clients`.
- **Blocking a client, or the end of its approval, stops its tokens at
  once**: refresh, introspection and opaque tokens are refused, and the
  sessions are revoked in the same transaction (blocking) or by the
  `client_admission_expire` job.
- **Console, CLI and SDKs manage admission.** The resource page lists the
  clients (pending/approved/blocked) and the server's admission settings; the
  environment has an *MCP client allowlist* page with the known-clients
  gallery; `iam protected-resources clients`, `iam client-allowlist` and
  `iam client-presets`, `iamclient`, `@iamkit/node` and `iamkit` expose the
  same routes. Nothing changes for existing callers.
- **Refused external clients get a hosted page**, never a redirect: pending,
  blocked, too many waiting, registered clients only, documents disabled.
  `Accept: application/json` still gets the error.

## Unreleased — MCP authorization, phase (a): protected resources

IAMKit can act as the authorization server of remote MCP servers and other
OAuth resource servers: protected resources (migration 018), the RFC 8707
`resource` parameter, RFC 8414 discovery, and resource-server SDKs for Go
(`sdk/resourceserver`) and Node.js (`@iamkit/node/resource-server`). See
[Protect an MCP server](docs/guides/applications/protect-mcp-server.md).
OpenID Connect clients that never send `resource` behave as before, apart
from the changes below.

### Incompatible changes

- **An unknown `resource` is refused with `invalid_target`.** An authorize or
  token request whose `resource` is not the protected URL of the client's
  resource (or that repeats `resource`) now fails with `invalid_target`
  ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)). Before, the
  parameter was ignored. *Action:* clients that send `resource` must send the
  protected resource's exact URL, or stop sending it.
- **`/.well-known` documents no longer allow credentialed CORS.** The
  discovery documents (`/.well-known/openid-configuration`,
  `/.well-known/oauth-authorization-server`) and the JWKS answer any origin
  with `Access-Control-Allow-Origin: *` and without
  `Access-Control-Allow-Credentials`, even for the deployment's
  `CORS_ALLOWED_ORIGINS`, as browser-based MCP clients need. *Action:* browser
  code that fetched them with `credentials: "include"` must drop it; none of
  them reads cookies. `/oauth/token` and `/oauth/revoke` keep credentialed
  CORS for configured origins and, for any other origin, accept the
  preflight and expose the answer only to public clients.
- **Deactivating or deleting a protected resource ends its sessions.** Every
  OAuth session of the resource ends at once, including those of OpenID
  Connect clients of that resource that never sent `resource`; their users
  must sign in again. `GET …/protected-resources/:id/impact` returns how many
  sessions that is, and the console shows the number before you confirm.
- **Lowering the environment's lifetime ceiling cuts existing
  authorizations.** At each refresh an authorization ends at the earlier of
  its original end and its sign-in plus the current
  `max_lifetime_ttl_seconds`. Cutting the ceiling from 90 to 30 days ends
  authorizations older than 30 days at their next refresh.
- **Resource servers refuse tokens without the `resource` claim.** Access
  tokens of the resource flow carry `resource` = the protected URL. The Go
  and Node.js resource-server SDKs require it by default: an ordinary OpenID
  Connect token, even one whose `aud` is the server's URL, gets `401
  invalid_token`. Accepting such tokens takes an explicit
  `AllowTokensWithoutResource: true` / `allowTokensWithoutResource: true`.
- **Resource-server permissions come from the granted scopes.** The SDKs'
  `Permissions` / `permissions` and `require` checks use the token's granted
  scopes (OAuth protocol scopes such as `openid` removed), not its
  `permissions` claim.
- **`resource` is a reserved claim.** Actions answering with a `resource`
  claim now fail like any other reserved claim (`ACTION_FAILED` when the
  target interrupts on error).
