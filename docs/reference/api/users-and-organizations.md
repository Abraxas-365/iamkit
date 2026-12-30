# Users and organizations API

All paths use `/management/v1/environments/:environment` and management
[authentication](management.md). IDs are UUIDs. Writes require owner/admin.
Requests are JSON; creation responses `{id}` identify newly created entities.
Lists of users, organizations and members use the
[pagination envelope](../errors-and-pagination.md).

## Users

| Method/path | Input | Success |
| --- | --- | --- |
| `POST /users` | `name`, `email`; optional `password` or `password_hash` (exclusive), `email_verified`, `metadata`, `profile` (must match the [user schema](../../guides/organizations/user-profiles.md#profile-attributes-and-the-user-schema), else 400; omitted = empty), `otp_enabled`, `avatar_url`, `locale`, `username`, `external_id`, `home_organization_id` (also adds the membership). `kind: "machine"` creates a [machine user](../../guides/machines/machine-users.md): `name` and optional `avatar_url`/`external_id`/`home_organization_id` only | 201 `{id}`; 409 `email is taken`, `username is taken` or `external_id is taken` |
| `POST /users/import` | `{"users":[…]}`, 1–100 rows of the `POST /users` input; at most 64 KiB per request | 200 `{results:[{index,id}\|{index,error:{code,message}}],created,failed}`; rows are independent ([importing users](../../guides/migration/importing-users.md#import-api)) |
| `GET /users` | List parameters (`search` matches name, email and username); optional `state`, `home_organization_id`, `kind` (`human`\|`machine`), `external_id` (exact match) | 200 page of users (each with `kind`) |
| `GET /users/:id` | User ID | 200 user |
| `PATCH /users/:id` | Optional `name`, `active`, `otp_enabled`, `metadata`, `phone` (E.164, `""` clears; a changed number is unverified), `phone_verified` (explicit, audited `user.phone_verified_set`; `true` needs a number, else 400), `avatar_url` (`""` removes), `locale` (`""` clears), `username` (`""` removes), `external_id` (`""` or `null` removes; absent keeps), `home_organization_id` (an organization the user belongs to; `""` clears) | 204; 409 `username is taken` or `external_id is taken` |
| `DELETE /users/:id` | User ID | 204; suspend, not erase (same as `POST …/deactivate`) |
| `POST /users/:id/deactivate` | User ID | 204; suspends the user (`active=false`): sessions end, nothing signs in; audited `user.deactivated` |
| `POST /users/:id/reactivate` | User ID | 204; lifts a suspension; audited `user.reactivated` |
| `DELETE /users/:id/permanent` | User ID | 204; permanently erases the user and every session, membership, group membership, grant, role assignment, position assignment, external identity, provisioned identity, second factor, recovery code and identity challenge referencing them. Irreversible. |
| `GET /users/:id/factors` | User ID | 200 `{factors:[{id,kind,confirmed_at,last_used_at,created_at}],recovery_codes_remaining}`; never secrets |
| `DELETE /users/:id/factors` | User ID | 204; removes every [second factor](../../guides/sign-in/mfa.md) and recovery code (lost device) and clears a lockout; audited `mfa.reset`. 404 when the user has none |
| `GET /users/:id/api-keys` | User ID; list parameters (`search` matches the name), filters of [API keys](#api-keys) | 200 page of the user's [API keys](#api-keys) of any kind (never values) |
| `POST /users/:id/api-keys` | Machine users only: `name`, `organization_id` (one the machine user belongs to), `application_id`, `resource_id` (linked to it); optional `permissions` (omitted = everything the user holds), `expires_in` (`1h`–`8760h` or `never`, omitted = `never`) | 201 the key plus `value` (`ik_key_…`, shown once); 404 unknown user; 422 for a human user; 400 without an active membership in the organization or with an unlinked resource; audited `api_key.created` |
| `DELETE /users/:id/api-keys/:key` | User ID, key ID | 204, also when already revoked; sessions exchanged from it end; audited `api_key.revoked` |
| `GET /users/:id/keys` | Machine user ID; list parameters | 200 page of `{id,user_id,public_key,expires_at,last_used_at,created_at}` ([keys](../../guides/machines/machine-users.md#keys-jwt-bearer-login)) |
| `POST /users/:id/keys` | Empty body (IAMKit generates an RSA pair), or `public_key` (public RSA ≥ 2048-bit or EC P-256/384/521 JWK); optional `expires_in` (`1h`–`8760h` or `never`, default `8760h`) | 201 the key, plus `private_key` (PKCS #8 PEM, shown once) for a generated pair; 400 private or malformed key; 422 for a human user or a user with 10 keys; audited `user.key_added` |
| `DELETE /users/:id/keys/:key` | User ID, key ID | 204; sessions opened with it end; 404 unknown key; audited `user.key_removed` |
| `POST /users/:id/unlock` | User ID | 204; clears the wrong-password count and [password lockout](../../guides/sign-in/password-policy.md); audited `user.unlocked` |
| `GET /users/:id/metadata/:key` | User ID, key | 200 the raw JSON value; 404 when the key is absent |
| `PUT /users/:id/metadata/:key` | Raw JSON value as the body | 204; audited `user.metadata_set` |
| `DELETE /users/:id/metadata/:key` | User ID, key | 204; 404 when absent; audited `user.metadata_deleted` |
| `PATCH /users/:id/profile` | [JSON merge patch](https://www.rfc-editor.org/rfc/rfc7396) of profile attributes (`null` removes) | 200 `{profile}`; the result must match the [user schema](../../guides/organizations/user-profiles.md#profile-attributes-and-the-user-schema); audited `user.profile_updated` |
| `GET /user-schema` | — | 200 `{schema,version,updated_at}`; 404 when none is saved |
| `PUT /user-schema` | `schema` (JSON Schema 2020-12, top-level `type: object`, local `$ref` only, ≤ 64 KiB) | 200 `{schema,version,updated_at,non_conforming}`; audited `user.schema_updated` |
| `DELETE /user-schema` | — | 204; audited `user.schema_deleted` |

List items contain only `id,email,name,username,external_id,home_organization_id,avatar_url,locale,active,state,last_signed_in_at`. Use `GET /users/:id` for
`email_verified,otp_enabled,phone,phone_verified,metadata,profile` and the password lockout state
(`failed_logins`, `locked_until` — null when not locked) and `terms_accepted_at` (when a
[sign-up](../../guides/sign-in/signup-and-onboarding.md#terms-acceptance) accepted the terms) as well; missing list fields are not evidence
that those settings are false. Neither response exposes password hashes.
`password_hash` is an existing hash of a supported format
([formats](../../guides/migration/importing-users.md#password-hash-formats); else 400
`password_hash format is not supported`), verified as it is and replaced with bcrypt at the
user's next password sign-in; it skips the password policy and breach check, is stored as
given and never returned. `email_verified` (default false) records an already verified
email, which [domain join](../../guides/organizations/domain-join.md) trusts; `metadata` is
set at creation. Machine users accept none of `password_hash` and `email_verified`; organization
administrators cannot set them. On `/api/v1` both also need `iam:users:import`.
`POST /users/import` is also served on `/api/v1` with
`iam:users:write` and `iam:users:import`; each row has its own quota check and action, a duplicate is the row's
`CONFLICT`, and created users record `user.created` with `data.origin` `import`.
Non-empty passwords must follow the environment's
[password policy](../../guides/sign-in/password-policy.md) (default 12–72 bytes; 400
`PASSWORD_POLICY` with `details.rule`). Name cannot be
blank. `avatar_url` is an `https://` URL of at most 2048 characters without
credentials ([avatars](../../guides/organizations/user-profiles.md#avatars)). `locale` is a language tag such as `es` or `pt-BR` (`""` when unknown; [language](../../guides/organizations/user-profiles.md#language)). `username` is optional: 3–64 lowercase letters, digits, `.`, `_`, `-` (never `@`), unique in the environment; it is lowercased (`""` when none; [usernames](../../guides/organizations/user-profiles.md#usernames)). `external_id` is optional: your own identifier for the user, trimmed, at most 255 characters, unique in the environment, not a SCIM `externalId` and never in tokens (`""` when none; [external IDs](../../guides/organizations/user-profiles.md#external-ids)). Email is normalized by the service. Metadata is a JSON object, not an encoded JSON
string: at most 64 keys matching `^[a-zA-Z0-9_.-]{1,64}$`, 4 KiB per value,
32 KiB in total — `PATCH` replaces it whole, the `/metadata/:key` routes change
one key (see [metadata and profiles](../../guides/organizations/user-profiles.md)). Password is not a user PATCH field; use the challenge reset workflow.
`home_organization_id` names the organization that owns the record: its
[administrators](../../guides/organizations/organization-administration.md) may edit the
user (null when none).

### User states

`state` is derived on every read, never stored; `active` stays the only
switch that blocks sign-in. The first matching state wins:

| State | Meaning |
| --- | --- |
| `suspended` | `active=false` — an operator or API client deactivated the user |
| `locked` | the [password policy](../../guides/sign-in/password-policy.md) locked password sign-in (`locked_until` in the future) |
| `initial` | never signed in (`last_signed_in_at` is null): created, invited or provisioned and not used yet |
| `inactive` | signed in before but has no active membership in an active organization (removed, deprovisioned by SCIM, or the organization deactivated), so no sign-in can succeed |
| `active` | can sign in |

`last_signed_in_at` is set when a sign-in creates a session (password, email
code, passkey, federation, hosted and OAuth logins); impersonation and token
exchange do not change it. `GET /users?state=initial` lists users in one state;
another value is 400.

A user without a password can use linked federation, or OTP if enabled. Creation
does not establish membership or access. Email verification does not automatically
follow creation. Suspend rather than assuming deletion removes historical data;
use the `/permanent` endpoint only when the user's data must actually be erased
(e.g. a GDPR erasure request) — it deletes audit-relevant relationships, not
just the account.

## Organizations and memberships

| Method/path | Input | Success |
| --- | --- | --- |
| `POST /organizations` | `name` | 201 `{id}` |
| `GET /organizations` | List parameters; optional `user_id` (only organizations the user belongs to) | 200 page of `{id,name,active}` |
| `GET /organizations/:id` | Organization ID | 200 organization |
| `GET,PUT,DELETE /organizations/:id/metadata/:key` | Like the user metadata routes (same limits) | 200 value / 204; audited `organization.metadata_set` / `organization.metadata_deleted` |
| `PATCH /organizations/:id` | Update fields: `name`, `metadata`, `mfa_required`, `mfa_for_federated`, `allowed_factors` ([MFA policy](../../guides/sign-in/mfa.md#policy)), `allow_password`, `allow_email_code`, `allow_social`, `allow_passkey` ([sign-in methods](../../guides/sign-in/sign-in-methods.md#three-layers)), `domain_join`, `domain_join_group_id` ([join by verified domain](../../guides/organizations/domain-join.md); the group must be an operator-managed group of the organization, `""` clears it) | 204 |
| `POST /memberships` | `organization_id`, `user_id` | 201 |
| `GET /organizations/:organization/members` | Organization ID | 200 page |
| `PATCH /organizations/:organization/members/:user` | `sso_bypass` | 204; 400 for an empty patch |
| `DELETE /organizations/:organization/members/:user` | Organization/user IDs | 204 |

Members include `sso_bypass`: when true, the member may keep using password or
email-code login where the organization enforces SSO (break-glass; see
[federation](../../guides/enterprise/federation.md#enforcement)). They also
include [`profile_claims`](../../guides/organizations/user-profiles.md#profile-claims-in-member-lists):
the profile attributes the user schema releases as claims, by claim name.

Membership does not grant operator authority or API permissions. Removing one
organization's membership must not be used as a substitute for suspending a user
across the environment. Tenant data queries must match the token organization.

## Organization structure

Prefix these paths with `/organizations/:organization`:

| Method/path | Input or result |
| --- | --- |
| `GET /org-units`, `/positions`, `/position-assignments` | Structure collections (JSON read models) |
| `GET /org-units/:id` | Unit detail |
| `GET /org-units/:id/ancestors`, `/org-units/:id/descendants` | Hierarchy traversal |
| `GET /org-units/:id/delete-impact` | Inspect affected structure before deletion |
| `GET /tree`, `/org-chart` | Organization read models |
| `POST /org-units`, `PUT /org-units/:id` | `name`, `kind`, nullable `parent_id` |
| `DELETE /org-units/:id` | Remove unit |
| `PUT /members/:user/profile` | Nullable `org_unit_id`, `manager_id` |
| `POST /positions`, `PUT /positions/:id` | `name`, `code` |
| `DELETE /positions/:id` | Remove position |
| `POST /position-assignments` | `position_id`, `user_id`, nullable `org_unit_id` |
| `DELETE /position-assignments/:id` | Remove assignment |

Structure creates return 201 `{id}`; updates/deletes return 204. Referenced members
and units must belong to the organization. Parent/manager relationships cannot
introduce cycles. Structure collections are not the generic page contract. Job
titles and reporting relationships are descriptive, not authorization grants.

## Groups

Groups collect organization members so roles can be assigned once to many
people. Prefix these paths with `/organizations/:organization`:

| Method/path | Input | Success |
| --- | --- | --- |
| `POST /groups` | `name`, optional `description` | 201 `{id}` |
| `GET /groups` | List parameters; optional `user_id`, `connection_id`, `source` (`manual` or `directory`) filters | 200 page |
| `GET /groups/:group` | — | 200 group |
| `PATCH /groups/:group` | Optional `name`, `description` | 204 |
| `DELETE /groups/:group` | — | 204; also removes its members and role bindings |
| `GET /groups/:group/members` | List parameters | 200 page `{user_id,user_name,user_email,active,added_at}` |
| `POST /groups/:group/members` | `add` and/or `remove` user ID arrays (≤ 1000 total) | 204 |
| `GET /members/:user/groups` | List parameters | 200 page of the member's groups |

A group is `{id,name,description,connection_id,external_id?,member_count,created_at,updated_at}`.
Names are unique per organization, case-insensitive (409). Every added user must
be an active member of the organization (400); adding an existing member or
removing a non-member is a no-op. Removing a member from the organization, SCIM
deprovisioning and permanent user deletion also remove the user from its groups.
Groups do not nest.

Groups with a non-null `connection_id` are owned by a SCIM directory (see
[SCIM Groups](scim.md#group-resource)): PATCH, DELETE and member changes return
422; the directory manages them. Operators still decide which roles they carry.
Bind roles with `POST /group-role-assignments` (see
[authorization](applications-and-authorization.md#group-roles)).

## Domains

An organization claims the DNS domains it owns and proves control with a TXT
record. Prefix these paths with `/organizations/:organization`:

| Method/path | Input | Success |
| --- | --- | --- |
| `POST /domains` | `domain` | 201 domain (unverified, with the record to publish) |
| `GET /domains` | List parameters (`search` matches the domain) | 200 page |
| `GET /domains/:domain` | — | 200 domain |
| `POST /domains/:domain/verify` | — | 200 domain; 422 when the record is missing, 502 when DNS fails |
| `POST /domains/:domain/force-verify` | — | 200 domain, verified without DNS (method `manual`) |
| `DELETE /domains/:domain` | — | 204; releases the claim; 422 if it is the last verified domain while SSO is enforced |

A domain is `{id,organization_id,domain,verified,verified_at,verified_by,verification_method,verification:{type,name,value},created_at}`.
Input is normalized: lowercased, trailing dot removed, internationalized names
converted to punycode (`bücher.example` → `xn--bcher-kva.example`). Wildcards,
bare public suffixes (`com`, `co.uk`), single labels and names over 253
characters are rejected (400). Subdomains are separate claims.

A domain belongs to at most one organization per environment, verified or not
(409). To verify, publish a TXT record named `verification.name`
(`_iamkit-challenge.<domain>`) with value `verification.value`
(`iamkit-verification=<token>`), then call `verify`; the check runs only when
requested and is never repeated, so removing the record later does not
unverify. Verifying an already verified domain returns it unchanged.
Force-verify is for ownership confirmed out of band; both paths are audited
with their method. Viewers can read domains but not change them.

Verified domains restrict SCIM adoption when a connection uses
`adopt_scope: "verified_domains"` (see [SCIM](scim.md#existing-users)), and
route email discovery, just-in-time provisioning and SSO enforcement for the
organization's federation connections (see [federation](../../guides/enterprise/federation.md#organization-sso)).

## Invitations

Invite a person by email into an organization. Prefix these paths with
`/organizations/:organization`:

| Method/path | Input | Success |
| --- | --- | --- |
| `POST /invitations` | `email`, `role_ids?`, `group_ids?`, `locale?` (language of the email and of the account it creates) | 201 issued invitation (token shown once) |
| `GET /invitations` | List parameters; `search` matches the email; `status` = `pending`\|`accepted`\|`revoked`\|`expired` | 200 page |
| `GET /invitations/:invitation` | — | 200 invitation |
| `POST /invitations/:invitation/resend` | — | 200 issued invitation with a new token and expiry; 422 once accepted or revoked |
| `DELETE /invitations/:invitation` | — | 204; idempotent; 422 once accepted |

An invitation is `{id,organization_id,email,role_ids,group_ids,locale,inviter,expires_at,accepted_at,accepted_user_id?,revoked_at,created_at,status}`.
`status` is derived, never stored. Create and resend also return `token`,
`link` (the delivery config's `invitation_url` with the token, else IAMKit's
hosted page `https://IAMKIT_HOST/hosted/invite?token=…`) and `delivery`:
`sent`, `failed` (the email provider or webhook rejected it; the invitation is
still valid, share the link yourself) or `skipped` (no email delivery is
configured for the environment, nor globally; share the link yourself).
Only a SHA-256 hash of the token is stored; it cannot be shown again.

Rules: email is normalized (trimmed, lowercased); up to 50 roles and 50 groups.
Roles must exist in the environment and groups must be operator-managed groups
of the organization (directory groups are rejected), otherwise 422. Inviting an
active member returns 409; so does a second pending invitation for the same
email (resend or revoke the first). Expired pending invitations are revoked
automatically when the email is invited again. Inactive organizations cannot
invite (422). Invitations expire after 7 days; resend restarts the clock and
invalidates the previous token. Viewers can read invitations but not change them.

The invitee accepts through the public [identity API](identity.md#invitations).
Erasing a user permanently also deletes invitations addressed to or accepted by
them.

**Verify (invitations):** invite a test address, confirm the webhook received the
token, preview and accept it, then accept again (401) and read the invitation
back as `accepted`.

**Verify (domains):** add a domain, call `verify` before publishing the record (422), publish
it, verify again (200, `verification_method: "dns"`), then try to claim it from
another organization (409).

**Verify:** create a user and membership, read both back, then attempt login before
creating a resource grant: it must fail. Complete the
[first application](../../start/first-application.md) workflow for permitted access.

Source: `user/adapters/userhttp/handler.go`, `user/user.go`,
`organization/adapters/orghttp/{handler,structure,groups,domains}.go`, `organization/adapters/orgdns`, `invitation/adapters/invhttp` and domain types under
`internal/iam/`.

## API keys

Self-service [API keys](../../guides/machines/api-keys.md) for users and
organizations, and the environment policy. Also served on `/api/v1` with
`iam:api-keys:read`/`iam:api-keys:write`. Machine keys are made under
`/users/:id/api-keys` above.

| Method/path | Input | Success |
| --- | --- | --- |
| `GET /api-keys` | List parameters (`search` matches the name); optional `owner_type` (`user`\|`organization`\|`machine`), `organization_id`, `user_id`, `resource_id`, `state` (`active`\|`revoked`\|`expired`) | 200 page of keys |
| `GET /api-keys/:key` | Key ID | 200 key; 404 unknown |
| `POST /api-keys` | Organization keys: `organization_id`, `resource_id`, `name`, `permissions` (non-empty, inside the resource's organization allowlist and what the organization reaches), optional `expires_in` (`1h`–`8760h` or `never`, omitted = `never`) | 201 key plus `value` (`ik_key_…`, shown once); 403 `API_KEYS_DISABLED`; 400 `expires_in` over `max_ttl_days`; 422 outside the allowlist or `API_KEY_LIMIT_REACHED`; audited `api_key.created` |
| `DELETE /api-keys/:key` | Key ID | 204, also when already revoked; sessions exchanged from it end; audited `api_key.revoked` |
| `GET /api-key-policy` | — | 200 `{user_keys,organization_keys,max_ttl_days,max_per_user,max_per_organization,updated_at}`; the defaults when none is saved |
| `PUT /api-key-policy` | The same fields without `updated_at` (`max_ttl_days` 1–365 or null, `max_per_user` 1–100, `max_per_organization` 1–500) | 200 policy; audited `api_key_policy.updated` |

A key is `{id, environment_id, owner:{type, user_id?}, organization_id,
application_id? (machine keys), resource_id, name, permissions (null = a machine
key's "all"), obfuscated_value, expires_at, expires (false = never), last_used_at,
revoked_at, created_by:{kind,id}, created_at, state, user_name?, organization_name?,
application_name?, resource_name?}`. The value is never returned again.

