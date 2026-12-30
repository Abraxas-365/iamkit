# Let customers administer their organization

In a B2B product your customers want to manage their own people: invite
colleagues, give them roles, suspend someone who left, connect their
company's SSO. IAMKit lets an organization's own administrators do that
through `/api/v1/environments/:environment/organizations/:organization/admin`,
limited to their organization, without operator access or an environment-wide
`iam:*` token.

## How it works

1. **Permissions.** Every environment's IAM resource (prefix `iam`) carries
   organization-bound permissions:

   | Permission | Allows |
   | --- | --- |
   | `iam:org:read` | Read the organization, its domains and SSO connections |
   | `iam:org:settings:write` | Change the name, MFA policy, sign-in methods and [domain join](domain-join.md) |
   | `iam:org:members:read` | List members, home users, invitations |
   | `iam:org:members:write` | Remove members, set a member's SSO bypass |
   | `iam:org:users:write` | Create home users; edit, suspend, reactivate and unlock them |
   | `iam:org:roles:read` | List assignable roles and members' roles |
   | `iam:org:roles:assign` | Assign and remove roles (see the rules below) |
   | `iam:org:invitations:write` | Invite, resend and revoke invitations |
   | `iam:org:domains:write` | Add, verify and remove domains |
   | `iam:org:sso:write` | Create, change and disable the organization's SSO connections, and issue and revoke its SCIM directory tokens |
   | `iam:org:audit:read` | Read the organization's audit events and audit-log events; this permission (or log-stream write) also reads its log streams |
   | `iam:org:log-streams:write` | Create and manage the organization's audit-log streams |
   | `iam:org:resources:read` | List the resources the organization owns, their grants, and the grants it received |
   | `iam:org:resources:write` | Grant the organization's own resources to other organizations |
   | `iam:org:api-keys:read` | List the organization's [API keys](../machines/api-keys.md) and its members' user keys |
   | `iam:org:api-keys:write` | Create and revoke organization API keys, revoke members' user keys |

2. **Built-in roles.** Every IAM resource has five roles you cannot change or
   delete (they list with `system_role` set, and show as *Built-in* in the
   console):

   | Role (`system_role`) | Permissions |
   | --- | --- |
   | Organization owner (`org_owner`) | All `iam:org:*` |
   | Organization viewer (`org_viewer`) | `iam:org:read`, `iam:org:members:read`, `iam:org:roles:read` |
   | User manager (`org_user_manager`) | Read, members read/write, users write, roles read/assign, invitations write |
   | Settings manager (`org_settings_manager`) | Read, settings write, domains write, SSO write (assign `iam:org:log-streams:write` separately to manage log streams) |
   | Resource manager (`org_resource_manager`) | Read, resources read/write |

   You may also create your own IAM-resource roles with any subset of the
   `iam:org:*` permissions.

3. **Tokens.** Give a customer's first administrator the owner role in their
   organization with the ordinary role-assignment API
   (`POST /management/v1/environments/:environment/role-assignments` with
   `organization_id`, `user_id` and the owner `role_id`). Then link your admin
   application to the IAM resource (`POST /application-resources`) and let the
   user sign in to that organization for the IAM resource (hosted login,
   OAuth, or `/identity/v1/login` with `resource_id` = the IAM resource). The
   access token carries the user's `iam:org:*` permissions for that
   organization. Operators and management keys are unaffected.

A request succeeds only when the token was issued **in the path's
organization** and holds the route's permission. Machine tokens and
impersonated sessions are refused, and the environment-wide
`iam:members:*`/`iam:users:*` routes still need their own permissions.

## Hosted portal

If you would rather not build these screens, turn on the **organization
admin portal**: a page IAMKit hosts at `/org-admin/<environment>` where your
customers' administrators manage their organization — members, home users,
invitations, roles, domains, single sign-on, resources, branding, password
rules, API keys and activity — using exactly the routes below.

```bash
iam org-admin-portal enable   # prints the link to share
iam org-admin-portal get
iam org-admin-portal disable
```

(Console: **Hosted login → Organization admin portal**; API:
`GET`/`PUT`/`DELETE /management/v1/environments/:environment/org-admin-portal`,
audited `org_admin_portal.enabled` / `org_admin_portal.disabled`.)

The portal is **off per environment** until an operator enables it. Before
sharing its URL, create or choose an IAM-resource role with the required
`iam:org:*` permissions and assign it to an administrator in the target
organization.

- **Sign-in.** Turning it on registers IAMKit's own public OAuth client
  (hosted login, authorization code + PKCE, refresh tokens) on the IAM
  resource, with the portal's callback as its only redirect URI. It shows in
  the OAuth client list with `system` = `org_admin` and cannot be edited or
  disabled there (409). The portal discovers it through the public
  `GET /identity/v1/org-admin/:environment` (`client_id`, `environment_id`,
  `url`; 404 when off). Users sign in through the hosted pages with the
  environment's methods, MFA and branding; add `?organization_id=ORG_ID` to
  the link to go straight to that organization.
- **What they see.** The portal reads the token's `iam:org:*` permissions to
  hide pages and buttons the token cannot use; the server checks every
  request again. A member without any `iam:org:*` permission is told to ask
  an owner.
- **Tokens** stay in the browser tab (`sessionStorage`), never in cookies;
  the page sends a strict CSP (`script-src 'self'`, no framing, no referrer).
- **Turning it off** deactivates the client and ends every portal session at
  once (refresh tokens stop working; access tokens already issued last until
  they expire, as usual). Turning it back on reuses the same client. The
  `/admin` API keeps working for your own app either way.

```go
portal, err := iamclient.New(baseURL, managementKey).Environment(envID).EnableOrgAdminPortal(ctx)
fmt.Println(portal.URL) // share with organization administrators
```

## Setup links

A customer's IT administrator often has no IAMKit account and should not need
one just to connect their identity provider. A **setup link** is an expiring
URL that opens the portal in *setup mode*: only the pieces the link was
created for, no sign-in.

- **Create.** An operator (console → organization → *Setup links* → *Create
  setup link*; `POST …/organizations/:organization/setup-links` on the
  management API, or on `/api/v1` with `iam:orgs:write`; `iam organizations
  setup-link create ORG_ID --intent sso --intent domains --expires-in 72h`;
  `iamclient.Environment.CreateSetupLink`) or an organization **owner** in the
  portal (*Setup links*) picks the **intents**: `sso` (SAML, OIDC and LDAP
  connections, with the service-provider details to give the identity
  provider), `directory` (SCIM tokens), `domains` (add and verify) and `log_streams` (the organization's [log streams](../platform/log-streams.md#organization-administrators)). The
  default lifetime is 7 days, the maximum 30; an organization holds at most 50
  live links.
- **The URL** is `<issuer>/org-admin/<environment>/setup#ik_setup_…`. The
  secret is in the fragment, so it never reaches a server log or `Referer`; the
  page removes it from the address bar at once. It is returned **once**; only
  its hash is stored. `GET` lists links (intents, expiry, revoked, last used)
  and `DELETE …/setup-links/:link` revokes one.
- **Exchange.** The page posts the secret to the public `POST
  /identity/v1/org-admin/setup` (`{"token"}`), which answers `{access_token,
  token_type, expires_in, environment_id, organization_id, intents,
  organization_name}`: an opaque `ik_setupsess_…` bearer (one hour, never past
  the link's expiry), kept in the tab's `sessionStorage`. Unknown, expired and
  revoked links are one uniform 401; the endpoint is rate limited. Each
  exchange is audited as `org_setup_link.used`.
- **What the bearer can do.** It works only on this organization's `/admin`
  routes and holds the permissions of its intents: `sso` and `directory` →
  `iam:org:read` + `iam:org:sso:write`; `domains` → `iam:org:read` +
  `iam:org:domains:write`; `log_streams` → `iam:org:read` + `iam:org:log-streams:write` (streams, not the audit log). Everything else (members, users, roles,
  invitations, resources, branding, password policy, events, setup links) is
  403. Revoking or expiring the link ends its sessions at once, and so does
  deactivating the organization (its links and bearers are then a uniform 401).
- **SCIM tokens from a setup link.** The `directory` intent cannot adopt existing
  members (`adopt_existing_members: true` is 400) nor issue a token without
  expiry (`expires_in` is at most `8760h`; `never` is 400). Administrators with
  the owner role keep both options.
- **Who may create links in the portal.** Only accounts holding every
  `iam:org:*` permission (the owner role). `GET`/`POST`/`DELETE /admin/setup-links`
  answer 403 to anyone else, including setup bearers.
- **Audit.** `org_setup_link.created`, `.used` and `.revoked` events; the
  actor of `.used` and of everything done with the bearer has `actor_kind`
  `setup_link` (`actor.id` = the link), shown as *Setup link* in the activity
  pages.

## API keys

Organization administrators manage the organization's
[API keys](../machines/api-keys.md) themselves: the portal's **API keys** page
(tabs *Organization* and *Members*) or `…/admin/api-keys`. An *organization key*
belongs to the organization, not to the person who made it, so it keeps working
when they leave; a member's *user key* is listed too and can be revoked, but
administrators cannot create one.

- **Prerequisites.** An operator enables organization keys in the environment's
  [API key policy](../machines/api-keys.md#1-enable-the-kinds-in-the-policy) and
  lists, per resource, the permissions organization keys may hold. Without
  both, the page is empty and creating answers 403 `API_KEYS_DISABLED` or 422.
- **Granter rule.** An administrator can only give a key permissions they hold
  themselves (the rule [roles](#rules-that-stop-escalation) follow), and only
  permissions inside the resource's allowlist and what the organization can
  reach on it. `GET /api-keys/options` lists, per resource, exactly what the
  caller may offer; the portal's create form is built from it.
- **Machine users are not here.** `…/admin/users` leaves machine users out and
  answers 404 for them, and `…/admin/api-keys` never lists machine keys: machine
  users and their keys stay with operators.
- **Setup links cannot create keys.** A setup bearer has no user; the intents do
  not include API keys and `…/admin/api-keys` answers 403 to it.
- **Audit.** `api_key.created` and `api_key.revoked`, actor the administrator.

## Rules that stop escalation

- **Roles.** Administrators assign or remove roles of the IAM resource
  whose every permission they hold themselves, and roles of resources the
  organization owns or was granted (see below; `GET /roles` marks them
  `granted`). Only an owner assigns, removes
  or acts on the owner role. Invitations follow the same check for their
  `role_ids` and the roles carried by their `group_ids`.
- **Connection groups.** The groups a connection signs people into (`jit_group_id`,
  `signup_group_id` and the `group_id` of every `group_mappings` entry) follow the
  same check on create and update, for every administrator and for setup links:
  a group carrying a role the caller could not assign is refused with 403. A
  setup link holds only `iam:org:read` and `iam:org:sso:write`, so it can name
  groups without roles but not groups carrying owner or IAM-resource roles.
- **Owners.** An owner cannot be removed from the organization, suspended or
  edited by a non-owner, and the last owner (directly assigned) cannot lose the
  role, leave or be suspended (422).
- **Home users.** Changing a user's record (name, username, avatar, phone,
  suspension, unlock) requires the user's `home_organization_id` to be the
  organization: users shared with other organizations stay under your control.
  A user is homed in an organization when an organization administrator
  creates it, when an invitation creates it, when an organization SSO
  connection provisions it, when SCIM creates it, or when an operator sets
  `home_organization_id` (`POST`/`PATCH /users`, `iam users create|update
  --home-organization`, or *Make home organization* in the console).
  Environments upgraded from earlier versions homed each user with exactly one
  membership.
- **What stays with operators.** Administrators cannot set the
  organization's `active` flag or metadata, user metadata, a connection's
  `secret_env` (it would read server environment variables; send a sealed
  `client_secret` instead) or another organization as a connection's signup
  target, and cannot see or change other organizations' users, invitations,
  domains or connections (404). Of a user's profile they read only
  [`profile_claims`](user-profiles.md#profile-claims-in-member-lists), never
  `profile` or `metadata`.

## Resource grants (vendor organizations)

When one organization ships an API to others — a vendor selling its product
to customer organizations — an operator makes it the resource's owner and
requires a grant:

```bash
iam resources access RESOURCE_ID --owner VENDOR_ORG_ID --require-grant
```

(`PUT /management/v1/environments/:environment/resources/:id/access` with
`owner_organization_id`, `require_grant`.) From then on only the owner and
organizations holding a **resource grant** get tokens, roles and permissions
for that resource. A grant names the organization and, optionally, the roles
it may use (`role_ids`; `null` = every role, current and future; `[]` = only
operators' direct permission grants). Without `require_grant` the resource
stays open to every organization, as before; ownership then only lets the
owner's administrators manage grants in advance.

The owner's administrators with `iam:org:resources:write` (the *Resource
manager* role) grant it themselves through `PUT /resource-grants`. The portal finds
the other organization by its whole verified domain; organizations are never
listed to each other, and a partial domain finds nothing. Operators
use the management API, `iam resources grants set`, or the resource's page in
the console. The granted organization's administrators then assign the
granted roles to their members like any other role. Narrowing a grant,
revoking it, changing the owner or turning `require_grant` on ends the
sessions for the resource of organizations that lost access (their refresh
tokens stop working); existing access tokens remain valid until they expire.
The IAM resource can be neither owned nor granted.

## Routes

All under `/api/v1/environments/:environment/organizations/:organization/admin`;
request and response bodies are the management API's.

| Route | Permission |
| --- | --- |
| `GET /`, `PATCH /` | `iam:org:read`, `iam:org:settings:write` |
| `GET /members`, `PATCH /members/:user` (`sso_bypass`), `DELETE /members/:user` | `iam:org:members:read`, `iam:org:members:write` |
| `GET /users` (home users, `?state=`), `GET /users/:user` (any member) | `iam:org:members:read` |
| `POST /users`, `PATCH /users/:user`, `POST /users/:user/deactivate`, `/reactivate`, `/unlock` | `iam:org:users:write` |
| `GET /login-clients` (the OAuth clients an IdP-initiated sign-in can land on) | `iam:org:sso:write` |
| `GET /roles`, `GET /members/:user/roles` | `iam:org:roles:read` |
| `POST /role-assignments` (`user_id`, `role_id`), `DELETE /role-assignments/:user/:role` | `iam:org:roles:assign` |
| `GET /invitations`, `POST /invitations`, `POST /invitations/:invitation/resend`, `DELETE /invitations/:invitation` | `iam:org:members:read`, `iam:org:invitations:write` |
| `GET /domains`, `POST /domains`, `POST /domains/:domain/verify`, `DELETE /domains/:domain` | `iam:org:read`, `iam:org:domains:write` |
| `GET /groups` (the organization's operator-managed, non-SCIM groups: the targets of `group_mappings`) | `iam:org:read` |
| `GET /connections`, `GET /connections/:connection`, `POST`, `PATCH /connections/:connection` (`group_mappings` may only name groups of the caller's organization; `profile_mapping` only [attributes you opened](user-profiles.md#attributes-from-identity-providers)), `DELETE /connections/:connection`, `POST /connections/:connection/enable` (re-enables a disabled connection as it was; 403 for operator `secret_env` connections) | `iam:org:read`, `iam:org:sso:write` |
| `GET /directories` (the organization's [SCIM](../enterprise/scim-provisioning.md#self-service-for-organization-admins) tokens, never their secrets, plus `scim_url`), `POST /directories` (`name`, optional `expires_in`, `adopt_existing_members`, `adopt_scope`, `map_phone`; 201 with the `secret` once), `DELETE /directories/:credential` (204; another organization's credential is 404), `PUT /directory-connections/:connection/profile-mapping` (`profile_mapping`; 204) | `iam:org:read`, `iam:org:sso:write` |
| `GET /profile-attributes` (the [profile attributes](user-profiles.md#attributes-from-identity-providers) connections may fill: `name`, `title`, `description`, `types`) | `iam:org:read` |
| `GET /setup-links`, `POST /setup-links` (`intents`, optional `expires_in`; 201 with the `url` once), `DELETE /setup-links/:link` ([setup links](#setup-links); owners only) | every `iam:org:*` permission |
| `GET /api-keys` (organization keys and members' user keys, never machine keys; filters `owner_type`, `user_id`, `resource_id`, `state`), `GET /api-keys/:key`, `GET /api-keys/options` ([API keys](#api-keys)) | `iam:org:api-keys:read` (`options`: `iam:org:api-keys:write`) |
| `POST /api-keys` (organization key; a person only, never a setup bearer), `DELETE /api-keys/:key` (organization keys and members' user keys; 204) | `iam:org:api-keys:write` |
| `GET /events` (`?action=` prefix) | `iam:org:audit:read` |
| `GET /audit-logs`, `GET /audit-logs/export?format=ndjson\|csv` (the organization's [app audit log](../audit-logs.md#organization-administrators); `organization_id` is always the caller's), `GET /audit-logs/parties?role=actor\|target` (names to filter by) | `iam:org:audit:read` |
| `GET /log-streams`, `GET /log-streams/:id`, `GET /log-streams/:id/deliveries` | `iam:org:audit:read` or `iam:org:log-streams:write` |
| `POST /log-streams`, `PATCH`/`DELETE /log-streams/:id`, `POST /log-streams/:id/test`, `/enable`, `/rotate-secret`, `/deliveries/:delivery/retry` ([organization log streams](../platform/log-streams.md#organization-administrators): audit logs only; secrets shown once) | `iam:org:log-streams:write` (the built-in `org_owner` role has it; sessions issued before the upgrade get it at their next sign-in) |
| `GET /branding`, `PUT /branding`, `DELETE /branding` ([organization branding](../applications/hosted-login.md#organization-branding): sign-in pages, invitation pages and emails) | `iam:org:read`, `iam:org:settings:write` |
| `GET /password-policy`, `PUT /password-policy`, `DELETE /password-policy` ([requirements](../sign-in/password-policy.md) that only tighten the environment's) | `iam:org:read`, `iam:org:settings:write` |
| `GET /resources` (owned), `GET /resource-grants` (`?resource_id=`), `GET /granted-resources` (received) | `iam:org:resources:read` |
| `PUT /resource-grants` (`resource_id` owned, `organization_id`, `role_ids`), `DELETE /resource-grants/:grant`, `GET /organization-lookup?domain=` (the other organization with that verified domain, `{"items": []}` when there is none) | `iam:org:resources:write` |

## Audit

Every audit event records `actor_kind` (`operator`, `user`,
`service_account`, `directory`, `setup_link`, `machine` or `system`) and the `organization_id` its target lies in.
`GET /events` returns the organization's events, newest first; operator
actors appear without their email. Operators see both fields in
`GET /audit-events`, and the console marks end-user actors.

## SDK

```go
admin := apiclient.New(baseURL, userAccessToken).Environment(envID).OrgAdmin(orgID)
created, err := admin.CreateUser(ctx, apiclient.CreateOrgUser{Email: "ana@acme.io", Name: "Ana"})
err = admin.AssignRole(ctx, created.ID, viewerRoleID)
events, err := admin.Events(ctx, "user.")
grant, err := admin.PutResourceGrant(ctx, apiclient.ResourceGrant{ResourceID: resourceID, OrganizationID: customerOrgID})
name := "Acme Corp"
_, err = admin.SaveBranding(ctx, apiclient.OrgBranding{DisplayName: &name}) // nil fields inherit
_, err = admin.SetPasswordPolicy(ctx, apiclient.OrgPasswordRequirements{MinLength: 16})
options, err := admin.APIKeyOptions(ctx)                      // what this admin may offer
key, err := admin.CreateAPIKey(ctx, apiclient.NewAPIKey{
    ResourceID: resourceID, Name: "warehouse sync", Permissions: []string{"invoices:read"},
})
fmt.Println(key.Value) // ik_key_…, shown once
err = admin.RevokeAPIKey(ctx, key.ID)
```

Source: `internal/iam/orgadmin`, `internal/server/api.go`,
`frontend/src/org-admin`, `migrations/001_initial.up.sql`,
`tests/e2e/org_admin_test.go`,
`tests/e2e/org_admin_portal_test.go`,
`tests/e2e/resource_grants_test.go`, `tests/e2e/setup_links_test.go`, `tests/e2e/organization_branding_test.go`.
