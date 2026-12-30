# OIDC federation

Use federation when an external provider authenticates your users. It is separate
from registering OAuth clients that obtain tokens from IAMKit. There are two
kinds of connection:

- **Organization connections** (`organization_id` set) are enterprise SSO for
  one tenant, e.g. Acme's Entra ID or Okta. They add email discovery,
  just-in-time (JIT) provisioning, a default group and optional enforcement.
  OIDC/OAuth client secrets and LDAP bind passwords, when supplied, are stored
  encrypted; SAML has no client secret.
- **Environment connections** (no `organization_id`) serve every
  organization: [social login](social-login.md) with Google, Microsoft,
  GitHub or Apple, optionally with sign-up and linking by verified email, or
  explicitly linked users only.

Provider-specific setup guides (Okta, Microsoft Entra ID, Google Workspace and
more), a guided wizard and **Test connection** are in [Identity provider setup
guides](idp-guides.md).

Every connection has a `provider`: a preset (`google`, `microsoft`, `github`,
`apple`) whose issuer and endpoints IAMKit knows, or `oidc` (default) for any
OpenID Connect provider with an `issuer`. Organizations whose identity
provider speaks SAML 2.0 use a `saml` connection instead — see
[SAML single sign-on](saml.md). Organizations with an LDAP directory or
Active Directory use an `ldap` connection — see [LDAP](ldap.md). Presets work for both kinds, e.g. an
organization's Google Workspace or Entra tenant.

For an organization connection, verify a domain first, create or choose an
operator-managed group only if JIT users need initial roles, and keep
`enforcement: "optional"` until a real sign-in succeeds. In the console this is
**Sign-in providers → Organization SSO**.

Prerequisite for both: the exact callback
`${JWT_ISSUER}/identity/v1/federation/callback` (`callback_url` on the
connection detail) registered at the provider with a server-side client
secret, and for `oidc` an HTTPS issuer.

## Organization SSO

1. Set `IAMKIT_ENCRYPTION_KEY` when this connection stores a client secret;
   SAML needs no client secret (see [configuration](../../reference/configuration.md#encryption-key)).
2. Verify at least one domain of the organization (Members → Domains, or
   [domain API](../../reference/api/users-and-organizations.md#domains)). JIT and
   enforcement act only on emails in the organization's verified domains.
3. Optionally create an operator-managed group bound to roles (Members → Groups)
   so new users get access on their first login.
4. Create the connection:

   ```http
   POST /management/v1/environments/ENV_UUID/federation-connections
   {"organization_id":"ORG_UUID","name":"Acme Entra","issuer":"https://login.microsoftonline.com/TENANT/v2.0",
    "client_id":"CLIENT_ID","client_secret":"CLIENT_SECRET","jit_group_id":"GROUP_UUID"}
   ```

   `jit_provisioning` defaults to `true`; `enforcement` defaults to `optional`.
   The secret is never returned; detail shows `secret_source: "sealed"`.
5. Test a login, then optionally `PATCH` `{"enforcement":"enforced"}`.

Existing users must already belong to the organization for an organization
connection to link them by email. Before switching enforcement on, verify the
domain, make a test member able to reach the linked application/resource, and
confirm that the chosen default or mapped group grants only the intended roles.

### Discovery

Your login screen asks for the email first and calls
`POST /identity/v1/discover` with `{environment_id,email}`:

```json
{"method":"sso","organization_id":"ORG_UUID","connection_id":"CONN_UUID","required":true}
```

`method: "sso"` means start federation with that connection and organization;
`"password"` means show the password (or email code) form. The answer depends
only on the email's domain, never on whether an account exists, so it cannot be
used to enumerate users. It is rate limited per IP.

### Just-in-time provisioning

On the first login through an organization connection with an unlinked subject,
IAMKit:

1. requires an `email` claim whose domain is verified by the organization and
   rejects `email_verified: false` (an absent claim is accepted, since some
   enterprise providers omit it);
2. adopts the active local user with that email, or creates one (no password,
   email marked verified, name from the `name` claim);
3. links the provider subject (identity `origin: "jit"`), adds an active
   membership if there is none, and joins the default group if set.

A membership the operator deactivated is not re-activated. Without a default
group the account is created but has no roles, so the login is refused with
403 until access is granted. Later logins use the linked subject only; the
email claim is not consulted again. Only operator-managed groups (not SCIM
directory groups) can be the default group. With `jit_provisioning: false`,
users must be linked explicitly as for environment connections, unless
`link_email` is on.

### Group mapping

An organization connection can keep group membership in step with the identity
provider. `group_mappings` is a list of `{value, group_id}`: the IdP group
`value` (a group name, DN or object ID, exactly as the provider sends it,
case-sensitive) and the organization group it stands for.

```bash
iam federation update $CONN \
  --group-mapping "Engineering=$ENG_GROUP" --group-mapping "cn=ops,ou=groups,dc=acme,dc=com=$OPS_GROUP"
```

At **every** sign-in through the connection (after the account is found,
linked or provisioned), in the same transaction as the sign-in, IAMKit
reads the groups the provider sent and, for the **mapped** groups only:

- adds the user to the group when its value is among the provider's groups;
- removes the user from the group when it is not.

Groups the connection does not map are never touched, so manual or SCIM
membership, and groups mapped by another connection, stay as they are. The
user must be an active member of the organization (a just-in-time
provisioned user is one); otherwise nothing changes. Because
`group_members` feeds the effective roles, the next token reflects the new
membership. A user left without any access by the sync gets the usual 403 and
no token; sessions already open keep the permissions they were issued with
until they refresh or end. Each change emits `group.members_changed`
(subject = the group, `data.source` `sso`, `data.change` `added` or
`removed`, `data.connection_id`). Without mappings sign-in behaves as before,
and the [default group](#just-in-time-provisioning) of JIT keeps working.

Where the groups come from depends on the provider:

| Provider | Setting | Default |
| --- | --- | --- |
| OpenID Connect (`oidc`, `google`, `microsoft`, `gitlab`) | `options.groups_claim`: an ID token claim holding an array of strings or one string | `groups` |
| SAML | `options.attributes.groups`, an attribute matched by `Name` or `FriendlyName` with **all** its values ([SAML](saml.md)) | `groups`, `memberOf`, then the Microsoft groups claim |
| LDAP | `options.attributes.groups`, usually `memberOf` ([LDAP](ldap.md)) | `memberOf` |
| OAuth 2.0 (`oauth2`) | `options.claims.groups`: a dotted path in the user info JSON | none |

The values are trimmed, empty ones dropped, each is at most 512 characters,
duplicates are removed and at most 200 are read. Providers that send many
groups (Entra ID overage) must be configured to send them in the token or
assertion; IAMKit does not call Microsoft Graph.

Rules for `group_mappings`: only organization connections have them (400
otherwise), at most 100 per connection, each `value` 1–512 characters, and
each `group_id` must be an operator-managed group of the connection's
organization: unknown groups and groups owned by a SCIM directory are
refused (400). On update, omitting `group_mappings` keeps them and `[]`
clears them; changes are audited in the `connection.updated` event
(`data.group_mappings`). Actions of type `post_federation` receive the
provider's groups in `identity.groups` (read-only). Organization
administrators manage the same list from the [portal](../organizations/organization-administration.md).

### Profile attributes

An organization connection can also fill attributes of the user's
[profile](../organizations/user-profiles.md#attributes-from-identity-providers),
such as the department. `profile_mapping` names, for each profile attribute, the
provider's attribute it is read from:

```bash
iam federation update $CONN --map-attribute department=departmentNumber --map-attribute title=title
```

Only attributes the [user schema](../organizations/user-profiles.md#profile-attributes-and-the-user-schema)
marks `"x-iamkit-idp": true` can be mapped (400 otherwise), so nothing is filled
until an operator opens an attribute. What to write as the source:

| Provider | Source |
| --- | --- |
| SAML | An attribute's `Name` or `FriendlyName` |
| LDAP | An attribute name (not an OID); attributes that hold credentials are refused |
| `oidc`, `google`, `microsoft`, `gitlab` | A claim of the ID token |
| `oauth2` | A dotted path in the user info JSON, such as `data.department` |
| `github`, `github_enterprise`, `apple` | None: they take no mapping |

At **every** sign-in through the connection, in the same transaction, IAMKit
stores the mapped values:

- The provider's text is converted to the attribute's type (`"42"` for an
  integer, `"true"` for a boolean, one value for a list).
- A mapped attribute the provider does not send, or sends with a value the
  schema refuses, is **cleared**, so nobody keeps the department they left. A
  refused value never blocks the sign-in; the event names it in `data.skipped`,
  at every sign-in until it is fixed.
- Only the connection of the user's **home organization**, where they must be an
  active member, writes the profile. Signing in to another organization leaves
  it alone.
- For a user that a [SCIM directory](scim-provisioning.md#profile-attributes) of
  the same organization provisioned, the directory decides the attributes it
  maps and SSO does not, while the directory has a live token.

A change emits `user.profile_synced` with attribute names, never values. On
update, omitting `profile_mapping` keeps it and `{}` clears it; clearing keeps
the values already stored. Organization administrators manage the mapping from
the [portal](../organizations/organization-administration.md).

### Linking members by email

`"link_email": true` on an organization connection links, without JIT, an
unlinked subject to the **existing member** whose email the provider sends,
when that email is on one of the organization's verified domains and is not
`email_verified: false`. Nobody is created and no membership is added: a
non-member, an unknown email or another domain gets 401. The identity has
`origin: "email"` and the link is audited `federation.email`. With JIT on as
well, JIT's adopt-or-create applies instead.

`"update_profile": true` refreshes a linked user's name and avatar at every sign-in, and
their email when it changes to another verified-domain address and the
account is passwordless and not SCIM-managed (see
[social login](social-login.md#keeping-profiles-in-sync)).

Organization SSO also accepts `"provider":"gitlab"` with `options.base_url`
for a company's self-managed GitLab.

### Enforcement

With `enforcement: "enforced"`, password and email-code login in that
organization are refused with 403 code `SSO_REQUIRED` for emails in the
organization's verified domains. The check is per organization: the same user
may still use a password in another organization that does not enforce SSO.
Emails outside the verified domains (contractors, guests) are unaffected.
Password reset is not blocked, so a reset password simply stays unusable there.

If the provider cannot be reached or its discovery document is unusable, the
start fails with 502 code `PROVIDER_UNAVAILABLE` (the cause is logged, never
returned); hosted sign-in pages tell the user the SSO provider is not
responding. Check the issuer URL, DNS and outbound HTTPS — sealed-secret
connections only reach public addresses (in development,
[`IAMKIT_ALLOW_PRIVATE_DELIVERY`](../../reference/configuration.md#private-delivery-addresses-development-only)
lifts this).

Break-glass: `PATCH /organizations/:organization/members/:user` with
`{"sso_bypass":true}` (console: key icon on Members) lets that member keep
using a password. Keep at least one administrator with the bypass before
enforcing, in case the provider is unavailable.

An organization can have one enforced connection. The last verified domain of
an organization with an enforced connection cannot be deleted (422); set
enforcement to `optional` first.

### Rotation and security

`PATCH` `{"client_secret":"…"}` replaces the stored secret (and converts an
environment-variable connection to an encrypted one). To rotate the encryption
key itself, see [configuration](../../reference/configuration.md#encryption-key).

Because any operator may type an issuer URL, IAMKit refuses to contact
providers on private, loopback, link-local or shared addresses for connections
with stored secrets, and requires every provider endpoint to be HTTPS.

## Environment connections

For social login with sign-up and email linking, follow
[social login](social-login.md). Without either, users must be linked
explicitly:

1. Configure `FEDERATION_CREDENTIAL_BINDINGS` and the referenced
   `IAMKIT_PROVIDER_*` variable; see [configuration](../../reference/configuration.md),
   or set `IAMKIT_ENCRYPTION_KEY` and send `client_secret` instead.
2. POST `/management/v1/environments/ENV_UUID/federation-connections` using
   `X-API-Key` and `{name,issuer,client_id,secret_env}`. Save its 201 `{id}`.
3. Obtain the verified provider subject for that exact issuer/client from a
   trusted enrollment process. POST `/external-identities` under the same prefix
   with `{connection_id,user_id,subject}`. Never use email as a substitute for `sub`.

With `signup` and `link_email` off (the default), environment connections
never create users or link equal emails. One local user can be linked to
several provider connections.

## Browser flow

```text
Browser → IAMKit /discover (optional): email → connection + organization
Browser → IAMKit /federation/start: full boundary + connection_id
IAMKit → browser: authorization_url + Secure binding cookie
Browser → external provider: redirect, authenticate
Provider → IAMKit /federation/callback: code + state, browser cookie
IAMKit → provider: code/PKCE exchange and ID-token verification
IAMKit → browser: local scoped token pair (JSON)
```

The start route is `/identity/v1/federation/start`; for an organization
connection the boundary's `organization_id` must be the connection's. Preserve
the cookie in the same browser that completes the callback. The server verifies
state, nonce, PKCE, issuer/client and subject link. Without `return_to` the
callback answers JSON tokens at IAMKit's own URL; do not redirect tokens in
query strings.

### Returning to a custom sign-in UI

A sign-in UI on another origin (the `@iamkit/js` `federation` flow) adds
`return_to` and `code_challenge` to the start body:

```text
UI → IAMKit /federation/start: boundary + connection_id + return_to + code_challenge (S256)
… provider round trip as above …
IAMKit → browser: 303 return_to?federation_result=ik_fedres_…  (or ?error=CODE&error_description=…)
UI → IAMKit POST /federation/result: federation_result + code_verifier → like /login
```

`return_to` must be an absolute `https` URL (http only on localhost) on an
origin some active OAuth client of the boundary's application lists in
`allowed_origins`; anything else is 400. The callback stores no token: it
parks the verified identity for one minute under a one-time handle. Only the
holder of the verifier (kept by the UI, e.g. in `sessionStorage`) redeems it;
a wrong verifier spends the handle (401). Redemption issues the session then,
so a second factor, a refused method or missing access answers exactly like
`/identity/v1/login` (MFA pending token, 403).

## Operations and verification

GET connection detail/identities to inspect links and their origin. DELETE
`/external-identities/:connection/:user` to unlink or DELETE
`/federation-connections/:id` to disable a connection; `POST
/federation-connections/:id/enable` turns it back on with its settings and
linked identities. Removing a login method is
not automatically proof all existing sessions are revoked; revoke sessions when
that is the intended action.

Verify: linked login, unlinked subject denial, wrong nonce/state, missing
binding cookie; for organization connections also discovery for a verified and
an unverified domain, a JIT login with and without a default group, a provider
email outside the verified domains (401), and `SSO_REQUIRED` for a password
login after enforcing. If environment connection creation says binding not
approved, compare all four deployment values exactly. See
[social login](social-login.md), [Google](social-login.md#google) and [Microsoft](social-login.md#microsoft).
