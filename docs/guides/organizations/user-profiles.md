# User metadata and profile schemas

Users carry two JSON objects besides their built-in fields:

| Object | Who writes it | Checked against | Reaches tokens |
| --- | --- | --- | --- |
| `metadata` | Operators and API clients | Size limits only | Never |
| `profile` | Operators, API clients and — for annotated attributes — the user | The environment's user schema, when one is saved | Annotated attributes, with the `profile` scope |

Organizations have `metadata` too, with the same limits; it never reaches
tokens either. To put such a value in a token, add it with an
[action](../platform/actions.md).

Neither object decides access: use [roles](../authorization/index.md) for
that. In particular, never authorize on an attribute marked
`x-iamkit-self: write`, in a token or not: users set it to whatever the schema
allows.

## Metadata

Metadata is free-form operator data: CRM IDs, plan tiers, notes. Limits:
at most 64 keys, keys match `^[a-zA-Z0-9_.-]{1,64}$`, each value at most
4 KiB and the whole object at most 32 KiB (JSON-encoded). A write that breaks
a limit is 400.

Change one key at a time, so concurrent writers do not overwrite each other
(each change is audited `user.metadata_set` / `user.metadata_deleted`, or
`organization.metadata_*`):

```sh
curl -X PUT  "$BASE/environments/$ENV/users/$USER/metadata/crm.id" -d '"0012345"'
curl         "$BASE/environments/$ENV/users/$USER/metadata/crm.id"     # 200 "0012345"
curl -X DELETE "$BASE/environments/$ENV/users/$USER/metadata/crm.id"   # 204; 404 when absent
```

The body of `PUT` is the raw JSON value (a string, number, object…).
`PATCH /users/:id` with `metadata` still replaces the whole object, under
the same limits.

## Profile attributes and the user schema

The profile is a JSON object of structured attributes (department, employee
number, preferred language…). Without a schema any object is accepted. Save a
[JSON Schema](https://json-schema.org/draft/2020-12) (draft 2020-12; the only
draft accepted) per environment to check every profile write:

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["department"],
  "properties": {
    "department": { "type": "string", "enum": ["sales", "engineering"], "x-iamkit-claim": "department", "x-iamkit-self": "read" },
    "nickname":   { "type": "string", "maxLength": 40, "x-iamkit-self": "write" },
    "employee_no": { "type": "integer" }
  }
}
```

- The schema's top level must be `type: object`; it is compiled when saved
  and invalid schemas are 400. `$ref` may only point inside the schema —
  IAMKit never fetches remote schemas. Formats (`email`, `date`, `uri`…) are
  asserted.
- Saving answers `non_conforming`: how many existing profiles do not match.
  They are never rewritten; each must conform on its next change.
- Every save bumps `version` and is audited `user.schema_updated`; deleting
  the schema (`user.schema_deleted`) stops checking and releasing claims.

Top-level properties may carry three annotations:

| Annotation | Values | Effect |
| --- | --- | --- |
| `x-iamkit-self` | `read`, `write` | The user sees (`read`) or also changes (`write`) the attribute through `/identity/v1/me/profile`. Unannotated attributes stay operator-only |
| `x-iamkit-claim` | a claim name | The attribute is released under that name in OIDC ID tokens and UserInfo when the `profile` scope was granted, and in [member lists](#profile-claims-in-member-lists). Names are unique and cannot reuse a standard or IAMKit claim (`sub`, `email`, `permissions`, `organization_id`…) |
| `x-iamkit-idp` | `true` | Organizations' single sign-on and SCIM connections may [fill it](#attributes-from-identity-providers). Not together with `x-iamkit-self: write` |

Operators change attributes with `PATCH /users/:id/profile`, a
[JSON merge patch](https://www.rfc-editor.org/rfc/rfc7396): listed keys are set,
`null` removes a key, the rest is kept. The merged profile (at most 32 KiB) is
checked against the schema and the answer is the full profile. Changes are
audited `user.profile_updated`.

`POST /users` and each row of `POST /users/import` take a `profile` too, so a
user and their attributes are created together:

```sh
curl "$BASE/environments/$ENV/users" -d '{"name":"Ada","email":"ada@example.com",
  "profile":{"department":"engineering","employee_no":1815}}'
```

A `profile` that is sent must match the whole schema (400 otherwise, and no
user is created). Without one the user is created with an empty profile, even
when the schema has `required` attributes: sign-up without a profile, single
sign-on, SCIM (before its [mapping](#attributes-from-identity-providers)) and invitations create users that way. Organization
administrators cannot set it.

## Attributes from identity providers

A customer's identity provider usually knows the department, title or employee
number already. To keep them in the profile:

1. Mark the attribute in the schema with `"x-iamkit-idp": true` (console:
   **Filled by identity providers**). This is the switch: without it no
   connection can write the attribute.
2. Map it on the organization's connection: by an operator, or by the
   organization's administrator in the
   [portal](organization-administration.md#hosted-portal).

```sh
curl -X PUT "$BASE/environments/$ENV/user-schema" -d '{"schema":{"type":"object","properties":{
  "department":{"type":"string","x-iamkit-idp":true,"x-iamkit-self":"read","x-iamkit-claim":"department"}}}}'
iam federation update $CONN --map-attribute department=departmentNumber
```

[Single sign-on](../enterprise/federation.md#profile-attributes) fills it at
every sign-in and a [SCIM directory](../enterprise/scim-provisioning.md#profile-attributes)
when it writes the user. What to expect:

- **Only the home organization writes.** A user who belongs to several
  organizations has one profile, and only the identity provider of their
  `home_organization_id` fills it. Users without one are not filled.
- **The provider's value is the truth.** It replaces the stored one, an
  operator's edit included, and what the provider stops sending is cleared.
  Removing the mapping or the annotation stops this and keeps the values.
- **Values must fit the schema.** They are converted to the attribute's type;
  one that does not fit is cleared and never blocks a sign-in or a sync. An
  attribute the directory leaves out can leave a `required` one unset, and rules
  that combine several attributes (`allOf`, `if`…) are not checked.
- Each change emits `user.profile_synced` with the attribute names
  (`data.attributes`, and `data.skipped` for refused values), never the values.

> **Warning.** Marking an attribute lets each customer's IT staff choose its
> value for their own users. Do not mark one your application uses to decide
> access across customers, such as a plan or a platform role: use
> [roles](../authorization/index.md) for that.

## Profile claims in member lists

Each member in `GET /organizations/:id/members` carries `profile_claims`: the
attributes with `x-iamkit-claim`, by claim name. An application that copies a
directory (say, everyone's department) needs no request per user:

```sh
curl "$BASE/api/v1/environments/$ENV/organizations/$ORG/members" -H "Authorization: Bearer $KEY"
# {"items":[{"user_id":"…","user_name":"Ada","profile_claims":{"department":"engineering"},…}],"page":{…}}
```

It needs `iam:members:read`; the management API and
[organization administration](organization-administration.md) answer the same.
It is `{}` when the member has none of those attributes or there is no schema.
Attributes without a claim are not in the list, so annotating one shows it to
everyone who can read members.

Organization administrators never see the rest of the profile: reading one
user (`…/admin/users/:user`) answers `profile_claims` too, without `profile`
or `metadata`. The profile belongs to the user across every organization they
are a member of, and what is not released as a claim stays with operators.

## Profile at sign-up

[Self-service sign-up](../sign-in/signup-and-onboarding.md#self-service-sign-up)
takes an optional `profile`, so a sign-up form can ask for attributes together
with the name and email:

```sh
curl "$BASE/identity/v1/signup" -d '{"environment_id":"'$ENV'","email":"ada@example.com",
  "name":"Ada","password":"…","profile":{"nickname":"Al"}}'
```

It follows the [self-service](#self-service) rules: only `x-iamkit-self: write`
attributes (others are 403), matching the schema (else 400), and `required`
attributes the user cannot write do not block it. A new address and one that
already has an account are refused alike.

The profile is checked again when the person enters the emailed code: if the
schema changed and no longer accepts it, `/signup/verify` refuses it (400, or
403 when the user may no longer write an attribute) and no account is created;
start the sign-up again. A request the
[waitlist](../sign-in/waitlist.md) takes does not keep its profile: send it
again with the `waitlist_token`. The hosted sign-up page does not ask for
attributes; use [`missing`](#complete-a-profile-after-sign-in) after sign-in.

In `@iamkit/js`, pass `profile` to `signup.start`; in `@iamkit/react`, to the
flow's `signup`; in Go, set `authclient.SignupRequest.Profile`.

## Self-service

A signed-in user reads and edits their own annotated attributes with an
application token (not a machine or impersonated one):

```sh
curl "$BASE/identity/v1/me/profile?environment_id=$ENV&audience=$AUD" -H "Authorization: Bearer $TOKEN"
# {"profile":{"department":"sales","nickname":"Al"},"missing":[]}
curl -X PATCH "$BASE/identity/v1/me/profile" -H "Authorization: Bearer $TOKEN" \
  -d '{"environment_id":"'$ENV'","audience":"'$AUD'","profile":{"nickname":"Ally"}}'
```

The PATCH may only name `x-iamkit-self: write` attributes (others are 403)
and the merged profile must satisfy the schema, with one exception: `required`
attributes that are unset and that the user cannot write do not block them,
since only an operator can fill those in. Without a schema the self-service
profile is empty and every change is refused.

### Complete a profile after sign-in

`missing` lists the `required` attributes the user may write and has not set.
To ask for them once, read the profile after sign-in, show a form when
`missing` is not empty, and send all of them in one PATCH (a PATCH that leaves
one unset is 400):

```ts
const missing = await account.missingProperties();        // @iamkit/js
if (missing.length > 0) {
  await account.updateProperties(await askFor(missing));  // your form
}
```

In Go, `authclient` has `ProfileCompletion` (the profile and `missing`) and
`UpdateProfileAttributes`; in React, `useAccount()` has `missing`. IAMKit does not hold the sign-in back: the
application decides whether to let the user continue.

## Avatars

`avatar_url` is a built-in field holding an `https://` link to the user's
picture (at most 2048 characters, no embedded credentials). IAMKit stores the
link, never the image, so host pictures on a CDN or your own storage.

- Operators set it on `POST`/`PATCH …/users` (`""` removes it).
- Users change their own through `PATCH /identity/v1/me` with `avatar_url`.
- Social and enterprise sign-ins fill it from the provider's `picture` claim
  when the account has none; with `update_profile` it follows the provider.
- It is released as the OIDC `picture` claim with the `profile` scope, and the
  hosted organization chooser shows it next to the account being signed in.

```sh
iam users update $USER --avatar-url https://cdn.example.com/u/ada.png
```

## Language

`locale` is a built-in field holding the user's preferred language: a BCP 47
tag such as `es`, `es-PE` or `pt-BR` (`es_pe` is stored as `es-PE`), `""` when
unknown. Machine users have none.

- Operators set it on `POST`/`PATCH …/users` and in imports (`""` clears it),
  in the console under **Language**; organization administrators on their home
  users. IAMKit does not guess it from the browser.
- An [invitation](../../reference/api/users-and-organizations.md#invitations)
  takes a `locale` too: its email is in that language and the account it
  creates keeps it. An existing account keeps its own.
- Emails and texts IAMKit writes to the user are in this language unless the
  request asks for another ([order](../platform/email-delivery.md#emails-iamkit-writes-smtp-resend)).
  `es-PE` uses the Spanish texts; a language IAMKit has no texts in, or that
  the environment does not enable, uses the environment's.
- It is released as the OIDC `locale` claim with the `profile` scope. A user
  schema property with `x-iamkit-claim: locale` replaces it.
- Sign-in pages do not use it: until the person signs in they follow the
  application and the browser ([language](../applications/hosted-login.md#language)).

```sh
iam users update $USER --locale es
```

## Usernames

A user may have a `username` besides their email: 3 to 64 lowercase letters,
digits, `.`, `_` or `-`, starting with a letter or digit, unique in the
environment (409 `username is taken`). It never contains `@`, so whatever
someone types to sign in is an email exactly when it has one. Input is
lowercased and trimmed; `""` removes it and frees it for someone else.

- Operators set it on `POST`/`PATCH …/users`; user lists search it with
  `?search=`. Users read theirs on `GET /identity/v1/me` but cannot change it.
- `POST /identity/v1/login` and `POST /identity/v1/challenges` accept `login`
  (an email or a username) in place of `email`. A challenge for a username is
  sent to the account's email; an unknown username answers exactly like an
  unknown email (202 with a challenge id, nothing sent).
- The hosted page asks for "Email or username". A username goes straight to
  the password page — known or not, so the page reveals nothing — because it
  has no domain to route to single sign-on by.
- Single sign-on enforcement still applies to the account's email domain.
  For a username it is checked once the password matched, so `SSO_REQUIRED`
  never reveals that a username exists; wrong passwords answer the uniform 401.
- It is released as the OIDC `preferred_username` claim with the `profile`
  scope. Federation linking, invitations and SCIM `userName` stay email-based.

```sh
iam users create --name Ada --email ada@example.com --username ada
iam users update $USER --username ""   # remove it
```

## External IDs

`external_id` is the identifier your own system (billing, CRM, HR) uses for
the user, so you can find or sync a user without storing IAMKit's UUID. It is
trimmed, 1 to 255 characters without control characters, and unique in the
environment (409 `external_id is taken`; comparison is exact and
case-sensitive). `""` or JSON `null` removes it; leaving the field out of a
`PATCH` keeps it. Machine users may have one too.

- Operators and API clients set it on `POST`/`PATCH …/users` (management and
  `/api/v1`, `iam:users:write`); it is returned in every user view and list,
  and `GET …/users?external_id=crm-42` returns the one user with that exact
  value (`?search=` matches it too).
- Organization administrators can read it and filter their users by it
  (`…/admin/users?external_id=`), but cannot set, change or clear it: it is
  operator-owned, and the field is ignored on `…/admin/users`.
- Changes appear in the user's history (`data.changes.external_id`), like any
  profile field.
- It is never released in tokens, UserInfo or `/identity/v1/me`.
- It is not SCIM's `externalId`: that one belongs to a directory connection
  (stored per connection with the provisioned identity) and is unrelated to
  this field. SCIM neither reads nor writes `external_id`.

```sh
iam users create --name Ada --email ada@example.com --external-id crm-42
iam users list --external-id crm-42
iam users update $USER --external-id ""   # remove it
```

The Go SDKs' `CreateUser`/`UserPatch` take `ExternalID` and
`UserByExternalID` finds a user by it.

## Phone numbers

`phone` is a built-in field holding an E.164 number (`+` and 7–15 digits;
spaces, dashes, dots and parentheses are stripped on input) and
`phone_verified` says whether someone proved they receive texts at it. It is
not a sign-in identifier.

- Users verify a number themselves, with an SMS provider configured for the
  environment (see [SMS provider](../sign-in/mfa.md#sms-provider)) and a sign-in within
  the last few minutes (403 `REAUTHENTICATION_REQUIRED` otherwise):
  `POST /identity/v1/me/phone {phone}` texts a 6-digit code (purpose
  `phone_verification`, 5 minutes, one every 30 seconds and 10 an hour —
  429 `CODE_COOLDOWN`/`CODE_LIMIT`), then `POST /identity/v1/me/phone/verify
  {code}` makes it their verified `phone` (audited `user.phone_verified`). The
  current number stays until the code is entered; five wrong codes discard it
  (422 `INVALID_CODE`). `DELETE /identity/v1/me/phone` clears it
  (`user.phone_removed`).
- Confirming an SMS second factor also sets the verified phone.
- Operators set `phone` on `PATCH …/users/:id` (a changed number is
  unverified) and may mark it verified with `phone_verified: true`, which needs
  a number and is audited `user.phone_verified_set`.
- The OIDC `phone` scope releases `phone_number` and `phone_number_verified`
  (ID token and UserInfo); `profile` alone does not.
- SCIM maps `phoneNumbers[type eq "mobile"]` only for connections issued with
  `map_phone` (see [SCIM](../enterprise/scim-provisioning.md#phone-numbers)).

```sh
iam users update $USER --phone "+1 415 555 0100"
iam users update $USER --phone-verified true
```

The Go SDK's `authclient` has `StartPhoneVerification`, `VerifyPhone` and
`RemovePhone`.

## Console, CLI and SDK

The console's user page lists metadata keys (add, edit, delete one at a time)
and profile attributes. **Users & access › User schema** lists each attribute
with who can use it and its claim. **Add attribute** asks for a name, a type
(text, one of a list, email, link, date, number, yes or no, list of texts), who
sees or edits it, whether it is required and an optional claim, and writes the
JSON Schema for you. It warns when an attribute is both edited by the user and
released as a claim: users choose that value, so never decide access with it.
The first attribute creates a schema that refuses undeclared ones
(`additionalProperties: false`).

**Edit JSON** opens the whole schema for rules the form does not offer, such as
`pattern` or `$ref`. The form keeps such rules when you change the rest of the
attribute. Deleting an attribute from the schema leaves the stored values; with
`additionalProperties: false` those profiles must drop the value on their next
change.

```sh
iam users metadata set $USER plan '"gold"'   # VALUE is JSON, else a plain string
iam users metadata get $USER plan
iam users profile $USER --data '{"department":"sales"}'
iam user-schema set --file schema.json
iam orgs metadata set $ORG region eu
```

The Go SDKs (`iamclient` and `apiclient`) have `UserMetadata`,
`SetUserMetadata`, `DeleteUserMetadata`, the `Organization*` equivalents,
`UpdateUserProfile`, `UserSchema`, `SaveUserSchema` and `DeleteUserSchema`.
Scoped API clients need `iam:users:read`/`iam:users:write` (organization
metadata: `iam:orgs:*`).
