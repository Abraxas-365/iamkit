# Administrators of one resource

Let someone administer access to **one** of your products without making them an
administrator of the whole organization. For example, Alice manages who can use
Invoices, from the Invoices app itself, but has no say over Payroll.

IAMKit has no built-in "admin of this resource" and no wildcard permission that
skips the checks. You build it from two ordinary pieces:

1. **A permission of your own resource**, such as `invoices:members:write`. It
   means "may manage access to Invoices". You define it like any other.
2. **Your backend's own IAMKit credential**, which holds the real `iam:roles:*`
   permissions. It never leaves the server.

```text
Alice ── token for Invoices ──▶ Invoices backend ── machine key ──▶ IAMKit
         invoices:members:write   checks Alice and     iam:roles:read
                                  the role first       iam:roles:write
```

Alice never receives an `iam:*` permission. Your backend decides what she may
do, then acts with its own key.

## Is this the right option?

| You want | Use |
| --- | --- |
| Someone who can do everything **inside** a product | A role with the resource's whole catalog. No code needed beyond your usual permission checks |
| Someone who also manages **who has access** to that product | This guide |
| Someone who manages the whole organization: members, SSO, roles of every product it may use | The [organization administration](../organizations/organization-administration.md) roles and portal, already built |

## Define the permission and the roles

Add the permission to the resource's catalog and put it in an administrator
role, preferably in your [permissions manifest](../applications/permissions-as-code.md):

| Role | Permissions |
| --- | --- |
| Invoices admin | `invoices:read`, `invoices:write`, `invoices:members:write` |
| Invoices editor | `invoices:read`, `invoices:write` |
| Invoices viewer | `invoices:read` |

With the CLI. `resources update` replaces the whole catalog, and a permission
you leave out disappears from every role and grant, so list all of them:

```sh
iam resources update <invoices resource id> \
  --permissions invoices:read,invoices:write,invoices:members:write
iam roles create --name "Invoices admin" --resource <invoices resource id> \
  --permissions invoices:read,invoices:write,invoices:members:write
iam roles assignments assign --org <org id> --user <alice id> --role <role id>
```

An operator assigns the first administrator. From then on, administrators can
appoint others from your app.

## Give your backend a credential

Create a [machine user](../machines/machine-users.md) for this one job, with an
API key for the environment's IAM resource:

```sh
iam resources list                       # the IAM resource has prefix "iam"
iam machine-users create --name invoices-access --home-organization <org id>
iam applications resources link --app <application id> --resource <IAM resource id>   # if not linked yet
iam grants set --org <org id> --user <machine user id> --resource <IAM resource id> \
  --permissions iam:roles:read,iam:roles:write
iam machine-users api-keys create <machine user id> --name invoices-backend \
  --org <org id> --app <application id> --resource <IAM resource id> --expires-in 2160h
```

The organization is where the machine user lives; its key works for every
organization of the environment. Don't use a management key (`ik_mgmt_…`): it
reaches the whole workspace.

> [!WARNING]
> `iam:roles:write` covers **every role of every resource and organization in
> the environment**, including *Organization owner*. IAMKit cannot tell which
> person is behind the call, so the checks below are the only thing between a
> resource administrator and the rest of the environment. Keep the key in secret
> storage, only in the service that needs it.

## Check before you call IAMKit

The [example service](../../examples/go-api/resource-admin/main.go) lists the
roles the caller may hand out, assigns one and removes one. Before each change
it makes these checks, and yours should too:

| Check | Without it |
| --- | --- |
| The caller is a signed-in person with `invoices:members:write`; introspect the token | A removed administrator keeps working until their token expires |
| The organization comes from the **token**, never from the request | Alice, from Acme, changes access in another customer |
| The role belongs to **your resource** | Alice assigns *Organization owner* or a Payroll role |
| The caller holds **every permission of the role** | Someone with limited access appoints a full administrator |
| The caller is not changing **their own** roles | An administrator widens their access or locks themselves out |

The third and fourth checks fit in one function:

```go
func (s *service) assignable(role apiclient.Role, caller *authclient.Claims) bool {
	if role.ResourceID != s.resource {
		return false
	}
	for _, permission := range role.Permissions {
		if !caller.HasPermission(permission) {
			return false
		}
	}
	return true
}
```

Then the call to IAMKit, with the organization taken from the token:

```go
err := roles.AssignRole(ctx, apiclient.RoleAssignment{
	OrganizationID: caller.OrganizationID,
	UserID:         user,
	RoleID:         role.ID,
})
```

Without the Go SDK, these are the same calls to the
[permission-scoped API](../../reference/api/scoped-iam.md), with
`Authorization: Bearer ik_key_…`:

| Action | Request under `/api/v1/environments/:environment` |
| --- | --- |
| Read the role to check it | `GET /roles/:role` |
| Assign | `POST /role-assignments` with `organization_id`, `user_id`, `role_id` |
| Remove | `DELETE /role-assignments/:role/:organization/:user` |

## Run the example

From `docs/examples/go-api`, with the key in the environment:

```sh
IAMKIT_URL=https://iam.example.com JWT_ISSUER=https://iam.example.com \
AUDIENCE=https://api.example.com ENVIRONMENT_ID=<environment id> \
APPLICATION_ID=<application id> RESOURCE_ID=<invoices resource id> \
IAMKIT_ROLES_KEY=ik_key_… go run ./resource-admin
```

```sh
curl -H "Authorization: Bearer $ALICE_TOKEN" http://127.0.0.1:8091/roles
curl -X PUT -H "Authorization: Bearer $ALICE_TOKEN" \
  http://127.0.0.1:8091/members/<bob id>/roles/<viewer role id>
curl -X DELETE -H "Authorization: Bearer $ALICE_TOKEN" \
  http://127.0.0.1:8091/members/<bob id>/roles/<viewer role id>
```

## What to expect

- **Removing a role keeps the membership.** The person stays in the
  organization and keeps their access to other products. Their sessions for this
  resource end; an access token already issued is valid until it expires unless
  your API introspects it.
- **Access can come from elsewhere.** A direct grant or a
  [group role](../../concepts/authorization.md) still applies after you remove
  the assigned role.
- **People must already be members.** This service only handles roles. Adding
  someone to the organization affects every product, so leave it to organization
  administrators. If your screen needs a member list, grant the machine user
  `iam:members:read` and list only the organization in the caller's token.
- **IAMKit's event log names the machine user**, not Alice. The example logs the
  person; for a record your customers can read, emit an
  [application audit log](../audit-logs.md) event.
- **One machine user per product** lets you revoke one key without affecting
  the others and tells them apart in the event log. It does not narrow what the
  key can do.
