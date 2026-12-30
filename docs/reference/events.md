# Event log

Every change in an environment — and every sign-in — is recorded as a typed
event in the same database transaction as the change itself. The log is the
source for activity views, integrations that poll for changes and, later,
webhook subscriptions. It sits beside the audit trail (`GET …/audit-events`),
which keeps the raw action text and target path of each management call.

## Reading the log

```http
GET /management/v1/environments/ENVIRONMENT_ID/events?type=user.*&limit=50
X-API-Key: ik_mgmt_…
```

The same route is served as `GET /api/v1/environments/ENVIRONMENT_ID/events`
to tokens holding `iam:events:read` (see [scoped IAM](api/scoped-iam.md)).

| Parameter | Meaning |
| --- | --- |
| `type` | Exact types (`user.created`) or families (`user.*`), comma-separated or repeated; at most 20 |
| `subject` | Only events about this subject id |
| `organization_id` | Only events in this organization |
| `after` | Oldest first, events with an id greater than this one (`0` = from the beginning) |
| `before` | Newest first, events with an id smaller than this one |
| `limit` | Page size, default 50, at most 200 |

`after` and `before` cannot be combined. Without either the newest events come
first. The response is not the offset envelope of other lists — the log only
grows, so it pages by event id:

```json
{
  "items": [
    {
      "id": 1042,
      "environment_id": "…",
      "type": "user.created",
      "actor": { "kind": "operator", "id": "…" },
      "subject": { "kind": "user", "id": "…" },
      "organization_id": "…",
      "data": { "origin": "api" },
      "occurred_at": "2026-09-30T14:36:53.12Z"
    }
  ],
  "next": 1042
}
```

`next` is the cursor of the following page. With `after`, pass it as `after`
again: it is the newest id returned, or the cursor you sent when nothing new
arrived, so a poller can loop forever on `after=next`. Without `after`, pass it
as `before`; `0` means the log is exhausted.

Event ids increase with commit order within a transaction but transactions
commit concurrently, so a poller that must not miss events should re-read a
short window (for example the last few seconds) behind its cursor and ignore
ids it has already processed.

## Actors

| `actor.kind` | Who |
| --- | --- |
| `operator` | A workspace operator (console or management key) |
| `user` | An end user acting on themself (sign-in, sign-up, self-service, organization administration) |
| `service_account` | A service account through `/api/v1` or token exchange |
| `machine` | A machine user acting with its [API key](../guides/machines/api-keys.md) or JWK key (`actor.id` = the machine user) |
| `directory` | A SCIM provisioning credential (`actor.id` = the credential) |
| `setup_link` | Someone using an organization [setup link](../guides/organizations/organization-administration.md#setup-links) (`actor.id` = the link) |
| `system` | IAMKit itself (expiry, background jobs); `actor.id` is empty |

## Types

Types are `<subject>.<verb>`. The catalog lives in
`internal/iam/event/catalog.go`; the main families:

| Family | Types |
| --- | --- |
| `user.*` | `created` (`data.origin`: `api`, `signup`, `invitation`, `federation`, `scim`, `import` for the [user import](../guides/migration/importing-users.md)), `updated`, `deactivated`, `reactivated`, `deleted`, `locked`, `unlocked`, `sessions_revoked` (an operator signed the user out everywhere; `data.count`), `password_change_required`, `password_changed` (the user set a new password; `data.method` `sign_in` — expired or required —, `reset` or `self_service` — `POST /identity/v1/me/password`, with `data.sessions_revoked`; never the password), `email_changed` (the user changed their own email; `data.changes.email`, `data.sessions_revoked`, `data.identities_unlinked`), `organization_switched` (a session moved to another organization of the user; `data.from`, `data.to`, `data.session_id`, `data.previous_session_id`), `signed_up`, `provisioned` / `deprovisioned` (SCIM; `data.mode` `claimed`, `reactivated` or `adopted`), `profile_updated`, `profile_synced` ([an identity provider](../guides/organizations/user-profiles.md#attributes-from-identity-providers) changed the profile: `data.source` `sso` or `scim`, `attributes`, `skipped`, `connection_id`, `organization_id`; names, never values), `metadata_set`, `metadata_deleted`, `phone_verified`, `phone_removed`, `key_added`, `key_removed` (a machine user's JWK keys) |
| `organization.*`, `membership.*` | `organization.created`/`updated`/`metadata_*`; `membership.created`/`updated`/`removed` (subject = the user, `data.organization_id`; a SCIM change of the membership's `active` or display name is `membership.updated` with `data.changes`, actor `directory`) |
| `group.*`, `domain.*`, `org_unit.*`, `position.*` | Organization structure; `group.members_changed` is also emitted by SSO [group mapping](../guides/enterprise/federation.md#group-mapping) at sign-in (actor = the user, `data.source` `sso`, `data.change` `added`\|`removed`, `data.user_id`, `connection_id`, `organization_id`) |
| `application.*`, `oauth_client.*`, `resource.*`, `role.*`, `grant.*`, `group_role.*`, `resource_grant.*` | Applications, clients, resources and access (`application.resource_linked`, `resource.descriptions_updated` (a resource's permission descriptions were replaced), `role.created` (`data.resource_id`), `role.assigned` (subject = the user, `data.organization_id`, `role_id`), `group_role.assigned` (subject = the group), `grant.updated`, `resource_grant.updated`/`deleted` (subject = the grant, `data.resource_id`, `granted_organization_id`, `role_ids` — `null` = every role; `organization_id` = the owner organization when its administrator made the change), …) |
| `service_account.*`, `connection.*`, `identity.*`, `provisioning_*` | Machine credentials, federation, SCIM; `provisioning_connection.updated` when a SCIM connection's profile mapping changed; `connection.created`/`updated` of a SAML [draft connection](../guides/enterprise/idp-guides.md#draft-connections) carry `data.draft` `true` (enabling it is `connection.enabled`; unenabled drafts are deleted after 7 days without an event); `connection.test_requested` when an administrator issued a [test sign-in](../guides/enterprise/idp-guides.md#test-connection) link (actor = the administrator, subject = the connection, `organization_id` for organization admins; the ticket never appears); `connection.tested` when a [test sign-in](../guides/enterprise/idp-guides.md#test-connection) of a connection ended (actor = whoever asked for the link, `data.connection_id`, `organization_id`, `success`; never the claims, and no session, user or link is created); `connection.idp_initiated` is emitted when a verified SAML [IdP-initiated response](../guides/enterprise/saml.md#idp-initiated-login) is handed to the connection's client sign-in endpoint (actor `system`, `data.connection_id`, `organization_id`, `client_id`; no session is created); `connection.single_logout` when an IdP's signed [LogoutRequest](../guides/enterprise/saml.md#single-logout) ended sessions of the connection (actor `system`, `data.connection_id`, `organization_id`, `count`) |
| `session.*`, `login.*` | `session.created` (every sign-in; `data.amr`, `data.user_id`, `ip`, `user_agent`, `country`, `risk_detections`, application and client), `session.revoked` (actor `user` when the user ended it from `/me/sessions`, else `system` or the impersonator), `login.failed` (wrong password; `data.failures`, `data.locked`) |
| `captcha.*`, `risk_policy.*`, `risk_restriction.*` | [Bot protection](../guides/sign-in/bot-protection.md) and [risk signals](../guides/sign-in/risk-signals.md) settings: `captcha.updated`/`deleted` (never the secret), `risk_policy.updated`/`deleted`, `risk_restriction.created`/`deleted` (`data.kind`, `value`, `action`) |
| `waitlist.*` | The [sign-up waitlist](../guides/sign-in/signup-and-onboarding.md#waitlist): `waitlist.joined` (a new address asked to join; actor `system`, `data.email_domain` only — never the address), `waitlist.approved`/`rejected`/`deleted` (actor = the operator), `waitlist.completed` (the approved person created their account; `data.user_id`); subject = the entry |
| `risk.*`, `sign_in.*` | `risk.detected` (a sign-in fired detections whose action is `log` or stronger; subject = the sign-in attempt; `data.user_id`, `detections`, `action`, `outcome`, `ip`, `country`, `method`, `surface`), `sign_in.blocked` (a deny restriction or a `block` detection refused a sign-in or sign-up; `data.reason` `restriction` or `detection`, `restriction_id` or `detections`, `ip`, `country`); actor `system` |
| `mfa.*` | `enrolled`, `removed`, `reset`, `locked`, `recovery_used`, `recovery_regenerated`, `clone_detected` |
| `api_key.*`, `api_key_policy.*` | [API keys](../guides/machines/api-keys.md): `api_key.created` and `api_key.revoked` (subject = the key; `data.owner_type`, `user_id` for user and machine keys, `organization_id`, `resource_id`, `name`, `permissions`, never the value; `revoked` carries `reason` `membership_ended` when the owner's membership ended, actor `system`), `api_key_policy.updated` (the environment policy). Expiry has no event |
| `org_setup_link.*` | `created` (`data.intents`, `expires_at`), `used` (the link was exchanged; actor `setup_link`), `revoked`; subject = the link |
| `webhook.*` | `created`, `updated`, `deleted`, `secret_rotated`, `replayed`, `delivery_retried`, `disabled` (by IAMKit after three days of failures; actor `system`) |
| `action.*`, `action_target.*`, `action_execution.*` | [Actions](../guides/platform/actions.md): `action.failed` (a target failed or was skipped; subject = the target, `data.condition`, `outcome`, `error`, `interrupted`; actor `system`), `action_target.created`/`updated`/`deleted`/`secret_rotated`, `action_execution.updated`/`deleted` (subject = the condition) |
| `audit_log_action.*` | [App audit log](../guides/audit-logs.md) actions: `audit_log_action.created`/`updated`/`deleted` (subject = the action; the app events themselves are not in this log) |
| Settings | `branding.*`, `sign_in_options.*`, `password_policy.*`, `sign_in_policy.*`, `delivery.*`, `email_template.*`, `sign_in_texts.*`, `sms.*`, `signing_key.*`, `saml_service_provider.*`, `feature.*` (`updated`: `data.enabled`; `reset`; subject = the feature name), `limits.updated` (`data.limits`: the environment's limits), `event_retention.updated` (the environment's [event retention](#per-environment-retention)) |

`data` never contains secrets, password hashes or codes. Unknown fields may be
added to `data` at any time; new types may be added to a family.

## Change history

Updates of users, organizations, applications, OAuth clients, roles and
resources carry what changed as `data.changes`, `{"field": [old, new]}`:

```json
{
  "type": "user.updated",
  "subject": { "kind": "user", "id": "…" },
  "data": {
    "changes": {
      "name": ["Al", "Alice"],
      "metadata.plan": [null, "pro"]
    }
  }
}
```

- JSON object columns are compared per key (`metadata.plan`, `profile.department`);
  a key that appears or disappears has `null` on the missing side.
- Several updates of one row in a transaction collapse to the first old and the
  last new value; an update that changes nothing records nothing.
- Profile attributes filled by an
  [identity provider](../guides/organizations/user-profiles.md#attributes-from-identity-providers)
  are not recorded: `user.profile_synced` names them without their values.
- Never recorded: password and secret hashes, key sets, lock counters, sign-in
  timestamps and bookkeeping columns (`id`, `environment_id`, `created_at`,
  `updated_at`, `version`, `password_changed_at`).
- One transaction records the changes of at most 100 rows (bulk updates such as
  an organization's deletion clearing its users' home organization); later
  rows' events have no `changes`.

The changes are captured by database triggers in the transaction of the
update, so every path that updates these tables (console, API,
SCIM, federation profile refresh) records them without extra code.

### Per-entity history

`GET …/environments/:environment/<collection>/:id/history` lists one entity's
events newest first, in the log's envelope (`before`, `limit` ≤ 200 and `type`
filters; `after` is refused). Collections: `users`, `organizations`,
`applications`, `oauth-clients`, `roles`, `resources`. On `/api/v1` it needs
`iam:events:read` and the collection's read permission (`iam:users:read`,
`iam:orgs:read`, `iam:apps:read`, `iam:roles:read`, `iam:resources:read`;
OAuth clients are management-only). The console shows it as the **History**
section of the user, organization, application, OAuth client and resource
pages.

### Export

`GET …/environments/:environment/events/export` streams the matching events
oldest first as NDJSON (`application/x-ndjson`, one event per line, same
fields as the log) for archiving past the retention. It takes the log's
filters (`type`, `subject`, `organization_id`) and `after` (default the
beginning); `before` is refused. To archive incrementally, remember the last
exported `id` and pass it as `after` next time. On `/api/v1` it needs
`iam:events:read`.

## Webhooks

To have events pushed to you instead of polling, add an
[event webhook](event-webhooks.md) subscription.

## Retention

Every event has a `retention_class`, set when it is written from IAMKit's
catalog and never changed:

| Class | Events | Kept for (ceiling) |
| --- | --- | --- |
| `security` | `session.*`, `sign_in.*`, `login.*`, `risk.*`, `impersonation.*`, `token.*`, `device.*`, `oauth_client.*`, `oauth_consent.*`, `api_key.*`, `mfa.*`, `identity.*`, `signing_key.*`, `saml.*`, and `user.locked`, `user.unlocked`, `user.password_changed`, `user.password_change_required`, `user.sessions_revoked`, `user.email_changed` | `IAMKIT_SECURITY_EVENT_RETENTION`, default `8760h` (365 days) |
| `default` | every other event | `IAMKIT_EVENT_RETENTION`, default `2160h` (90 days) |

Both are Go durations (`IAMKIT_SECURITY_EVENT_RETENTION` at least `24h`, `IAMKIT_EVENT_RETENTION` at least `1h`). The `event_prune`
[background job](../operations/observability.md#background-jobs) deletes
expired events hourly, per environment and class, in batches of at most 5000
rows, so pruning never blocks the writes of new events. The retention class is
in every event's JSON (`retention_class`), including webhook bodies and the
export.

### Per-environment retention

The ceilings are the deployment's. An environment may keep either class for
**less**, never for more:

```http
GET /management/v1/environments/ENVIRONMENT_ID/event-retention
PUT /management/v1/environments/ENVIRONMENT_ID/event-retention
X-API-Key: ik_mgmt_…
Content-Type: application/json

{"security_retention_seconds": 15552000, "default_retention_seconds": null}
```

`null` keeps the ceiling; a number must be between `86400` (24 hours) and the
ceiling, otherwise the answer is 422 `RETENTION_OUT_OF_RANGE`. `PUT` replaces
both values, is limited to workspace owners (like `…/limits`) and is recorded
as `event_retention.updated` (`data.security_retention_seconds`,
`data.default_retention_seconds`). `GET` is also served at
`/api/v1/environments/ENVIRONMENT_ID/event-retention` to tokens holding
`iam:events:read`. The response:

```json
{
  "security_retention_seconds": 15552000,
  "default_retention_seconds": null,
  "ceilings": {"security": 31536000, "default": 7776000},
  "effective": {"security": 15552000, "default": 7776000}
}
```

Lowering a value takes effect at the next `event_prune` round: events past the
new cutoff are deleted then and cannot be recovered.

**The database is not an archive.** To keep events longer than the ceilings —
a year of security events, say — send them to S3 or Datadog with a
[log stream](../guides/platform/log-streams.md) or [export](#export) them;
IAMKit prunes its own copy regardless.

## CLI

```sh
iam events list --type user.* --type login.failed
iam events list --after 0 --limit 200   # read the log as a feed
iam events history users 33b4…          # one entity's history with its changes
iam events export --file events.ndjson  # archive (resume with --after <last id>)
iam event-retention get                 # effective retention, ceilings, own values
iam event-retention set --security 180d --default 30d   # shorten (owners only)
```
