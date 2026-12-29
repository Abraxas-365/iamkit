# Sessions and tokens

Password, OTP and linked-provider login produce an application-purpose access
JWT plus a refresh token. The JWT is scoped to one environment, organization,
application and resource. A second login creates a separate session for the same
local user, including when the provider differs.

Access tokens last 15 minutes. Refresh rotates the opaque token within the
session's window: 24 hours, unless the environment sets
[its own](../guides/sign-in/sessions.md#how-long-a-session-lasts). Persist the
replacement atomically.

A refresh token presented again within 30 seconds of its use (two tabs at once,
a retry after a lost answer) gets a new access token and the session's current
refresh token, so the client ends up in step. Presented later it is a replay:
the session ends, with the newest token too, and the user signs in again. The
same holds for `/identity/v1/refresh` and for `/oauth/token`. Still serialize
refresh requests where you can, and do not keep retrying with an old token.

Logout/revocation invalidates the stored session. Online introspection observes
current state; offline signature verification does not learn about logout,
suspension or grant removal before expiry. Select this trade-off deliberately.

Machine tokens carry no organization/session and have no user refresh flow. Renew
by exchanging the service credential while it remains valid. Impersonation tokens
carry attribution and do not grant a refresh session.

Password changes invalidate sessions/challenges through database enforcement.
Test reset and revocation with live introspection, not just decoding claims.

See [token claims](../reference/token-claims.md), [password login](../guides/sign-in/passwords.md)
and [protected API](../start/protect-an-api.md).
