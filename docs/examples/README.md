# Executable examples

Run from the repository root unless stated otherwise. Use disposable data and a
trusted shell; secrets appear in process environments, so restrict local access.
Do not enable shell tracing on credential-bearing scripts.

| Example | Prerequisites and execution |
| --- | --- |
| [Onboarding](onboarding/run.sh) | Healthy IAMKit, Bash/curl/jq, authorized management key. Set `IAMKIT_URL`, `MGMT`, `DEMO_PASSWORD`, `OUTPUT`; run `bash docs/examples/onboarding/run.sh`. See [first application](../start/first-application.md). |
| [Protected Go API](go-api/main.go) | Go and local SDK checkout; configure the boundary/issuer variables listed in [protect an API](../start/protect-an-api.md). Run `go run .` from `docs/examples/go-api`. |
| [Administrators of one resource](go-api/resource-admin/main.go) | Go and local SDK checkout; a machine user API key (`ik_key_…`) for the IAM resource with `iam:roles:read` and `iam:roles:write`. Set `IAMKIT_URL`, `JWT_ISSUER`, `AUDIENCE`, `ENVIRONMENT_ID`, `APPLICATION_ID`, `RESOURCE_ID`, `IAMKIT_ROLES_KEY`; run `go run ./resource-admin` from `docs/examples/go-api`. `tests/e2e/resource_admin_example_test.go` runs it. See [administrators of one resource](../guides/authorization/resource-administrators.md). |
| [Browser helpers](browser/auth.js) | Import into your same-origin app with `/identity/` proxied to IAMKit; supply UI, trusted boundary selection and session storage policy. Not a standalone UI. |
| [Permission manifest sync](permissions/sync.sh) | Healthy IAMKit, Bash/curl/jq, an existing environment and a machine user API key (`ik_key_…`) for its IAM resource with `iam:resources:*` and `iam:roles:*` (a management key also works). Edit [permissions.json](permissions/permissions.json), then run `IAMKIT_URL=… KEY=… ENVIRONMENT=… AUDIENCE=https://api.example.com bash docs/examples/permissions/sync.sh --dry-run`; drop `--dry-run` to apply, add `--prune` to remove permissions that left the manifest. Idempotent; `tests/e2e/permissions_sync_test.go` runs it. See [permissions as code](../guides/applications/permissions-as-code.md#choose-the-key). |
| [Docker smoke](deployment/smoke.sh) | Docker, Bash, curl, jq, OpenSSL; build `iamkit-docs-validation:local`, then run `bash docs/examples/deployment/smoke.sh`. Creates/removes only its own temporary containers, network, key volume and files. |
| [Next.js custom sign-in](../../examples/nextjs-login/README.md) | Node ≥ 20 and built `clients/{typescript,js,react}`; a public OAuth client without `hosted_login` whose `allowed_origins` lists the app. Run `npm install && npm run build && npm start` in `examples/nextjs-login` with `IAMKIT_ISSUER`, `IAMKIT_CLIENT_ID`, `APP_URL`. `bash e2e/run.sh` there (plus Docker and Go) runs the Playwright parity journeys on a disposable stack. |
| [Remote MCP server](../../examples/mcp-server/README.md) | Node ≥ 20 and built `clients/node`. `npm install && npm run stack` in `examples/mcp-server` (plus Go, OpenSSL and Docker, or `IAMKIT_STACK_DSN` for an existing PostgreSQL) starts IAMKit behind TLS, seeds a protected resource with clients for MCP Inspector and Claude Code, and runs the server. See [protect an MCP server](../guides/applications/protect-mcp-server.md). |

Onboarding is a multi-request sequence, not a transaction; on failure inspect the
newly created project before retrying. The private output contains credentials:
keep it outside version control and remove it after your test. Do not run cleanup
against a shared installation. The smoke script uses a disposable database and
cleans its own resources automatically.

See [testing](../contributing/testing.md) for checks and
[validation status](../contributing/validation.md) for what was actually exercised.
