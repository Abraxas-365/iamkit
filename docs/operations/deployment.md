# Deployment runbook

**Goal:** expose a pinned IAMKit backend behind TLS with durable PostgreSQL,
protected keys and a tested recovery path. Assign an operator responsible for
backups, credential rotation and incident response before rollout.

## Preflight

- Identify the exact image digest/commit, database version and migration state.
- Choose a stable HTTPS `JWT_ISSUER`. Changing it changes token trust.
- Use a dedicated PostgreSQL database (**PostgreSQL 15 or later**; the Compose
  files and CI run 16) and least-privileged network access.
- Generate/store an RSA signing key (2048+ bits) and stable OAuth HMAC secret.
- Mount the key read-only for the non-root container user; back it up separately.
- Configure only trusted CORS origins, provider bindings and delivery endpoints.
- Allow outbound DNS from the backend if organizations verify domains; it uses
  the system resolver (10 s timeout) and looks up TXT records only on request.
- Choose explicit bootstrap to avoid printing credentials in logs.

## Procedure

1. Follow [Docker quickstart](../start/docker-quickstart.md) in a staging installation.
2. Replace local port publishing with private ingress. Apply TLS and path routing
   from [reverse proxy](reverse-proxy.md); keep PostgreSQL off public networks.
3. Set every required container variable from [configuration](../reference/configuration.md).
   Compose interpolation is not automatic secret injection.
4. Start the database, apply migrations/start IAMKit, verify `/health`.
5. Bootstrap once using a private output mount/file; verify management `/me`.
6. Provision a test app and run login/denial checks through the **public HTTPS
   origin**, not only container localhost.
7. Verify the built-in operator console loads at the root URL and cookie login/logout works.
8. Configure monitoring, backups and a restore rehearsal before serving real users.

The root `docker-compose.production.yml` is a local starting topology; for a
public host use one of the deployments below. None of them replaces backups,
database TLS and platform resource policies. Pin release digests rather
than `latest`. Credentials in environment variables are visible to users who can
inspect containers; restrict Docker/platform administration.

## Compose with TLS

`deploy/compose/` runs IAMKit, PostgreSQL and a TLS proxy on one Docker host,
with Redis, an OpenTelemetry collector and GeoIP as optional profiles:

| Variant | Proxy | Certificates |
| --- | --- | --- |
| `deploy/compose/caddy` | Caddy 2 (simplest) | Automatic (Let's Encrypt/ZeroSSL), renewed by Caddy |
| `deploy/compose/traefik` | Traefik v3 | Let's Encrypt, HTTP-01 (port 80) or TLS-ALPN-01 (port 443) |

Both redirect HTTP to HTTPS, send HSTS (one year), keep PostgreSQL and Redis
on an internal network, run IAMKit read-only without capabilities, and trust
forwarded headers only from the proxy's network
([forwarded headers](reverse-proxy.md#forwarded-headers)).

1. Point the domain's DNS at the host and open ports 80 and 443.
2. Generate the configuration (never overwrites an existing one):

   ```sh
   deploy/compose/setup.sh caddy iam.example.com ops@example.com
   ```

   It writes `deploy/compose/caddy/.env` (random PostgreSQL password, HMAC
   secret and encryption key; mode 600) and `secrets/jwt.pem` (RSA 4096).
   Back both up privately: they cannot be regenerated without invalidating
   tokens and stored secrets. Set `IAMKIT_IMAGE` to a pinned release.

   In a terminal it also asks for the default language of the console, sign-in
   pages, emails and SMS. In a script, set it beforehand:
   `IAMKIT_DEFAULT_LOCALE=es deploy/compose/setup.sh …`.
3. Start and check:

   ```sh
   cd deploy/compose/caddy
   docker compose up -d --wait
   curl https://iam.example.com/health
   ```

4. Bootstrap the owner as in step 5 above (`docker compose exec iamkit iamkit bootstrap … --output /tmp/owner.json`).

Optional services are Compose profiles in `.env`: `COMPOSE_PROFILES=redis` with
`REDIS_URL=redis://redis:6379/0` ([Redis](scaling-and-abuse.md#redis-optional)),
`otel` with `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318`
([tracing and metrics](observability.md#tracing-and-metrics); edit
`deploy/compose/otel-collector.yaml` to export to your backend), and `geoip`
(a MaxMind `geoipupdate` container sharing its database volume with IAMKit; set
`GEOIPUPDATE_ACCOUNT_ID`, `GEOIPUPDATE_LICENSE_KEY` and
`IAMKIT_GEOIP_DB=/geoip/GeoLite2-City.mmdb`, or give `setup.sh` the two
MaxMind variables and it writes them; see [GeoIP](../guides/platform/geoip.md)). Any other
variable from [configuration](../reference/configuration.md) goes in `.env`
too. If the proxy network's subnet overlaps one of the host's, set
`EDGE_SUBNET`.

`deploy/compose/smoke.sh <variant> <image>` starts a variant on free local
ports with internal certificates and checks HTTPS health, the redirect, HSTS,
the issuer, the observed forwarded client address, Redis, the collector and a
restart; it removes only its disposable Compose project. CI runs it for both
variants. Run it only on a host where Docker is permitted and the supplied image
is disposable for test use.

## Kubernetes (Helm)

The chart `deploy/helm/iamkit` deploys IAMKit only: bring PostgreSQL (and
optionally Redis) and create the Secrets first. The chart is released as an OCI
artifact by the release workflow; verify the intended chart version and digest
in your approved registry before installing rather than assuming availability.

```sh
kubectl create secret generic iamkit \
  --from-literal=DATABASE_URL='postgres://iamkit:…@db:5432/iamkit?sslmode=require' \
  --from-literal=OIDC_HMAC_SECRET="$(openssl rand -hex 32)" \
  --from-literal=IAMKIT_ENCRYPTION_KEY="$(openssl rand -base64 32)"
kubectl create secret generic iamkit-signing --from-file=jwt.pem=secrets/jwt.pem
helm install iamkit oci://ghcr.io/abraxas-365/charts/iamkit --version <release> \
  --set issuer=https://iam.example.com \
  --set database.existingSecret=iamkit \
  --set secrets.hmac.existingSecret=iamkit \
  --set secrets.encryption.existingSecret=iamkit \
  --set secrets.signingKey.existingSecret=iamkit-signing \
  --set ingress.enabled=true --set ingress.className=nginx \
  --set ingress.tls.secretName=iamkit-tls \
  --set 'trustedProxies={10.244.0.0/16}'
```

What the chart sets up:

- **Default language**: `--set defaultLocale=es` sets `IAMKIT_DEFAULT_LOCALE`.
- **Migrations** run in a pre-install/pre-upgrade hook Job (`iamkit migrate`)
  before the Deployment changes; migrations hold a PostgreSQL advisory lock, so
  pods starting meanwhile wait for it. A failed Job fails the upgrade and leaves
  the running pods untouched (`migrations.job=false` leaves it to the pods).
- **Probes** on `/health`: startup (up to 5 minutes for first migrations),
  readiness, and liveness tolerant of a short database outage. Rolling updates
  keep every old pod until a new one is ready; a `preStop` pause and a 40 s
  grace period let HTTP, background jobs and the usage flush drain.
- **Security**: non-root (uid 100), read-only root, no capabilities, no
  service-account token; the signing key is a Secret volume, the other secrets
  `secretKeyRef`s — the chart never holds secret values.
- **Scaling**: `replicaCount` 2, optional HPA (`autoscaling.enabled`), a PDB
  (`minAvailable: 1`). Background jobs run on every replica and coordinate in
  the database; `workers.enabled=false` turns them off for a release (keep one
  release with them). **More than one replica** (`replicaCount`, or
  `autoscaling.maxReplicas` with the HPA) **requires `redis.existingSecret`**:
  the chart fails to render without it, and the pods get `IAMKIT_REPLICAS` so
  the server refuses to start too. A single replica (`replicaCount: 1`,
  HPA off) runs without Redis.
- **GeoIP** (optional): `geoip.enabled=true` with `geoip.existingSecret` (a
  Secret holding `GEOIPUPDATE_ACCOUNT_ID` and `GEOIPUPDATE_LICENSE_KEY`) adds a
  MaxMind `geoipupdate` sidecar to every pod that keeps a GeoLite2 database in a
  pod-local volume and points `IAMKIT_GEOIP_DB` at it (`geoip.editionId`,
  `geoip.frequencyHours`). `geoip.header` (for example `CF-IPCountry`) uses a
  country header from your proxy instead and requires `trustedProxies`. See
  [GeoIP](../guides/platform/geoip.md).
- **Metrics**: `metrics.enabled` serves Prometheus on port 9464 of the
  Service (never the Ingress); `metrics.serviceMonitor.enabled` adds a
  Prometheus Operator `ServiceMonitor`.
- `helm test <release>` checks `/health` and the issuer from inside the cluster.

Other settings: `env` (plain variables), `extraEnv` (e.g. `SMTP_PASSWORD` from
a Secret), `envFrom`, `resources`, `nodeSelector`, `affinity`,
`topologySpreadConstraints`; see `values.yaml`. CI lints and installs the chart
on kind with chart-testing (`.github/workflows/deploy.yml`).

## Acceptance

Healthy API/database; correct issuer/JWKS; permitted and denied API requests;
working credential rotation; no leaked bootstrap keys; HTTPS cookies functioning;
restore tested in isolation. Use [launch checklist](launch-checklist.md).

## Failure and recovery

Stop traffic admission if startup/migrations fail. Do not delete volumes or edit
checksums to force boot. Inspect failure, use the identified previous image only
if schema-compatible, otherwise follow [backup/restore](backup-and-restore.md).
No release-pair compatibility or zero-downtime guarantee is implied without testing.
