# Deployment Risk Intelligence Platform

Static validation, schema checking, API lifecycle checks, cross-resource checks, Helm/Kustomize rendering, waivers, audit logging, and disposable-cluster simulation for Kubernetes manifests.

Architecture details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Quick Start (Local Dev, No Auth)

```sh
cp .env.example .env
# Edit .env and set DB_PASSWORD and WORKER_DB_PASSWORD (e.g. openssl rand -base64 24)
docker compose up --build -d
```

Open `http://127.0.0.1:3000` (bound to loopback only; `db`, `api`, and `worker` are not exposed to the host). On fresh database volumes, `deploy/db-init/01-worker-role.sh` creates `risk_worker` using `WORKER_DB_PASSWORD` before Flyway runs.

## OIDC Configuration (Recommended Outside Local Dev)

Set these environment variables for `api` (e.g. Keycloak, Okta, Entra ID):

- `OIDC_ENABLED=true`
- `OIDC_ISSUER_URI=<issuer-url>`
- `OIDC_JWK_SET_URI=<optional-internal-jwks-url>` (useful when `api` runs on an `internal: true` network)
- `OIDC_CLIENT_ID=<client-id>`
- `OIDC_CLIENT_SECRET=<client-secret>`
- `OIDC_GROUPS_CLAIM=groups` (default)
- `OIDC_ADMIN_GROUP=platform-admins` (default)

When `OIDC_ENABLED=true`, `/api/**` requires either an OIDC browser session cookie (with CSRF `X-XSRF-TOKEN`) or an `Authorization: Bearer <jwt>` token (for CI). Team access is enforced on analyses, waivers, audit logs, and simulations via `TEAM_*` authorities (`ROLE_ADMIN` sees all teams).

## CI Usage

[examples/ci/k8s-risk-check.sh](examples/ci/k8s-risk-check.sh) fails (non-zero exit) on `BLOCK`, `NOT_EVALUATED` (default; set `FAIL_ON_NOT_EVALUATED=false` to allow), missing/failed auth, API error, invalid JSON, or timeout:

```sh
K8S_RISK_URL=http://127.0.0.1:3000 \
K8S_RISK_TEAM=team-a \
K8S_VERSION=1.32 \
OIDC_TOKEN_URL=https://idp.example.com/realms/k8s-risk/protocol/openid-connect/token \
OIDC_CLIENT_ID=... \
OIDC_CLIENT_SECRET=... \
./examples/ci/k8s-risk-check.sh path/to/manifest.yaml
```

Alternatively pass `K8S_RISK_BEARER_TOKEN` or `K8S_RISK_COOKIE`. See [examples/ci/github-actions.yml](examples/ci/github-actions.yml).

## Disposable-Cluster Simulations (`kind` + Pinned Calico)

```sh
./scripts/setup-kind.sh
docker compose --profile simulation up --build -d
```

`scripts/setup-kind.sh` creates `kind-k8s-risk-sim` (`kindest/node:v1.32.2`, `disableDefaultCNI: true`), loads and applies pinned Calico `v3.29.3`, installs the `k8s-risk-disposable` marker, configures minimal per-namespace worker RBAC + `ValidatingAdmissionPolicy` rules, and writes a short-lived non-admin ServiceAccount kubeconfig to `.local/worker.kubeconfig` (gitignored).

The worker rejects privileged/host-mounted workloads, `NetworkPolicy`, RBAC, `ServiceAccount`, `NodePort`/`LoadBalancer`/`ExternalName`/`externalIPs` Services, unapproved registries, capabilities other than `NET_BIND_SERVICE`, and secret-bearing `ConfigMap`/`command`/`args`/`annotations`. It replaces `Secret` and sensitive literal `env` values with dummy values, enforces `restricted` PSA, quotas, default-deny egress (including DNS, verified by a live probe), watches a post-rollout stability window, rolls back to the full baseline (deleting candidate-only resources), cleans up in a dedicated timeout budget, and reaps leftovers on crash recovery.

## Known Limitations & Production Notes

- **Legacy `V4` migration compatibility:** `docker-compose.yml` now requires explicit `DB_PASSWORD` and `WORKER_DB_PASSWORD` (no defaults; see `.env.example`), and `deploy/db-init/01-worker-role.sh` provisions `risk_worker` with `WORKER_DB_PASSWORD` before Flyway runs. `V4__simulations.sql` is kept unmodified to avoid breaking Flyway checksums on existing databases; non-Compose production deployments running Flyway directly should pre-create `risk_worker` with a secret password (or rotate it immediately after initial migration). `V6__align_simulation_defaults.sql` aligns `simulation.k8s_version` default to `1.32`.
- **No external OIDC egress from `internal` network:** in Compose, `api` runs on an `internal: true` network so Helm/Kustomize rendering cannot reach the internet. `OIDC_JWK_SET_URI` is forwarded in `docker-compose.yml` for internal JWKS endpoints. For production deployments using an external IdP, move Helm/Kustomize rendering into a dedicated no-egress sidecar/job or enforce Kubernetes `NetworkPolicy` egress rules.
- **CI & Vulnerability Scanning:** [.github/workflows/ci.yml](.github/workflows/ci.yml) runs backend/worker Maven tests (with shared policy/sanitizer parity fixtures), frontend Vitest smoke tests, build, `npm audit --omit=dev --audit-level=high`, and Trivy filesystem/container image scans failing on `HIGH,CRITICAL`. [.github/dependabot.yml](.github/dependabot.yml) schedules weekly Maven, npm, Docker, and GitHub Actions updates.
- **Local `kind` node version:** `kindest/node:v1.32.2` is pinned because `kindest/node:v1.33.0` hit a `containerd` 2.0 sandbox-recovery crash loop on Docker Desktop.
- **ServiceAccount token rotation:** `.local/worker.kubeconfig` holds a `24h` token minted by `scripts/setup-kind.sh`. Run `./scripts/rotate-worker-token.sh` to rotate it without recreating the cluster.
- **Static rule scope:** a `PASS` covers only the bundled schemas, API lifecycle table (`1.29`–`1.33`), static rules, and cross-resource checks; it does not prove a deployment is safe.

## Verified & Unverified in This Environment

- **Verified live:** natural (non-backdated) worker crash-timeout expiry (`291.7s` elapsed, `TIMED_OUT`, `payload_left=0`, `audit_entries=1`, `sim-*` and `sim-probe-*` namespaces removed), fresh `postgres:18` `01-worker-role.sh` TCP auth enforcement, `PolicyParityTest` (`backend` and `worker`, `2/2` each), Vitest frontend smoke tests (`3/3`), `npm audit` (`0 vulnerabilities` after bumping `vite` to `7.3.8`), `rotate-worker-token.sh`, and Trivy `0.59.1` image scans.
- **Still unverified / open:**
  - Interactive click-through in a real desktop browser (Chrome remote debugging was not enabled in this session; covered instead by Vitest + Testing Library smoke tests).
  - Real GitHub Actions execution of `.github/workflows/ci.yml` (cannot run locally without pushing to GitHub).
  - **Open Trivy `HIGH,CRITICAL` findings (fixable upstream upgrades identified, not yet bumped):** `k8s-risk-web` (`9 HIGH`, Alpine packages), `k8s-risk-api` (`6 HIGH` Ubuntu, `34 HIGH / 12 CRITICAL` Java JAR incl. `spring-boot 4.0.0`, `tomcat-embed-core 11.0.14`, `spring-security-web`, `spring-webmvc`; `60 HIGH / 2 CRITICAL` `helm v3.17.0`; `31 HIGH / 1 CRITICAL` `kustomize v5.6.0`), `k8s-risk-worker` (`6 HIGH` Ubuntu, `14 HIGH / 1 CRITICAL` Java JAR, `41 HIGH / 1 CRITICAL` `kubectl v1.33.0`). Note: CI's Trivy gate (`exit-code: "1"`) will fail until these base images, Spring Boot patch version, and bundled CLI binaries are upgraded.
