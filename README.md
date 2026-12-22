# k8s-deploy-gate

A pre-deployment risk gate for Kubernetes manifests, Helm charts, and Kustomize bundles. It combines offline JSON schema validation, API lifecycle checks, cross-resource verification, team-scoped waivers and audit logging, SARIF/JSON exports, and isolated rollout simulations on a disposable `kind` cluster.

- **Architecture:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Refactoring notes:** [docs/REFACTORING.md](docs/REFACTORING.md)
- **CI integration example:** [examples/ci/github-actions.yml](examples/ci/github-actions.yml)

---

## Why This Exists

Static linters catch syntax issues; cluster admission controllers catch failures too late. `k8s-deploy-gate` sits in front of merge and deploy pipelines to:

- Catch removed and deprecated Kubernetes APIs against a selectable cluster version (`1.29`–`1.33`).
- Validate resources offline against 80 bundled gzipped JSON schemas (`com.networknt:json-schema-validator`).
- Verify cross-resource integrity across namespaces (Service selectors and ports, missing ConfigMap/Secret references and keys, PodDisruptionBudget coverage and disruption safety).
- Render untrusted Helm charts and Kustomize overlays inside a no-egress sandbox without credentials or kubeconfig access.
- Report incomplete or unsupported checks explicitly as `NOT_EVALUATED` — never silently as `PASS`.
- Track expiring, owner-attributed waivers and append-only audit logs with automatic secret redaction.
- Optionally test safe upgrades and rollbacks in a locked-down disposable `kind` cluster using a separate, minimally privileged worker.

---

## Architecture

```mermaid
flowchart LR
  User["Browser / CI"] -->|"127.0.0.1:3000 (edge)"| Web["web (nginx + React 19)"]
  Web -->|"/api, /oauth2, /login (internal)"| Api["api (Spring Boot 4, Java 25)"]
  Api -->|"JDBC (internal)"| Db["db (PostgreSQL 18)"]
  Api -.->|"Optional OIDC/JWKS"| Idp["OIDC Provider (e.g. Keycloak)"]
  Worker["worker (simulation profile)"] -->|"JDBC risk_worker role (internal)"| Db
  Worker -->|"TLS + SA token (kind network)"| Kind["Disposable kind cluster + Calico"]
```

| Service | Stack | Network Exposure |
| --- | --- | --- |
| `web` | React 19, Vite 7, nginx | `127.0.0.1:3000` (loopback only) |
| `api` | Java 25, Spring Boot 4, Helm `v3.17.0`, Kustomize `v5.6.0` | `internal` only (`internal: true`, no internet egress) |
| `db` | PostgreSQL 18, Flyway (`V1`–`V6`) | `internal` only |
| `worker` | Java 25, Spring Boot 4, `kubectl v1.33.0` (`simulation` profile) | `internal` + `kind` only |

Only `web` publishes a host port (`127.0.0.1:3000`). The `api` container runs as non-root `USER 10001` with no outbound internet access and no cluster credentials.

---

## Quick Start (Local Development)

Requires Docker and Docker Compose.

```sh
cp .env.example .env
# Edit .env and set DB_PASSWORD and WORKER_DB_PASSWORD (e.g. openssl rand -base64 24)
docker compose up --build -d
```

Open `http://127.0.0.1:3000`. On a fresh database volume, `deploy/db-init/01-worker-role.sh` creates the least-privilege `risk_worker` role using `WORKER_DB_PASSWORD` before Flyway runs.

### UI Views
- **Check** (`/`) — validate raw YAML, Helm charts, or Kustomize bundles against Kubernetes `1.29`–`1.33`.
- **History** (`/history`) — browse past analyses, compare any two revisions, and export JSON or SARIF 2.1.0.
- **Simulations** (`/simulations`) — queue baseline-to-candidate rollout tests and inspect step events.
- **Waivers** (`/waivers`) — create and revoke team-scoped waivers (owner, reason, expiry ≤ 365 days).
- **Audit log** (`/audit`) — inspect the team-scoped, append-only audit trail.

---

## Authentication & Team RBAC (OIDC)

Local development defaults to `OIDC_ENABLED=false` (`local-dev`, team `default`). Outside local dev, configure an OIDC provider (Keycloak, Okta, Entra ID):

| Variable | Description | Default |
| --- | --- | --- |
| `OIDC_ENABLED` | Require authentication on `/api/**` | `false` |
| `OIDC_ISSUER_URI` | OIDC issuer base URL | *(required when enabled)* |
| `OIDC_JWK_SET_URI` | Optional internal JWKS URI override (useful on `internal: true` networks) | `""` |
| `OIDC_CLIENT_ID` | OAuth2 client ID | *(required when enabled)* |
| `OIDC_CLIENT_SECRET` | OAuth2 client secret | *(required when enabled)* |
| `OIDC_GROUPS_CLAIM` | Claim containing group memberships | `groups` |
| `OIDC_ADMIN_GROUP` | Group mapped to `ROLE_ADMIN` (cross-team visibility) | `platform-admins` |

When enabled, `/api/**` accepts either an OIDC browser session (with CSRF protection via `X-XSRF-TOKEN`) or an `Authorization: Bearer <jwt>` token (for CI). Every analysis, waiver, simulation, and audit endpoint enforces team membership and records denied attempts as `ACCESS_DENIED`.

---

## CI Integration

[examples/ci/k8s-risk-check.sh](examples/ci/k8s-risk-check.sh) exits non-zero on `BLOCK`, `NOT_EVALUATED` (default; override with `FAIL_ON_NOT_EVALUATED=false`), authentication errors, API errors, invalid JSON, or timeouts.

```sh
K8S_RISK_URL=http://127.0.0.1:3000 \
K8S_RISK_TEAM=team-a \
K8S_VERSION=1.32 \
K8S_RISK_TIMEOUT=15 \
FAIL_ON_NOT_EVALUATED=true \
OIDC_TOKEN_URL=https://idp.example.com/realms/k8s-risk/protocol/openid-connect/token \
OIDC_CLIENT_ID=... \
OIDC_CLIENT_SECRET=... \
./examples/ci/k8s-risk-check.sh path/to/manifest.yaml
```

Alternatively pass `K8S_RISK_BEARER_TOKEN` or `K8S_RISK_COOKIE`. See [examples/ci/github-actions.yml](examples/ci/github-actions.yml).

---

## Disposable-Cluster Simulations (`kind` + Calico)

The simulation worker runs only under the Compose `simulation` profile and refuses to target any cluster missing the `kind-` context prefix (configurable via `SIM_ALLOWED_CONTEXT_PREFIX`), the `kube-system/k8s-risk-disposable` marker, or a ready NetworkPolicy-enforcing CNI (Calico or Cilium).

```sh
./scripts/setup-kind.sh
docker compose --profile simulation up --build -d
```

Rotate the short-lived (`24h`) non-admin ServiceAccount kubeconfig without recreating the cluster:

```sh
./scripts/rotate-worker-token.sh
```

### Simulation Safety Controls
- **Allowlisted kinds only:** `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Pod`, `Job`, `CronJob`, `Service` (`ClusterIP` only, no `externalIPs`), `ConfigMap`, `Secret`, `PodDisruptionBudget`. Rejects `NetworkPolicy`, RBAC objects, `ServiceAccount`, and privileged/host-mounted specs.
- **Registry & pod hardening:** Approved registries only, `automountServiceAccountToken: false`, no added capabilities except `NET_BIND_SERVICE`, `restricted` Pod Security level, `ResourceQuota`, and `LimitRange`.
- **Secret handling:** Replaces `Secret` data and sensitive literal `env` values with dummy placeholders; rejects secret-bearing `ConfigMap`, `command`, `args`, or `annotations`; redacts pod events and audit details.
- **Network isolation:** Default-deny ingress and egress (including DNS), verified before every rollout with a live probe (`PEER=BLOCKED`, `DNS=BLOCKED`).
- **Least-privilege RBAC:** Per-namespace `RoleBinding` inside `sim-*` namespaces only, enforced by `ValidatingAdmissionPolicy` rules blocking bindings or namespace creation outside `sim-*` and denying access to `kube-system` Secrets.
- **Rollout, stability, rollback & cleanup:** Watches a post-rollout stability window (`SIM_STABILITY_SECONDS=15`) to catch containers that crash after initially starting, rolls back by restoring the full baseline and deleting candidate-only resources, cleans up under a dedicated timeout budget (`30s`), and reaps orphaned jobs/payloads/namespaces on crash recovery.

---

## Development & Testing

| Check | Command |
| --- | --- |
| Backend unit, integration & parity tests | `cd backend && mvn -B test -Dparity.fixture=../tests/fixtures/policy-parity.json` |
| Worker unit & parity tests | `cd worker && mvn -B test -Dparity.fixture=../tests/fixtures/policy-parity.json` |
| Frontend smoke tests | `npm --prefix frontend test` |
| Frontend production build | `npm --prefix frontend run build` |
| Production npm audit | `npm --prefix frontend audit --omit=dev --audit-level=high` |

Repository CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs all suites above plus Trivy filesystem and container image scans failing on `HIGH,CRITICAL`. [.github/dependabot.yml](.github/dependabot.yml) schedules weekly dependency updates.

---

## Known Limitations & Current Status

- **Open Trivy `HIGH,CRITICAL` findings (upstream upgrades pending):** Local Trivy `0.59.1` scans reported fixable advisories in base images, bundled Java dependencies, and pinned CLI binaries:
  - `k8s-risk-web` (`alpine 3.24.4`): `9 HIGH`, `0 CRITICAL`.
  - `k8s-risk-api`: `6 HIGH` (Ubuntu), `34 HIGH / 12 CRITICAL` (Java JAR — e.g. `spring-boot 4.0.0`, `tomcat-embed-core 11.0.14`, `spring-security-web`, `spring-webmvc`), `60 HIGH / 2 CRITICAL` (`helm v3.17.0`), `31 HIGH / 1 CRITICAL` (`kustomize v5.6.0`), `5 HIGH` (`pebble`).
  - `k8s-risk-worker`: `6 HIGH` (Ubuntu), `14 HIGH / 1 CRITICAL` (Java JAR — `spring-boot 4.0.0`), `41 HIGH / 1 CRITICAL` (`kubectl v1.33.0`), `5 HIGH` (`pebble`).
  - CI's Trivy gate (`exit-code: "1"`) will fail until these versions are bumped.
- **Legacy `V4` migration compatibility:** `V4__simulations.sql` is preserved unmodified so existing Flyway checksums remain valid. In Compose, `deploy/db-init/01-worker-role.sh` creates `risk_worker` with `WORKER_DB_PASSWORD` before Flyway runs. For non-Compose production deployments running Flyway directly, pre-create `risk_worker` with a strong password or rotate it immediately after initial migration.
- **External OIDC vs. no-egress rendering:** Because `api` runs on an `internal: true` network in Compose, production deployments using an external IdP should move Helm/Kustomize rendering into a dedicated no-egress job/sidecar or enforce Kubernetes `NetworkPolicy` egress rules.
- **Local `kind` node pin:** `kindest/node:v1.32.2` is pinned in `deploy/kind-config.yaml` to avoid a `containerd` 2.0 sandbox-recovery crash loop observed on `v1.33.0` under Docker Desktop.
- **Browser & CI runner verification:** Interactive desktop browser click-through (Chrome remote debugging unavailable locally; covered by Vitest + Testing Library smoke tests) and live GitHub Actions execution of `.github/workflows/ci.yml` have not been run in this environment.
- **Scope of `PASS`:** A `PASS` verdict covers only the bundled schemas, API lifecycle table, static rules, and cross-resource checks; it is not a guarantee that a deployment is safe in production.
