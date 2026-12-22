# Architecture

This document matches the implemented code across `backend/`, `worker/`, `frontend/`, `deploy/`, `scripts/`, and `examples/ci/`.

## System Overview

```mermaid
flowchart LR
  User["Browser / CI"] -->|"127.0.0.1:3000 (edge)"| Web["web (nginx + React 19)"]
  Web -->|"/api, /oauth2, /login (internal)"| Api["api (Spring Boot 4, Java 25)"]
  Api -->|"JDBC (internal)"| Db["db (PostgreSQL 18)"]
  Api -.->|"Optional OIDC/JWKS (internal)"| Idp["OIDC Provider (e.g. Keycloak)"]
  Worker["worker (Spring Boot 4, Java 25, simulation profile)"] -->|"JDBC risk_worker role (internal)"| Db
  Worker -->|"TLS + SA token (kind network)"| Kind["Disposable kind cluster + Calico"]
```

## Components

### 1. Frontend (`frontend/`)
- React 19 + Vite 7 static bundle served by `nginx:stable-alpine`.
- Only published host port: `127.0.0.1:3000:80` (loopback only).
- `nginx.conf` proxies `/api/`, `/oauth2/`, and `/login/` to `http://api:8080` and caps request body size at `2m`.
- Tabs in `frontend/src/App.jsx` and `frontend/src/components/` (mounted by `frontend/src/main.jsx`):
  - **Check**: YAML upload/paste, sandboxed Helm chart, or sandboxed Kustomize bundle; Kubernetes version selector (`1.29`–`1.33`).
  - **History**: list past analyses, view detail, export JSON/SARIF, and compare base vs target revisions.
  - **Simulations**: queue baseline vs candidate simulations on the disposable cluster, refresh status, and inspect step events.
  - **Waivers**: create and revoke team-scoped waivers (rule, resource or `*`, owner, reason, future expiry ≤ 365 days).
  - **Audit log**: view team-scoped append-only audit entries.
- Sends `X-XSRF-TOKEN` from the `XSRF-TOKEN` cookie on state-changing requests.

### 2. API (`backend/`)
Spring Boot 4.0.0 (Java 25), running as non-root `USER 10001` on Docker network `internal` (`internal: true`, no outbound internet egress).

- **Validation pipeline** (`Validator.java`, `K8sApiLifecycle.java`, `SchemaValidator.java`, `CrossResourceValidator.java`):
  - Safe SnakeYAML parsing (`SafeConstructor`, code point limit 500,000, max aliases 20, duplicate keys forbidden).
  - Version-aware removed (`CRITICAL` → `BLOCK`) and deprecated (`MEDIUM`) API checks for Kubernetes `1.29`–`1.33`.
  - Bundled offline gzipped standalone-strict JSON schemas (`80` files, `2.61 MB`) in `backend/src/main/resources/schemas/` via `com.networknt:json-schema-validator:3.0.9`. Schema violations for `Secret` resources redact values.
  - Workload security rules: `structure`, `removed-api`, `deprecated-api`, `yaml`, `replicas`, `host-network`, `host-path`, `containers`, `image-tag`, `requests`, `memory-limit`, `readiness`, `privileged`, `escalation`, `non-root`, `plaintext-secret`.
  - Cross-resource checks (namespace-scoped): Service selectors and numeric/named `targetPort`, missing `ConfigMap`/`Secret` and keys across `volumes`/`envFrom`/`env.valueFrom`/`imagePullSecrets` (respecting `optional: true`), and `PodDisruptionBudget` selectors, budgets, and coverage for multi-replica workloads.
  - Incomplete or unsupported checks report `NOT_EVALUATED` — never `PASS`.
- **Rendering** (`ManifestRenderer.java`):
  - `POST /api/analyses/render` runs pinned `helm v3.17.0` or `kustomize v5.6.0` inside an ephemeral temp directory deleted in `finally`.
  - Enforces max 100 files / 1 MB upload / 500 KB output / 15s timeout, strict relative-path traversal rejection, DNS-label validation, stripped subprocess environment (`KUBECONFIG=/dev/null`), empty Helm repo config/cache, Kustomize `--load-restrictor LoadRestrictionsRootOnly` (no plugins/exec/Helm inflation), and pre-scan rejection of remote repo/resource URLs.
  - Combined with the `internal: true` Docker network, rendering processes have zero outbound internet access.
- **Auth, RBAC, Waivers & Audit** (`SecurityConfig.java`, `UserContext.java`, `AuthController.java`, `WaiverController.java`, `WaiverService.java`, `AuditService.java`, `AuditController.java`):
  - When `OIDC_ENABLED=true`: enforces Spring Security OAuth2 authorization-code login **and** OAuth2 Resource Server JWT Bearer auth (for CI). Maps `groups` claim (configurable via `OIDC_GROUPS_CLAIM`) to `TEAM_*` and `OIDC_ADMIN_GROUP` to `ROLE_ADMIN`. Unauthenticated `/api/**` calls return `401` JSON. CSRF is enforced for cookie sessions and bypassed only for `Authorization: Bearer` requests.
  - When `OIDC_ENABLED=false`: explicit local-dev identity (`local-dev`, team `default`).
  - All team-scoped endpoints (`analyses`, `waivers`, `audit`, `simulations`) enforce membership or `ROLE_ADMIN`; denied access returns `403` and logs `ACCESS_DENIED`.
  - Waivers require owner, reason, and future expiry ≤ 365 days. Matched findings remain visible in `waivedFindings` and SARIF `suppressions`.
  - Raw YAML and secret values are never stored or logged. `AuditService.sanitize` redacts PEM private keys, JWTs, AWS keys, GitHub tokens, URI credentials, Bearer tokens, and `password=/passwd=/secret=/token=/api_key=/client_secret=/authorization=`.
- **Exports & Comparison** (`AnalysisController.java`, `SarifExporter.java`):
  - `GET /api/analyses/{id}`, `GET /api/analyses/compare?base=...&target=...`, `GET /api/analyses/{id}/export?format=json|sarif` (SARIF 2.1.0).
- **Simulation Intake** (`SimulationController.java`, `SimulationPolicy.java`):
  - `POST /api/simulations` validates and sanitizes both baseline and candidate manifests **before** enqueueing.
  - Allowlist: `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `Pod`, `Job`, `CronJob`, `Service` (`ClusterIP` only, no `externalIPs`), `ConfigMap`, `Secret`, `PodDisruptionBudget`.
  - Rejects `NetworkPolicy`, RBAC objects, `ServiceAccount`, unapproved registries, `automountServiceAccountToken: true`, capabilities other than `NET_BIND_SERVICE`, `privileged`, `allowPrivilegeEscalation: true`, `hostNetwork`/`hostPID`/`hostIPC`/`hostPath`/`hostPort`, and secret-bearing `ConfigMap`, `command`, `args`, or `annotations`.
  - Replaces `Secret` `data`/`stringData` and sensitive literal `env` values with dummy placeholders; strips `imagePullSecrets`.

### 3. Simulation Worker (`worker/`, Compose profile `simulation`)
Separate Spring Boot 4.0.0 non-web process (`USER 10001`), running with pinned `kubectl v1.33.0`, least-privilege PostgreSQL role `risk_worker`, and no OIDC/cloud/production credentials.

- **Disposable Cluster Guard** (`ClusterGuard.java`):
  - Requires kubeconfig context matching `SIM_ALLOWED_CONTEXT_PREFIX` (default `kind-`), `kube-system/k8s-risk-disposable` ConfigMap (`disposable=true`), and a ready `calico-node` or `cilium-` pod. Otherwise reports `NOT_EVALUATED`.
- **Minimal RBAC & Admission Policies** (`deploy/worker-rbac.yaml`):
  - `ClusterRole/k8s-risk-worker` holds **no** cluster-wide `Secret` or workload permissions; it can only manage `namespaces` and `rolebindings` and `bind` `resourceNames: ["k8s-risk-sim-ns"]`.
  - `ClusterRole/k8s-risk-sim-ns` is bound per-namespace (`RoleBinding/k8s-risk-worker-sim`) only inside ephemeral `sim-*` namespaces.
  - `ValidatingAdmissionPolicy/k8s-risk-worker-rolebinding-scope` denies creating/updating/deleting `RoleBinding`s outside `sim-*` or binding any role other than `k8s-risk-sim-ns`.
  - `ValidatingAdmissionPolicy/k8s-risk-worker-namespace-scope` denies creating/deleting namespaces outside `sim-*`.
- **Execution Lifecycle** (`SimulationRunner.java`, `SimulationPoller.java`):
  1. Cluster guard + enforcing CNI check.
  2. Defense-in-depth policy re-validation and namespace rewrite (`WorkerPolicy.java`).
  3. Create `sim-<id>` namespace with `pod-security.kubernetes.io/{enforce,audit,warn}=restricted`, per-namespace `RoleBinding`, `ResourceQuota`, `LimitRange`, and strict default-deny `NetworkPolicy` (`ingress: []`, `egress: []`, blocking DNS too).
  4. Live default-deny egress probe (sibling `sim-probe-<id>` server + client in `sim-<id>` verifying `PEER=BLOCKED` and `DNS=BLOCKED`). Aborts as `NOT_EVALUATED` if the probe cannot run, `FAILED` if traffic gets through.
  5. Deploy baseline and wait for rollout health.
  6. Upgrade to candidate, wait for rollout health, then watch the post-rollout stability window (`SIM_STABILITY_SECONDS=15`) checking restarts, failure waiting reasons, non-zero exits, and readiness.
  7. Roll back by deleting candidate-only resources and re-applying the full sanitized baseline (including `ConfigMap`s and `Secret`s), verifying baseline health.
  8. Unconditional cleanup in `finally` using its own dedicated `SIM_CLEANUP_TIMEOUT_SECONDS=30` budget (deletes `sim-<id>` and `sim-probe-<id>`), followed by immediate deletion of `simulation_payload`.
- **Timeouts** (`SimulationConfig.java`, validated on startup):
  - `preflight (40s) + baseline (45s) + candidate (60s incl. 15s stability) + rollback (45s) = 190s <= total (210s)`.
  - Dedicated `cleanup (30s)` runs outside the main deadline.
  - Step-level timeouts report `FAILED` (with timeout reason); exceeding the overall deadline or reaper expiry reports `TIMED_OUT`.
- **Reaper** (`SimulationReaper.java`):
  - Runs on startup and every `30s` to reap expired `sim-*` namespaces, mark stuck `RUNNING` simulations past `deadline_at + 60s` as `TIMED_OUT` (idempotent `updated == 0` guard prevents duplicate audit rows), purge `simulation_payload` rows, and emit one `SIMULATION_TIMED_OUT` audit event.

## Database Schema (Flyway)

| Migration | Summary |
| --- | --- |
| `V1__initial_schema.sql` | Creates `analysis` and `finding` tables. |
| `V2__teams_waivers_audit.sql` | Adds `team`/`created_by` to `analysis`; creates `waiver` and append-only `audit_log`. |
| `V3__finding_detail_and_revisions.sql` | Adds `waived_count`/`checks_json` to `analysis`; adds `waived`/waiver metadata columns to `finding`. |
| `V4__simulations.sql` | Creates `simulation` and ephemeral `simulation_payload`; creates least-privilege `risk_worker` role (pre-created by `deploy/db-init/01-worker-role.sh` in Compose so no default password is used). |
| `V5__ensure_k8s_version.sql` | Ensures `analysis.k8s_version` exists when baselining from pre-Flyway schemas. |
| `V6__align_simulation_defaults.sql` | Aligns `simulation.k8s_version` default to `'1.32'` to match `analysis` and `K8sApiLifecycle.DEFAULT_VERSION`. |

## Network Boundaries

- `edge`: attached only to `web` (`127.0.0.1:3000:80`).
- `internal` (`internal: true`): `db`, `api`, `web` (proxy leg), `worker` (DB leg). Blocks outbound internet egress for `api` (including Helm/Kustomize) and `db`.
- `kind` (external Docker network): attached only to `worker` so it reaches `https://k8s-risk-sim-control-plane:6443` with full TLS verification.

## API Endpoints

- `GET /api/health` (public)
- `GET /api/auth/me` (public; triggers CSRF cookie)
- `POST /api/auth/logout` (invalidates session, writes audit log)
- `GET /api/analyses/versions` (public)
- `POST /api/analyses`, `POST /api/analyses/render`
- `GET /api/analyses`, `GET /api/analyses/{id}`, `GET /api/analyses/compare?base=&target=`, `GET /api/analyses/{id}/export?format=json|sarif`
- `GET /api/waivers`, `POST /api/waivers`, `DELETE /api/waivers/{id}`
- `GET /api/audit`
- `POST /api/simulations`, `GET /api/simulations`, `GET /api/simulations/{id}`
