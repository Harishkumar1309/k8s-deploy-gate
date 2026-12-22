# Codebase Refactoring & Maintainability Pass

This document records the structural refactoring performed across `backend/`, `worker/`, and `frontend/` to turn terse, monolithic, and minimally documented code into idiomatic, maintainable, developer-friendly modules—**with zero behavioral, API, security, or visual regressions**.

## Guiding Principles

1. **Preserve all contracts & security guarantees:** No REST endpoint, database schema, Flyway migration, RBAC policy, secret-redaction pattern, or frontend visual design was changed.
2. **Decompose large methods and files by responsibility:** Split multi-purpose classes/components into clear, cohesive units that developers can read top-to-bottom without excessive scrolling.
3. **Explain *why*, not *what*:** Added Javadocs on classes and key methods plus concise inline comments documenting security invariants, ordering constraints, YAML limits, and timeout math.
4. **Explicitly document intentional duplication across isolation boundaries:** `backend` and `worker` are built into separate container images with no shared runtime JAR. Their policy and sanitizer utilities remain intentionally separate for defense-in-depth and image isolation.

## Changes by Module

### Backend (`backend/src/main/java/io/risk/`)

| File | Refactoring Summary |
| --- | --- |
| `Application.java` | Standard formatting and class Javadoc. |
| `AuditService.java` | Explicit constants (`MAX_DETAIL_LENGTH`, `AUDIT_QUERY_LIMIT`), explicit imports, Javadocs, and comment explaining regex sanitization ordering. |
| `AuditController.java` | Class Javadoc. |
| `AuthController.java` | Clarified CSRF cookie materialization in `/api/auth/me` and explicit imports. |
| `UserContext.java` | Extracted `extractActor(Authentication)` and `isNonBlank(String)`; added Javadocs on team resolution and 403 audit behavior. |
| `SecurityConfig.java` | Extracted `configureCsrf(...)`, `configureOidc(...)`, and `readGroupValues(...)`; documented non-HttpOnly CSRF cookie rationale, Bearer CSRF bypass, and `OIDC_JWK_SET_URI` override for Docker networks. |
| `WaiverService.java` *(new)* | Extracted from `WaiverController.java` so HTTP routing and database/matching logic live in separate files. |
| `WaiverController.java` | Now contains only the REST controller; extracted `validateCreateRequest(...)` and `WAIVER_QUERY_LIMIT`. |
| `Validator.java` | Extracted `createSafeYamlParser()`, `extractPodSpec(...)`, and `checkContainer(...)`; added braces to all blocks, Javadocs, and clear comments on why schema validation is skipped for removed APIs and why init containers omit readiness checks. |
| `K8sApiLifecycle.java` | Extracted `findMatchingRule(...)`; added Javadocs and structured formatting. |
| `SchemaValidator.java` | Added Javadocs and rationale comments on Draft-07 pinning, Secret message redaction, and SnakeYAML `Date`/key normalization. |
| `SarifExporter.java` | Extracted `buildResult(...)` and promoted SARIF metadata values to named constants. |
| `AnalysisController.java` | Decomposed `runAnalysis(...)` into `applyWaivers(...)`, `calculateScore(...)`, `determineVerdict(...)`, `persistAnalysis(...)`, and `sha256(...)`; decomposed `loadAuthorizedReport(...)` into `mapFindingRows(...)` and `parseChecksJson(...)`; extracted `indexByRuleAndResource(...)`. |
| `SimulationController.java` | Decomposed `enqueue(...)` into `recordRejection(...)`, `recordQueued(...)`, and `combinePrefixed(...)`. |
| `CrossResourceValidator.java` | Introduced `ResourceIndex` record; extracted `indexDocuments(...)`, `toWorkload(...)`, `checkServicePorts(...)`, `collectContainerPorts(...)`, `checkVolumeRefs(...)`, `checkContainerRefs(...)`, `evaluatePdbBudget(...)`, `hasUnsupportedOperator(...)`, `parsePercent(...)`, and `formatResource(...)`. Replaced single-letter identifiers with descriptive names. |
| `ManifestRenderer.java` | Introduced `SandboxDirs` record; decomposed `render(...)` into `validateRequest(...)`, `createSandboxDirectories(...)`, `writeInputFiles(...)`, `buildCommand(...)`, and `executeSandboxed(...)`; shared `parseYamlMap(...)` and `fileNameOf(...)` between Helm and Kustomize pre-scans. |
| `SimulationPolicy.java` | Decomposed `validateAndSanitize(...)` into `processDocument(...)`, `checkSensitiveEntries(...)` (reused for ConfigMaps and annotations), `replaceSecretSection(...)`, `checkContainer(...)`, `checkSecurityContext(...)`, `redactContainerEnv(...)`, and `dumpYaml(...)`. Documented intentional isolation from `WorkerPolicy.java`. |

### Worker (`worker/src/main/java/io/risk/worker/`)

| File | Refactoring Summary |
| --- | --- |
| `WorkerApplication.java` | Class Javadoc. |
| `EventSanitizer.java` | Documented regex ordering and intentional isolation from `backend`'s `AuditService.sanitize`. |
| `ClusterGuard.java` | Explicit imports, readable formatting, and Javadoc. |
| `KubectlClient.java` | Extracted `writeStdin(...)`, explicit `MAX_STDOUT_BYTES`/`MAX_STDERR_BYTES` constants, Javadocs, and fixed `java.time.Duration` import caught during compilation. |
| `SimulationConfig.java` | Javadoc explaining step budget sum vs. independent cleanup budget. |
| `SimulationPoller.java` | Extracted `persistOutcome(...)` and added Javadoc on `FOR UPDATE SKIP LOCKED` queueing and immediate payload purging. |
| `SimulationReaper.java` | Extracted `deleteNamespaceAsync(...)` and `WORKER_LABEL_SELECTOR`; documented the `updated == 0` idempotency guard against startup/scheduled sweep races. |
| `WorkerPolicy.java` | Decomposed into `processDocument(...)`, `checkService(...)`, `checkConfigMap(...)`, `checkSensitiveEntries(...)`, `replaceSecretSection(...)`, `checkContainer(...)`, and `dumpYaml(...)`. Documented intentional isolation from `SimulationPolicy.java`. |
| `SimulationRunner.java` | Decomposed monolithic `run(...)` into `rejectPolicy(...)`, `provisionSandbox(...)`, `deployAndVerifyBaseline(...)`, `upgradeAndVerifyCandidate(...)`, `rollbackToBaseline(...)`, `cleanupNamespaces(...)`, `isOwnedByJob(...)`, `checkContainerStatuses(...)`, and `isTimeoutFailure(...)`. Also fixed a live-caught RBAC propagation race in `runNetworkProbe(...)` by applying `Namespace` + `RoleBinding` before `probeServerPod` with a short bounded retry (`5 x 500ms`) on transient `Forbidden`. Preserved all package-private test helpers unchanged. |

### Frontend (`frontend/`)

Visual appearance, CSS colors, layout, DOM structure, and API behavior are **unchanged** from `9816e6f`.

| File | Refactoring Summary |
| --- | --- |
| `index.html`, `vite.config.js`, `package.json` | Reformatted cleanly without changing dependencies (keeping `package-lock.json` valid for `npm ci`). |
| `src/style.css` | Expanded minified single-line rules into readable, commented multi-line CSS with identical selectors and values. |
| `src/api.js` *(new)* | Shared `K8S_VERSIONS`, `formatLabel`, `verdictListClass`, `simulationListClass`, and CSRF-aware `apiFetch`. |
| `src/components/ReportView.jsx` *(new)* | Verdict, check status, findings, and waived findings view. |
| `src/components/CheckTab.jsx` *(new)* | YAML / Helm / Kustomize input and submission tab. |
| `src/components/HistoryTab.jsx` *(new)* | History list, exports, and revision comparison tab. |
| `src/components/SimulationsTab.jsx` *(new)* | Simulation submission form, step-event detail view, and queue list. |
| `src/components/WaiversTab.jsx` *(new)* | Active waivers list, creation form, and revocation handler. |
| `src/components/AuditTab.jsx` *(new)* | Read-only team-scoped audit log view. |
| `src/App.jsx` *(new)* | Top-level session bootstrap, team selector, tab bar, and data loading. |
| `src/main.jsx` | Simplified to mount `<App />` and import `style.css`. |

## Intentional Duplication Across Modules

- `backend/src/main/java/io/risk/SimulationPolicy.java` ↔ `worker/src/main/java/io/risk/worker/WorkerPolicy.java`
- `backend/src/main/java/io/risk/AuditService.java` (`sanitize`) ↔ `worker/src/main/java/io/risk/worker/EventSanitizer.java`

Keeping these classes duplicated avoids introducing a shared Maven module and prevents coupling the API and worker Docker images. The worker must remain free of web/OIDC/Helm/Kustomize dependencies and independently enforce policy against anything placed in the database queue.

## Verification

- **Backend build & tests (inside `api` image build with `helm` and `kustomize`):**
  - `Tests run: 65, Failures: 0, Errors: 0, Skipped: 0`.
  - Standalone `maven:3.9-eclipse-temurin-25` run: `Tests run: 65, Failures: 0, Errors: 0, Skipped: 2` (the two Helm/Kustomize tests requiring binaries installed in the `api` Dockerfile).
- **Worker build & tests:**
  - `Tests run: 9, Failures: 0, Errors: 0, Skipped: 0`.
- **Docker Compose stack (`docker compose --profile simulation up --build -d`):**
  - `k8s-risk-db-1`, `k8s-risk-api-1`, `k8s-risk-web-1`, and `k8s-risk-worker-1` all built and running.
- **Live HTTP smoke test against `http://127.0.0.1:3000`:**
  - `GET /` → `HTTP 200` (`<title>Deployment risk check</title>`), `GET /api/health` → `{"status":"ok"}`.
  - Valid manifest `POST /api/analyses` → `PASS`, score `0`, `0` findings.
  - Invalid manifest `POST /api/analyses` → `BLOCK`, score `100`, `11` findings; `compare` delta `+100`; SARIF `2.1.0` with `11` results; audit `SECRET_LEAKED: False`.
- **Live `kind` simulations (`kind-k8s-risk-sim`, Calico `v3.29.3`):**
  - Rejected (`NetworkPolicy`, `hostNetwork`, unapproved registry, `privileged`) → `REJECTED`.
  - Valid (`cab0b735-...`) → `PASSED` (`PEER=BLOCKED, DNS=BLOCKED`, 15s stability window, candidate-only deleted on rollback, namespaces cleaned up).
  - Exit-soon (`8787afdc-...`) → `FAILED` (`terminated (exitCode=1)` during stability window, rolled back, cleaned up).
  - Failing readiness probe (`45ba9200-...`) → `FAILED` (`rollout timed out waiting for readiness after 44s`, not `TIMED_OUT`, rolled back, cleaned up).
- **Worker-kill crash reaper (`0fc02f5b-...`):**
  - Killed worker mid-simulation (`RUNNING`, `payload_rows=1`), backdated `deadline_at` to `-120s`, restarted worker → `TIMED_OUT`, `payload_left=0`, `audit_entries=1`, `ns_exists=False`, `probe_exists=False`.
- **Live Keycloak `26.0` OIDC & CI script checks (temp containers removed afterwards):**
  - Unauth `401`, forged cookie `401`, login redirect `302`, HTML form authorization-code login → `SESSION_ME: 200 (alice, team-a)`, logout → `200`, post-logout `401`.
  - Cross-team RBAC: analysis `team_b=403 / admin=200`, waiver revoke `team_b=403 / team_a=200`, simulation `team_b=403 / admin=200`, audit isolation confirmed.
  - CI script (`examples/ci/k8s-risk-check.sh`): `team_a=0`, `team_b_403=4`, `no_auth=4`, `not_eval_default=1`.
  - Expired JWT (2s lifespan + 60s Spring skew, waited 62.5s) → `401`.
- **Waivers, Helm/Kustomize & blocked egress:**
  - Waiver validation (`past=400`, `>365d=400`, `missing_owner=400`), create `201`, applied (`PASS`, `waived=1`), revoke `200`.
  - Helm render `200 PASS`, remote Helm repo `400`; Kustomize render `200 PASS`, remote ref `400`, `helmCharts` `400`.
  - Inside `k8s-risk-api-1` (`k8s-risk_internal`, `internal=true`): `db:5432` reachable, `1.1.1.1:443` blocked, external DNS blocked.
- **Cleanup:** Zero `sim-*` namespaces, zero temporary Keycloak/OIDC containers, `payload_rows=0`.

## What Was Not Re-Run

- Interactive browser click-through (Chrome remote debugging `DevToolsActivePort` is not active in this environment).
- Natural 4.5-minute crash timeout expiry (`deadline_at` was backdated in PostgreSQL to trigger the reaper immediately).
