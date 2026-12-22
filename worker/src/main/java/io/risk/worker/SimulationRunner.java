package io.risk.worker;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Executes an isolated deployment simulation inside a disposable {@code sim-*} namespace:
 * <ol>
 *   <li>Verify the cluster context is disposable and runs an enforcing CNI.</li>
 *   <li>Re-validate and sanitize baseline/candidate manifests via {@link WorkerPolicy}.</li>
 *   <li>Provision the namespace with restricted Pod Security, quotas, and default-deny egress.</li>
 *   <li>Run a live probe confirming peer and DNS egress are blocked.</li>
 *   <li>Deploy baseline and verify rollout health.</li>
 *   <li>Upgrade to candidate, verify rollout health, and watch a post-rollout stability window.</li>
 *   <li>Roll back to the full baseline and delete candidate-only resources.</li>
 *   <li>Clean up ephemeral namespaces under a dedicated cleanup time budget.</li>
 * </ol>
 */
@Component
public class SimulationRunner {
    public record StepEvent(String step, String status, String message, Instant timestamp) {}
    public record SimulationOutcome(String status, String summary, List<StepEvent> events) {}
    record HealthResult(boolean ok, boolean stepTimedOut, String message) {}

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> ROLLOUT_KINDS = Set.of("Deployment", "StatefulSet", "DaemonSet");
    private static final Set<String> FAIL_WAITING_REASONS = Set.of(
        "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull",
        "CreateContainerConfigError", "CreateContainerError", "RunContainerError", "InvalidImageName");

    private final KubectlClient kubectl;
    private final ClusterGuard guard;
    private final SimulationConfig config;

    public SimulationRunner(KubectlClient kubectl, ClusterGuard guard, SimulationConfig config) {
        this.kubectl = kubectl;
        this.guard = guard;
        this.config = config;
    }

    public SimulationOutcome run(UUID id, String namespace, String baselineYaml, String candidateYaml) {
        List<StepEvent> events = new ArrayList<>();
        Instant deadline = Instant.now().plus(config.totalTimeout());
        String probeNs = "sim-probe-" + id.toString().substring(0, 12);

        try {
            var guardRes = guard.verifyDisposableCluster(stepBudget(config.preflightTimeout(), deadline));
            if (!guardRes.ok()) {
                String status = guardRes.notEvaluated() ? "NOT_EVALUATED" : "FAILED";
                record(events, "cluster-guard", status, guardRes.reason());
                return new SimulationOutcome(status, guardRes.reason(), events);
            }
            record(events, "cluster-guard", "PASSED", guardRes.reason());

            var base = WorkerPolicy.validateAndSanitizeForNamespace(baselineYaml, namespace, config.allowedRegistries());
            var cand = WorkerPolicy.validateAndSanitizeForNamespace(candidateYaml, namespace, config.allowedRegistries());
            if (!base.allowed() || !cand.allowed()) {
                return rejectPolicy(base, cand, events);
            }
            record(events, "policy", "PASSED",
                "Validated baseline (" + base.resources().size() + " resource(s)) and candidate ("
                    + cand.resources().size() + " resource(s)).");

            Instant expiresAt = deadline.plus(config.cleanupTimeout()).plusSeconds(60);
            SimulationOutcome setupFailure = provisionSandbox(namespace, id.toString(), expiresAt, deadline, events);
            if (setupFailure != null) {
                return setupFailure;
            }

            String probeOutcome = runNetworkProbe(namespace, probeNs, id.toString(), expiresAt, deadline, events);
            if (!probeOutcome.equals("PASSED")) {
                String summary = probeOutcome.equals("NOT_EVALUATED")
                    ? "Not evaluated: live default-deny egress probe could not complete."
                    : "Default-deny NetworkPolicy failed live egress probe.";
                return new SimulationOutcome(probeOutcome, summary, events);
            }

            SimulationOutcome baselineFailure = deployAndVerifyBaseline(namespace, base, deadline, events);
            if (baselineFailure != null) {
                return baselineFailure;
            }

            HealthResult candidateResult = upgradeAndVerifyCandidate(namespace, cand, deadline, events);
            SimulationOutcome rollbackFailure = rollbackToBaseline(namespace, base, cand, deadline, events);
            if (rollbackFailure != null) {
                return rollbackFailure;
            }

            if (!candidateResult.ok()) {
                return new SimulationOutcome(
                    "FAILED", candidateResult.message() + " Rolled back cleanly to baseline.", events);
            }
            return new SimulationOutcome(
                "PASSED",
                "Baseline deployed, candidate upgraded and stable, rolled back cleanly to full baseline, and egress blocking verified.",
                events);
        } catch (TimeoutExpiredException e) {
            record(events, "deadline", "TIMED_OUT",
                "Simulation exceeded overall deadline (" + config.totalTimeout().toSeconds() + "s).");
            return new SimulationOutcome("TIMED_OUT", "Simulation exceeded overall deadline.", events);
        } finally {
            cleanupNamespaces(namespace, probeNs, events);
        }
    }

    private SimulationOutcome rejectPolicy(
            WorkerPolicy.Result base, WorkerPolicy.Result cand, List<StepEvent> events) {
        List<String> reasons = new ArrayList<>();
        base.rejections().forEach(r -> reasons.add("[baseline] " + r));
        cand.rejections().forEach(r -> reasons.add("[candidate] " + r));
        String message = EventSanitizer.sanitize(String.join(" | ", reasons));
        record(events, "policy", "REJECTED", message);
        return new SimulationOutcome("REJECTED", message, events);
    }

    private SimulationOutcome provisionSandbox(
            String namespace, String simId, Instant expiresAt, Instant deadline, List<StepEvent> events) {
        String sandboxYaml = namespaceManifest(namespace, simId, expiresAt)
            + "---\n" + roleBindingManifest(namespace)
            + "---\n" + quotaManifest(namespace)
            + "---\n" + limitRangeManifest(namespace)
            + "---\n" + defaultDenyNetworkPolicy(namespace);

        var setupRes = kubectl.runWithStdin(
            stepBudget(config.preflightTimeout(), deadline), List.of("apply", "-f", "-"), sandboxYaml);
        if (!setupRes.ok()) {
            String message = setupRes.timedOut()
                ? "Sandbox namespace setup timed out (step limit)."
                : "Failed to initialize sandbox namespace: " + setupRes.stderr();
            record(events, "sandbox-setup", "FAILED", message);
            return new SimulationOutcome("FAILED", message, events);
        }
        record(events, "sandbox-setup", "PASSED",
            "Created namespace " + namespace
                + " (per-ns RoleBinding, PSA=restricted, quotas, default-deny egress incl. DNS).");
        return null;
    }

    private SimulationOutcome deployAndVerifyBaseline(
            String namespace, WorkerPolicy.Result base, Instant deadline, List<StepEvent> events) {
        var applyRes = kubectl.runWithStdin(
            stepBudget(config.baselineTimeout(), deadline),
            List.of("apply", "-n", namespace, "-f", "-"),
            base.sanitizedYaml());
        if (!applyRes.ok()) {
            String message = applyRes.timedOut()
                ? "Baseline apply failed (step timed out)."
                : "Baseline apply failed: " + applyRes.stderr();
            record(events, "baseline-deploy", "FAILED", message);
            collectNamespaceEvents(namespace, "baseline-events", events, deadline);
            return new SimulationOutcome("FAILED", message, events);
        }

        HealthResult health = waitRolloutHealth(
            namespace, base.resources(), stepBudget(config.baselineTimeout(), deadline));
        if (!health.ok()) {
            record(events, "baseline-rollout", "FAILED", health.message());
            collectNamespaceEvents(namespace, "baseline-events", events, deadline);
            return new SimulationOutcome("FAILED", health.message(), events);
        }
        record(events, "baseline-rollout", "PASSED", "Baseline workloads healthy.");
        return null;
    }

    private HealthResult upgradeAndVerifyCandidate(
            String namespace, WorkerPolicy.Result cand, Instant deadline, List<StepEvent> events) {
        Instant candidateDeadline = Instant.now().plus(stepBudget(config.candidateTimeout(), deadline));
        var applyRes = kubectl.runWithStdin(
            remaining(candidateDeadline),
            List.of("apply", "-n", namespace, "-f", "-"),
            cand.sanitizedYaml());
        if (!applyRes.ok()) {
            String message = applyRes.timedOut()
                ? "Candidate apply failed (step timed out)."
                : "Candidate apply failed: " + applyRes.stderr();
            record(events, "candidate-deploy", "FAILED", message);
            return new HealthResult(false, applyRes.timedOut(), message);
        }

        // Reserve time inside the candidate step budget for the post-rollout stability watch
        // so containers that crash shortly after passing initial readiness still fail.
        Duration rolloutBudget = remaining(candidateDeadline).minus(config.stabilityWindow());
        if (rolloutBudget.isNegative() || rolloutBudget.toSeconds() < 5) {
            rolloutBudget = remaining(candidateDeadline);
        }
        HealthResult rolloutHealth = waitRolloutHealth(namespace, cand.resources(), rolloutBudget);
        if (!rolloutHealth.ok()) {
            record(events, "candidate-rollout", "FAILED", rolloutHealth.message());
            collectNamespaceEvents(namespace, "candidate-events", events, deadline);
            return rolloutHealth;
        }
        record(events, "candidate-rollout", "PASSED", "Candidate rollout reported ready.");

        HealthResult stability = watchStabilityWindow(namespace, config.stabilityWindow(), candidateDeadline, deadline);
        if (!stability.ok()) {
            record(events, "candidate-stability", "FAILED", stability.message());
            collectNamespaceEvents(namespace, "candidate-events", events, deadline);
            return stability;
        }
        record(events, "candidate-stability", "PASSED", stability.message());
        return new HealthResult(true, false, "Candidate upgrade healthy and stable.");
    }

    private SimulationOutcome rollbackToBaseline(
            String namespace,
            WorkerPolicy.Result base,
            WorkerPolicy.Result cand,
            Instant deadline,
            List<StepEvent> events) {
        List<WorkerPolicy.ResourceRef> candidateOnly =
            WorkerPolicy.candidateOnlyResources(base.resources(), cand.resources());
        for (WorkerPolicy.ResourceRef ref : candidateOnly) {
            kubectl.run(
                stepBudget(config.rollbackTimeout(), deadline),
                List.of("delete", ref.kind().toLowerCase(Locale.ROOT), ref.name(),
                    "-n", namespace, "--ignore-not-found=true", "--wait=false"));
        }

        var applyRes = kubectl.runWithStdin(
            stepBudget(config.rollbackTimeout(), deadline),
            List.of("apply", "-n", namespace, "-f", "-"),
            base.sanitizedYaml());
        if (!applyRes.ok()) {
            String message = applyRes.timedOut()
                ? "Rollback restore failed (step timed out)."
                : "Rollback restore failed: " + applyRes.stderr();
            record(events, "rollback", "FAILED", message);
            return new SimulationOutcome("FAILED", message, events);
        }

        HealthResult health = waitRolloutHealth(
            namespace, base.resources(), stepBudget(config.rollbackTimeout(), deadline));
        if (!health.ok()) {
            String message = "Rollback verification failed: " + health.message();
            record(events, "rollback", "FAILED", message);
            collectNamespaceEvents(namespace, "rollback-events", events, deadline);
            return new SimulationOutcome("FAILED", message, events);
        }

        record(events, "rollback", "PASSED",
            "Restored full baseline (" + base.resources().size() + " resource(s)); deleted "
                + candidateOnly.size() + " candidate-only resource(s).");
        return null;
    }

    private void cleanupNamespaces(String namespace, String probeNs, List<StepEvent> events) {
        // Cleanup runs on its own independent deadline so timed-out simulations still tear down.
        Instant cleanDeadline = Instant.now().plus(config.cleanupTimeout());
        var delProbe = kubectl.run(remaining(cleanDeadline),
            List.of("delete", "namespace", probeNs, "--ignore-not-found=true", "--wait=false"));
        var delSim = kubectl.run(remaining(cleanDeadline),
            List.of("delete", "namespace", namespace, "--ignore-not-found=true", "--wait=false"));
        boolean cleanOk = delProbe.ok() && delSim.ok();
        record(events, "cleanup", cleanOk ? "PASSED" : "WARN",
            cleanOk
                ? "Deleted ephemeral namespaces " + namespace + " and " + probeNs + "."
                : "Cleanup issued with warnings: " + delSim.stderr());
    }

    private HealthResult watchStabilityWindow(
            String namespace, Duration window, Instant candidateDeadline, Instant totalDeadline) {
        if (window.isZero() || window.isNegative()) {
            return new HealthResult(true, false, "Stability window skipped (0s).");
        }
        Instant watchEnd = Instant.now().plus(window);
        if (watchEnd.isAfter(candidateDeadline)) {
            watchEnd = candidateDeadline;
        }
        if (watchEnd.isAfter(totalDeadline)) {
            watchEnd = totalDeadline;
        }

        while (true) {
            if (!Instant.now().isBefore(totalDeadline)) {
                throw new TimeoutExpiredException();
            }
            var podsRes = kubectl.run(
                stepBudget(Duration.ofSeconds(5), totalDeadline),
                List.of("get", "pods", "-n", namespace, "-o", "json"));
            if (!podsRes.ok()) {
                return new HealthResult(
                    false, podsRes.timedOut(), "Candidate stability check failed querying pods: " + podsRes.stderr());
            }
            HealthResult check = evaluatePodStability(podsRes.stdout());
            if (!check.ok()) {
                return check;
            }
            Duration rem = Duration.between(Instant.now(), watchEnd);
            if (rem.isZero() || rem.isNegative()) {
                break;
            }
            try {
                Thread.sleep(Math.min(2_000, rem.toMillis()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return new HealthResult(false, false, "Stability watch interrupted.");
            }
        }
        return new HealthResult(true, false,
            "All candidate pods remained Ready with 0 restarts for " + window.toSeconds() + "s.");
    }

    /**
     * Evaluates a {@code kubectl get pods -o json} snapshot to ensure every active workload pod
     * remains Running and Ready with zero container restarts or crash/exit states.
     */
    static HealthResult evaluatePodStability(String podsJson) {
        JsonNode root;
        try {
            root = MAPPER.readTree(podsJson);
        } catch (RuntimeException e) {
            return new HealthResult(false, false, "Could not parse pod status JSON during stability watch.");
        }

        JsonNode items = root.path("items");
        if (!items.isArray() || items.isEmpty()) {
            return new HealthResult(false, false, "No pods present in namespace during stability watch.");
        }

        for (JsonNode pod : items) {
            String podName = pod.path("metadata").path("name").asString("");
            if (pod.path("metadata").has("deletionTimestamp")) {
                continue;
            }
            String phase = pod.path("status").path("phase").asString("");
            boolean isJobPod = isOwnedByJob(pod);
            if (isJobPod && "Succeeded".equals(phase)) {
                continue;
            }

            HealthResult containerIssue = checkContainerStatuses(podName, pod, isJobPod);
            if (containerIssue != null) {
                return containerIssue;
            }
            if (!isJobPod && !"Running".equals(phase)) {
                return new HealthResult(false, false,
                    "Pod " + podName + " phase is '" + phase + "' (expected Running) during stability window.");
            }
        }
        return new HealthResult(true, false, "Stable");
    }

    private static boolean isOwnedByJob(JsonNode pod) {
        Set<String> ownerKinds = new HashSet<>();
        for (JsonNode ref : pod.path("metadata").path("ownerReferences")) {
            ownerKinds.add(ref.path("kind").asString(""));
        }
        return ownerKinds.contains("Job");
    }

    private static HealthResult checkContainerStatuses(String podName, JsonNode pod, boolean isJobPod) {
        for (String section : List.of("initContainerStatuses", "containerStatuses")) {
            boolean isInit = section.equals("initContainerStatuses");
            for (JsonNode cs : pod.path("status").path(section)) {
                String containerName = cs.path("name").asString("");
                int restarts = cs.path("restartCount").asInt(0);
                if (restarts > 0) {
                    return new HealthResult(false, false,
                        "Pod " + podName + " container " + containerName
                            + " restarted (" + restarts + " restart(s)) during stability window.");
                }
                String waitReason = cs.path("state").path("waiting").path("reason").asString("");
                if (FAIL_WAITING_REASONS.contains(waitReason)) {
                    return new HealthResult(false, false,
                        "Pod " + podName + " container " + containerName
                            + " entered " + waitReason + " during stability window.");
                }
                JsonNode terminated = cs.path("state").path("terminated");
                if (!terminated.isMissingNode() && !terminated.isNull()) {
                    int exitCode = terminated.path("exitCode").asInt(0);
                    if (exitCode != 0 || (!isJobPod && !isInit)) {
                        return new HealthResult(false, false,
                            "Pod " + podName + " container " + containerName
                                + " terminated (exitCode=" + exitCode + ") during stability window.");
                    }
                }
                if (!isInit && !cs.path("ready").asBoolean(false)) {
                    return new HealthResult(false, false,
                        "Pod " + podName + " container " + containerName
                            + " is not Ready during stability window.");
                }
            }
        }
        return null;
    }

    private String runNetworkProbe(
            String simNs, String probeNs, String simId, Instant expiresAt, Instant deadline, List<StepEvent> events) {
        try {
            var rbacSetup = kubectl.runWithStdin(
                stepBudget(config.preflightTimeout(), deadline),
                List.of("apply", "-f", "-"),
                namespaceManifest(probeNs, simId, expiresAt)
                    + "---\n" + roleBindingManifest(probeNs));
            if (!rbacSetup.ok()) {
                record(events, "netpol-probe", "NOT_EVALUATED",
                    "Not evaluated: failed creating probe namespace (" + rbacSetup.stderr() + ").");
                return "NOT_EVALUATED";
            }

            // Retry briefly if the API server RBAC cache has not yet propagated the new RoleBinding.
            KubectlClient.CmdResult setup = null;
            for (int attempt = 0; attempt < 5; attempt++) {
                setup = kubectl.runWithStdin(
                    stepBudget(config.preflightTimeout(), deadline),
                    List.of("apply", "-f", "-"),
                    probeServerPod(probeNs, config.probeImage()));
                if (setup.ok() || !setup.stderr().contains("Forbidden")) {
                    break;
                }
                try {
                    Thread.sleep(500);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            if (setup == null || !setup.ok()) {
                String err = setup == null ? "no attempt executed" : setup.stderr();
                record(events, "netpol-probe", "NOT_EVALUATED",
                    "Not evaluated: failed creating probe server (" + err + ").");
                return "NOT_EVALUATED";
            }

            var waitSrv = kubectl.run(
                stepBudget(Duration.ofSeconds(22), deadline),
                List.of("wait", "--for=condition=Ready", "pod/egress-probe-srv", "-n", probeNs, "--timeout=20s"));
            if (!waitSrv.ok()) {
                record(events, "netpol-probe", "NOT_EVALUATED",
                    "Not evaluated: probe server pod did not become Ready.");
                return "NOT_EVALUATED";
            }

            var srvIpRes = kubectl.run(
                stepBudget(Duration.ofSeconds(5), deadline),
                List.of("get", "pod", "egress-probe-srv", "-n", probeNs, "-o", "jsonpath={.status.podIP}"));
            String srvIp = srvIpRes.stdout().trim();
            if (!srvIpRes.ok() || srvIp.isBlank()) {
                record(events, "netpol-probe", "NOT_EVALUATED",
                    "Not evaluated: could not resolve probe server pod IP.");
                return "NOT_EVALUATED";
            }

            var dnsRes = kubectl.run(
                stepBudget(Duration.ofSeconds(5), deadline),
                List.of("get", "service", "kube-dns", "-n", "kube-system", "-o", "jsonpath={.spec.clusterIP}"));
            String dnsIp = (dnsRes.ok() && !dnsRes.stdout().isBlank()) ? dnsRes.stdout().trim() : "10.96.0.10";

            var clientApply = kubectl.runWithStdin(
                stepBudget(Duration.ofSeconds(5), deadline),
                List.of("apply", "-f", "-"),
                probeClientPod(simNs, config.probeImage(), srvIp, dnsIp));
            if (!clientApply.ok()) {
                record(events, "netpol-probe", "NOT_EVALUATED",
                    "Not evaluated: failed creating probe client (" + clientApply.stderr() + ").");
                return "NOT_EVALUATED";
            }

            var waitClient = kubectl.run(
                stepBudget(Duration.ofSeconds(28), deadline),
                List.of("wait", "--for=jsonpath={.status.phase}=Succeeded", "pod/egress-probe-cli",
                    "-n", simNs, "--timeout=25s"));
            if (!waitClient.ok()) {
                record(events, "netpol-probe", "NOT_EVALUATED",
                    "Not evaluated: probe client pod did not complete.");
                return "NOT_EVALUATED";
            }

            var logRes = kubectl.run(
                stepBudget(Duration.ofSeconds(5), deadline),
                List.of("logs", "pod/egress-probe-cli", "-n", simNs));
            String out = logRes.stdout();
            if (!logRes.ok() || !out.contains("PEER=") || !out.contains("DNS=")) {
                record(events, "netpol-probe", "NOT_EVALUATED",
                    "Not evaluated: probe client produced incomplete output.");
                return "NOT_EVALUATED";
            }
            if (out.contains("PEER=OPEN") || out.contains("DNS=OPEN")) {
                record(events, "netpol-probe", "FAILED",
                    "Default-deny breach: " + EventSanitizer.sanitize(out.replace("\n", " ")));
                return "FAILED";
            }

            record(events, "netpol-probe", "PASSED", "Live probe confirmed egress blocked (PEER=BLOCKED, DNS=BLOCKED).");
            return "PASSED";
        } finally {
            kubectl.run(config.cleanupTimeout(),
                List.of("delete", "pod", "egress-probe-cli", "-n", simNs, "--ignore-not-found=true", "--wait=false"));
            kubectl.run(config.cleanupTimeout(),
                List.of("delete", "namespace", probeNs, "--ignore-not-found=true", "--wait=false"));
        }
    }

    private HealthResult waitRolloutHealth(String namespace, List<WorkerPolicy.ResourceRef> refs, Duration budget) {
        Instant stepDeadline = Instant.now().plus(budget);
        for (WorkerPolicy.ResourceRef ref : refs) {
            Duration rem = remaining(stepDeadline);
            long secs = Math.max(1, rem.toSeconds());

            if (ROLLOUT_KINDS.contains(ref.kind())) {
                var res = kubectl.run(rem, List.of(
                    "rollout", "status", ref.kind().toLowerCase(Locale.ROOT) + "/" + ref.name(),
                    "-n", namespace, "--timeout=" + secs + "s"));
                if (!res.ok()) {
                    String reason = isTimeoutFailure(res)
                        ? "rollout timed out waiting for readiness after " + secs + "s"
                        : EventSanitizer.sanitize(res.stderr());
                    return new HealthResult(false, res.timedOut(),
                        ref.kind() + "/" + ref.name() + " rollout failed (" + reason + ")");
                }
            } else if (ref.kind().equals("Pod")) {
                var res = kubectl.run(rem, List.of(
                    "wait", "--for=condition=Ready", "pod/" + ref.name(), "-n", namespace, "--timeout=" + secs + "s"));
                if (!res.ok()) {
                    String reason = isTimeoutFailure(res)
                        ? "timed out waiting for Ready after " + secs + "s"
                        : EventSanitizer.sanitize(res.stderr());
                    return new HealthResult(false, res.timedOut(),
                        "Pod/" + ref.name() + " failed Ready check (" + reason + ")");
                }
            }
        }
        return new HealthResult(true, false, "Healthy");
    }

    private static boolean isTimeoutFailure(KubectlClient.CmdResult res) {
        return res.timedOut() || res.stderr().toLowerCase(Locale.ROOT).contains("timed out");
    }

    private void collectNamespaceEvents(
            String namespace, String step, List<StepEvent> events, Instant deadline) {
        try {
            var res = kubectl.run(stepBudget(Duration.ofSeconds(5), deadline), List.of(
                "get", "events", "-n", namespace, "--sort-by=.lastTimestamp",
                "-o", "jsonpath={range .items[-8:]}{.type} {.reason}: {.message}{\"\\n\"}{end}"));
            if (res.ok() && !res.stdout().isBlank()) {
                for (String line : res.stdout().split("\\R")) {
                    if (!line.isBlank()) {
                        record(events, step, "INFO", EventSanitizer.sanitize(line.trim()));
                    }
                }
            }
        } catch (TimeoutExpiredException ignored) {
            // Skipping diagnostic events must not obscure the underlying rollout outcome.
        }
    }

    private static void record(List<StepEvent> events, String step, String status, String message) {
        events.add(new StepEvent(step, status, EventSanitizer.sanitize(message), Instant.now()));
    }

    private static Duration stepBudget(Duration desired, Instant deadline) {
        Duration rem = Duration.between(Instant.now(), deadline);
        if (rem.isZero() || rem.isNegative()) {
            throw new TimeoutExpiredException();
        }
        return rem.compareTo(desired) < 0 ? rem : desired;
    }

    private static Duration remaining(Instant deadline) {
        Duration rem = Duration.between(Instant.now(), deadline);
        return (rem.isZero() || rem.isNegative()) ? Duration.ofSeconds(1) : rem;
    }

    private static final class TimeoutExpiredException extends RuntimeException {}

    static String namespaceManifest(String name, String simId, Instant expiresAt) {
        return """
            apiVersion: v1
            kind: Namespace
            metadata:
              name: %s
              labels:
                k8s-risk.io/managed-by: k8s-risk-worker
                k8s-risk.io/simulation: "%s"
                pod-security.kubernetes.io/enforce: restricted
                pod-security.kubernetes.io/audit: restricted
                pod-security.kubernetes.io/warn: restricted
              annotations:
                k8s-risk.io/expires-at: "%s"
            """.formatted(name, simId, expiresAt);
    }

    static String roleBindingManifest(String ns) {
        return """
            apiVersion: rbac.authorization.k8s.io/v1
            kind: RoleBinding
            metadata:
              name: k8s-risk-worker-sim
              namespace: %s
            subjects:
              - kind: ServiceAccount
                name: k8s-risk-worker
                namespace: k8s-risk-system
            roleRef:
              apiGroup: rbac.authorization.k8s.io
              kind: ClusterRole
              name: k8s-risk-sim-ns
            """.formatted(ns);
    }

    static String quotaManifest(String ns) {
        return """
            apiVersion: v1
            kind: ResourceQuota
            metadata:
              name: sim-quota
              namespace: %s
            spec:
              hard:
                pods: "10"
                requests.cpu: "1"
                limits.cpu: "2"
                requests.memory: 1Gi
                limits.memory: 2Gi
                services: "5"
                configmaps: "10"
                secrets: "10"
                persistentvolumeclaims: "0"
            """.formatted(ns);
    }

    static String limitRangeManifest(String ns) {
        return """
            apiVersion: v1
            kind: LimitRange
            metadata:
              name: sim-limits
              namespace: %s
            spec:
              limits:
                - type: Container
                  default:
                    cpu: 200m
                    memory: 128Mi
                  defaultRequest:
                    cpu: 50m
                    memory: 64Mi
            """.formatted(ns);
    }

    static String defaultDenyNetworkPolicy(String ns) {
        return """
            apiVersion: networking.k8s.io/v1
            kind: NetworkPolicy
            metadata:
              name: default-deny-all
              namespace: %s
            spec:
              podSelector: {}
              policyTypes:
                - Ingress
                - Egress
              ingress: []
              egress: []
            """.formatted(ns);
    }

    private static String probeServerPod(String ns, String image) {
        return """
            apiVersion: v1
            kind: Pod
            metadata:
              name: egress-probe-srv
              namespace: %s
            spec:
              automountServiceAccountToken: false
              terminationGracePeriodSeconds: 1
              restartPolicy: Never
              securityContext:
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              containers:
                - name: srv
                  image: %s
                  imagePullPolicy: IfNotPresent
                  command: ["sh", "-c", "while true; do printf 'ok\\n' | nc -l -p 8080; done"]
                  ports:
                    - containerPort: 8080
                  readinessProbe:
                    tcpSocket:
                      port: 8080
                    initialDelaySeconds: 1
                    periodSeconds: 1
                  resources:
                    requests:
                      cpu: 20m
                      memory: 32Mi
                    limits:
                      cpu: 100m
                      memory: 64Mi
                  securityContext:
                    allowPrivilegeEscalation: false
                    capabilities:
                      drop: ["ALL"]
            """.formatted(ns, image);
    }

    private static String probeClientPod(String ns, String image, String srvIp, String dnsIp) {
        return """
            apiVersion: v1
            kind: Pod
            metadata:
              name: egress-probe-cli
              namespace: %s
            spec:
              automountServiceAccountToken: false
              terminationGracePeriodSeconds: 1
              restartPolicy: Never
              securityContext:
                runAsNonRoot: true
                runAsUser: 1000
                seccompProfile:
                  type: RuntimeDefault
              containers:
                - name: cli
                  image: %s
                  imagePullPolicy: IfNotPresent
                  command: ["sh", "-c", "nc -z -w 2 %s 8080 >/dev/null 2>&1 && echo PEER=OPEN || echo PEER=BLOCKED; nc -z -w 2 %s 53 >/dev/null 2>&1 && echo DNS=OPEN || echo DNS=BLOCKED"]
                  resources:
                    requests:
                      cpu: 20m
                      memory: 32Mi
                    limits:
                      cpu: 100m
                      memory: 64Mi
                  securityContext:
                    allowPrivilegeEscalation: false
                    capabilities:
                      drop: ["ALL"]
            """.formatted(ns, image, srvIp, dnsIp);
    }
}
