package io.risk.worker;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class WorkerUnitTest {

    @Test
    void timeoutBudgetValidationRejectsInconsistentStepSum() {
        assertDoesNotThrow(() -> SimulationConfig.validateBudgets(210, 40, 45, 60, 45, 30));
        assertThrows(IllegalStateException.class, () -> SimulationConfig.validateBudgets(120, 40, 45, 60, 45, 30));
        assertThrows(IllegalStateException.class, () -> SimulationConfig.validateBudgets(210, 0, 45, 60, 45, 30));
    }

    @Test
    void roleBindingManifestBindsOnlySimNsRoleInsideTargetNamespace() {
        var rb = SimulationRunner.roleBindingManifest("sim-abc123");
        assertTrue(rb.contains("namespace: sim-abc123"));
        assertTrue(rb.contains("name: k8s-risk-sim-ns"));
        assertTrue(rb.contains("name: k8s-risk-worker"));
        assertFalse(rb.contains("cluster-admin"));
    }

    @Test
    void stabilityEvaluatorDetectsRestartsCrashesAndUnreadyPods() {
        var healthy = """
            {"items":[{"metadata":{"name":"demo-1"},"status":{"phase":"Running","containerStatuses":[
              {"name":"app","ready":true,"restartCount":0,"state":{"running":{"startedAt":"2026-12-21T00:00:00Z"}}}
            ]}}]}
            """;
        assertTrue(SimulationRunner.evaluatePodStability(healthy).ok());

        var restarted = healthy.replace("\"restartCount\":0", "\"restartCount\":1");
        var r1 = SimulationRunner.evaluatePodStability(restarted);
        assertFalse(r1.ok());
        assertTrue(r1.message().contains("restarted"));

        var crashLoop = """
            {"items":[{"metadata":{"name":"demo-1"},"status":{"phase":"Running","containerStatuses":[
              {"name":"app","ready":false,"restartCount":0,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}
            ]}}]}
            """;
        var r2 = SimulationRunner.evaluatePodStability(crashLoop);
        assertFalse(r2.ok());
        assertTrue(r2.message().contains("CrashLoopBackOff"));

        var exited = """
            {"items":[{"metadata":{"name":"demo-1"},"status":{"phase":"Running","containerStatuses":[
              {"name":"app","ready":false,"restartCount":0,"state":{"terminated":{"exitCode":1}}}
            ]}}]}
            """;
        var r3 = SimulationRunner.evaluatePodStability(exited);
        assertFalse(r3.ok());
        assertTrue(r3.message().contains("exitCode=1"));

        var unready = healthy.replace("\"ready\":true", "\"ready\":false");
        assertFalse(SimulationRunner.evaluatePodStability(unready).ok());

        var completedJob = """
            {"items":[{"metadata":{"name":"job-pod","ownerReferences":[{"kind":"Job"}]},"status":{"phase":"Succeeded","containerStatuses":[
              {"name":"job","ready":false,"restartCount":0,"state":{"terminated":{"exitCode":0}}}
            ]}}]}
            """;
        assertTrue(SimulationRunner.evaluatePodStability(completedJob).ok());
    }

    @Test
    void clusterGuardChecksPrefixAndEnforcingCni() {
        assertTrue(ClusterGuard.isAllowedContext("kind-k8s-risk-sim", "kind-"));
        assertFalse(ClusterGuard.isAllowedContext("prod-us-east-1", "kind-"));
        assertFalse(ClusterGuard.isAllowedContext("", "kind-"));

        assertTrue(ClusterGuard.hasReadyEnforcingCni("calico-node-abcde:Running:True\ncoredns-123:Running:True\n"));
        assertTrue(ClusterGuard.hasReadyEnforcingCni("cilium-xyz:Running:True\n"));
        assertFalse(ClusterGuard.hasReadyEnforcingCni("kindnet-abcde:Running:True\n"));
        assertFalse(ClusterGuard.hasReadyEnforcingCni("calico-node-abcde:Pending:False\n"));
    }

    @Test
    void candidateOnlyResourcesIdentifiesAdditionsForRollback() {
        var base = List.of(
            new WorkerPolicy.ResourceRef("apps/v1", "Deployment", "web"),
            new WorkerPolicy.ResourceRef("v1", "ConfigMap", "cfg-v1"));
        var cand = List.of(
            new WorkerPolicy.ResourceRef("apps/v1", "Deployment", "web"),
            new WorkerPolicy.ResourceRef("v1", "ConfigMap", "cfg-v2"),
            new WorkerPolicy.ResourceRef("v1", "Service", "canary"));
        var extra = WorkerPolicy.candidateOnlyResources(base, cand);
        assertEquals(2, extra.size());
        assertEquals("cfg-v2", extra.get(0).name());
        assertEquals("canary", extra.get(1).name());
    }

    @Test
    void sandboxManifestsEnforceRestrictedPsaQuotasAndDenyAllEgress() {
        var ns = SimulationRunner.namespaceManifest("sim-abc", "abc", Instant.parse("2027-01-01T00:00:00Z"));
        assertTrue(ns.contains("pod-security.kubernetes.io/enforce: restricted"));
        assertTrue(ns.contains("k8s-risk.io/managed-by: k8s-risk-worker"));

        var quota = SimulationRunner.quotaManifest("sim-abc");
        assertTrue(quota.contains("persistentvolumeclaims: \"0\""));

        var netpol = SimulationRunner.defaultDenyNetworkPolicy("sim-abc");
        assertTrue(netpol.contains("ingress: []"));
        assertTrue(netpol.contains("egress: []"));
        assertFalse(netpol.contains("port: 53"));
    }

    @Test
    void reaperExpiryDetectsExpiredAnnotationAndFallbackAge() {
        var now = Instant.parse("2026-12-21T12:00:00Z");
        assertTrue(SimulationReaper.isExpired("2026-12-21T11:59:00Z", "", now, 270));
        assertFalse(SimulationReaper.isExpired("2026-12-21T12:05:00Z", "", now, 270));
        assertTrue(SimulationReaper.isExpired("", "2026-12-21T11:50:00Z", now, 270));
        assertFalse(SimulationReaper.isExpired("", "2026-12-21T11:58:00Z", now, 270));
    }

    @Test
    void eventSanitizerRedactsSecrets() {
        var raw = "Back-off failed: token=supersecret123 postgres://u:pw@db/app AKIAIOSFODNN7EXAMPLE";
        var safe = EventSanitizer.sanitize(raw);
        assertFalse(safe.contains("supersecret123"));
        assertFalse(safe.contains(":pw@"));
        assertFalse(safe.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    @Test
    void workerPolicyRewritesNamespaceAndBlocksForbiddenItems() {
        var yaml = """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: web
              namespace: production
            spec:
              replicas: 1
              selector:
                matchLabels:
                  app: web
              template:
                metadata:
                  labels:
                    app: web
                spec:
                  imagePullSecrets:
                    - name: prod-reg
                  containers:
                    - name: app
                      image: nginx:1.27.3
                      securityContext:
                        allowPrivilegeEscalation: false
                        capabilities:
                          add: ["NET_BIND_SERVICE"]
            """;
        var res = WorkerPolicy.validateAndSanitizeForNamespace(yaml, "sim-1234", WorkerPolicy.DEFAULT_ALLOWED_REGISTRIES);
        assertTrue(res.allowed());
        assertTrue(res.sanitizedYaml().contains("namespace: sim-1234"));
        assertFalse(res.sanitizedYaml().contains("namespace: production"));
        assertFalse(res.sanitizedYaml().contains("imagePullSecrets"));
        assertTrue(res.sanitizedYaml().contains("automountServiceAccountToken: false"));

        var netpol = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: bypass\n";
        assertFalse(WorkerPolicy.validateAndSanitizeForNamespace(netpol, "sim-1234", WorkerPolicy.DEFAULT_ALLOWED_REGISTRIES).allowed());
    }
}
