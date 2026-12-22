package io.risk;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ValidatorTest {
    private final Validator validator = new Validator();

    private static String validDeployment(String extraPodSpec, String containerOverrides, String replicas) {
        return """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: web
            spec:
              replicas: %s
              selector:
                matchLabels:
                  app: web
              template:
                metadata:
                  labels:
                    app: web
                spec:
                  securityContext:
                    runAsNonRoot: true
            %s
                  containers:
                    - name: app
                      image: nginx:1.27.3
                      resources:
                        requests:
                          cpu: 100m
                          memory: 128Mi
                        limits:
                          memory: 256Mi
                      readinessProbe:
                        httpGet:
                          path: /health
                          port: 8080
                      securityContext:
                        allowPrivilegeEscalation: false
            %s
            ---
            apiVersion: policy/v1
            kind: PodDisruptionBudget
            metadata:
              name: web-pdb
            spec:
              minAvailable: 1
              selector:
                matchLabels:
                  app: web
            """.formatted(replicas, extraPodSpec, containerOverrides);
    }

    private static Set<String> rules(List<Validator.Finding> findings) {
        return findings.stream().map(Validator.Finding::rule).collect(Collectors.toSet());
    }

    @Test
    void validDeploymentWithPdbHasNoFindings() {
        var result = validator.analyze(validDeployment("", "", "2"), "1.32");
        assertTrue(result.findings().isEmpty(), () -> "Unexpected findings: " + result.findings());
        assertTrue(result.checks().stream().allMatch(c -> c.status().equals("PASS")));
    }

    @Test
    void structureRuleFlagsMissingApiVersionOrKind() {
        var missingApi = validator.validate("kind: Deployment\nmetadata:\n  name: x\n");
        assertTrue(rules(missingApi).contains("structure"));
        assertTrue(missingApi.stream().anyMatch(f -> f.rule().equals("structure") && f.severity().equals("CRITICAL")));

        var missingKind = validator.validate("apiVersion: apps/v1\nmetadata:\n  name: x\n");
        assertTrue(rules(missingKind).contains("structure"));

        var scalarDoc = validator.validate("just-a-string\n");
        assertTrue(rules(scalarDoc).contains("structure"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"extensions/v1beta1", "apps/v1beta1", "apps/v1beta2"})
    void removedApiRuleFlagsLegacyVersions(String apiVersion) {
        var yaml = """
            apiVersion: %s
            kind: Deployment
            metadata:
              name: legacy
            spec:
              replicas: 2
              template:
                spec:
                  securityContext:
                    runAsNonRoot: true
                  containers:
                    - name: app
                      image: nginx:1.27.3
                      resources:
                        requests:
                          cpu: 100m
                          memory: 128Mi
                        limits:
                          memory: 256Mi
                      readinessProbe:
                        httpGet:
                          path: /
                          port: 80
                      securityContext:
                        allowPrivilegeEscalation: false
            """.formatted(apiVersion);
        var findings = validator.validate(yaml, "1.32");
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("removed-api") && f.severity().equals("CRITICAL")));
    }

    @Test
    void notEvaluatedRuleFlagsUnknownKindAndNoWorkloadChecked() {
        var yaml = """
            apiVersion: example.com/v1
            kind: CustomWidget
            metadata:
              name: widget
            """;
        var findings = validator.validate(yaml, "1.32");
        var notEval = findings.stream().filter(f -> f.rule().equals("not-evaluated")).toList();
        assertEquals(2, notEval.size());
        assertTrue(notEval.stream().allMatch(f -> f.severity().equals("NOT_EVALUATED") && f.message().startsWith("Not evaluated:")));
    }

    @Test
    void yamlRuleFlagsMalformedSyntaxDuplicateKeysAndAliasBombs() {
        var badSyntax = validator.validate("apiVersion: [unclosed");
        assertTrue(rules(badSyntax).contains("yaml"));
        assertTrue(badSyntax.stream().anyMatch(f -> f.rule().equals("yaml") && f.severity().equals("CRITICAL")));

        var duplicateKeys = validator.validate("""
            apiVersion: v1
            kind: Pod
            metadata:
              name: dup
              name: dup2
            """);
        assertTrue(rules(duplicateKeys).contains("yaml"));

        var sb = new StringBuilder("a: &a [\"lol\"]\n");
        for (int i = 0; i < 25; i++) sb.append("k").append(i).append(": *a\n");
        var aliasBomb = validator.validate(sb.toString());
        assertTrue(rules(aliasBomb).contains("yaml"));
    }

    @Test
    void replicasRuleFlagsSingleReplicaDeploymentOnly() {
        var single = validator.validate(validDeployment("", "", "1"), "1.32");
        assertTrue(single.stream().anyMatch(f -> f.rule().equals("replicas") && f.severity().equals("MEDIUM")));

        var two = validator.validate(validDeployment("", "", "2"), "1.32");
        assertFalse(rules(two).contains("replicas"));
    }

    @Test
    void hostNetworkRuleFlagsTrueOnly() {
        var enabled = validator.validate(validDeployment("      hostNetwork: true", "", "2"), "1.32");
        assertTrue(enabled.stream().anyMatch(f -> f.rule().equals("host-network") && f.severity().equals("HIGH")));

        var disabled = validator.validate(validDeployment("      hostNetwork: false", "", "2"), "1.32");
        assertFalse(rules(disabled).contains("host-network"));
    }

    @Test
    void hostPathRuleFlagsHostPathVolumeAndAllowsEmptyDir() {
        var hostPath = """
                  volumes:
                    - name: logs
                      hostPath:
                        path: /var/log
            """;
        var f1 = validator.validate(validDeployment(hostPath, "", "2"), "1.32");
        assertTrue(f1.stream().anyMatch(f -> f.rule().equals("host-path") && f.severity().equals("HIGH")));

        var emptyDir = """
                  volumes:
                    - name: tmp
                      emptyDir: {}
            """;
        var f2 = validator.validate(validDeployment(emptyDir, "", "2"), "1.32");
        assertFalse(rules(f2).contains("host-path"));
    }

    @Test
    void containersRuleFlagsEmptyContainersList() {
        var yaml = """
            apiVersion: v1
            kind: Pod
            metadata:
              name: empty
            spec:
              containers: []
            """;
        var findings = validator.validate(yaml, "1.32");
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("containers") && f.severity().equals("CRITICAL")));
    }

    @Test
    void imageTagRuleFlagsUntaggedAndLatestButAllowsVersionAndDigest() {
        var untagged = validDeployment("", "", "2").replace("nginx:1.27.3", "nginx");
        assertTrue(rules(validator.validate(untagged, "1.32")).contains("image-tag"));

        var latest = validDeployment("", "", "2").replace("nginx:1.27.3", "registry.example.com:5000/app:latest");
        assertTrue(rules(validator.validate(latest, "1.32")).contains("image-tag"));

        var registryNoTag = validDeployment("", "", "2").replace("nginx:1.27.3", "registry.example.com:5000/app");
        assertTrue(rules(validator.validate(registryNoTag, "1.32")).contains("image-tag"));

        var digest = validDeployment("", "", "2")
            .replace("nginx:1.27.3", "nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        assertFalse(rules(validator.validate(digest, "1.32")).contains("image-tag"));
    }

    @Test
    void requestsAndMemoryLimitRulesCheckCpuAndMemory() {
        var noCpu = validDeployment("", "", "2").replaceAll("(?m)^\\s+cpu: 100m\\R", "");
        assertTrue(rules(validator.validate(noCpu, "1.32")).contains("requests"));

        var noMemReq = validDeployment("", "", "2").replaceAll("(?m)^\\s+memory: 128Mi\\R", "");
        assertTrue(rules(validator.validate(noMemReq, "1.32")).contains("requests"));

        var noMemLimit = validDeployment("", "", "2").replaceAll("(?m)^\\s+limits:\\R\\s+memory: 256Mi\\R", "");
        assertTrue(rules(validator.validate(noMemLimit, "1.32")).contains("memory-limit"));
    }

    @Test
    void readinessRuleAppliesToServiceWorkloadsMainContainersOnly() {
        var noReadiness = validDeployment("", "", "2").replace("""
                      readinessProbe:
                        httpGet:
                          path: /health
                          port: 8080
            """, "");
        assertTrue(rules(validator.validate(noReadiness, "1.32")).contains("readiness"));

        var initContainerWithoutReadiness = validDeployment("""
                  initContainers:
                    - name: init
                      image: busybox:1.36.1
                      resources:
                        requests:
                          cpu: 50m
                          memory: 64Mi
                        limits:
                          memory: 64Mi
                      securityContext:
                        allowPrivilegeEscalation: false
            """, "", "2");
        assertFalse(rules(validator.validate(initContainerWithoutReadiness, "1.32")).contains("readiness"));

        var pod = """
            apiVersion: v1
            kind: Pod
            metadata:
              name: one-off
            spec:
              securityContext:
                runAsNonRoot: true
              containers:
                - name: app
                  image: busybox:1.36.1
                  resources:
                    requests:
                      cpu: 50m
                      memory: 64Mi
                    limits:
                      memory: 64Mi
                  securityContext:
                    allowPrivilegeEscalation: false
            """;
        assertFalse(rules(validator.validate(pod, "1.32")).contains("readiness"));

        var job = """
            apiVersion: batch/v1
            kind: Job
            metadata:
              name: batch-job
            spec:
              template:
                spec:
                  restartPolicy: Never
                  securityContext:
                    runAsNonRoot: true
                  containers:
                    - name: app
                      image: busybox:1.36.1
                      resources:
                        requests:
                          cpu: 50m
                          memory: 64Mi
                        limits:
                          memory: 64Mi
                      securityContext:
                        allowPrivilegeEscalation: false
            """;
        assertFalse(rules(validator.validate(job, "1.32")).contains("readiness"));

        var cronJob = """
            apiVersion: batch/v1
            kind: CronJob
            metadata:
              name: nightly
            spec:
              schedule: "0 0 * * *"
              jobTemplate:
                spec:
                  template:
                    spec:
                      restartPolicy: OnFailure
                      securityContext:
                        runAsNonRoot: true
                      containers:
                        - name: app
                          image: busybox:1.36.1
                          resources:
                            requests:
                              cpu: 50m
                              memory: 64Mi
                            limits:
                              memory: 64Mi
                          securityContext:
                            allowPrivilegeEscalation: false
            """;
        assertFalse(rules(validator.validate(cronJob, "1.32")).contains("readiness"));
    }

    @Test
    void privilegedEscalationAndNonRootRules() {
        var privileged = validDeployment("", "            privileged: true", "2");
        assertTrue(validator.validate(privileged, "1.32").stream()
            .anyMatch(f -> f.rule().equals("privileged") && f.severity().equals("CRITICAL")));

        var escalation = validDeployment("", "", "2").replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true");
        assertTrue(validator.validate(escalation, "1.32").stream()
            .anyMatch(f -> f.rule().equals("escalation") && f.severity().equals("MEDIUM")));

        var noNonRoot = validDeployment("", "", "2").replace("        runAsNonRoot: true\n", "");
        assertTrue(validator.validate(noNonRoot, "1.32").stream()
            .anyMatch(f -> f.rule().equals("non-root") && f.severity().equals("MEDIUM")));

        var containerOverridesPodNonRoot = validDeployment("", "            runAsNonRoot: false", "2");
        assertTrue(rules(validator.validate(containerOverridesPodNonRoot, "1.32")).contains("non-root"));

        var containerNonRootWithoutPod = validDeployment("", "            runAsNonRoot: true", "2")
            .replace("      securityContext:\n        runAsNonRoot: true\n", "");
        assertFalse(rules(validator.validate(containerNonRootWithoutPod, "1.32")).contains("non-root"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"DB_PASSWORD", "app_secret", "AUTH_TOKEN", "STRIPE_API_KEY", "APIKEY"})
    void plaintextSecretRuleFlagsSensitiveEnvWithLiteralValue(String envName) {
        var env = """
                      env:
                        - name: %s
                          value: "hunter2"
            """.formatted(envName);
        var findings = validator.validate(validDeployment("", env, "2"), "1.32");
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("plaintext-secret") && f.severity().equals("CRITICAL")));
    }

    @Test
    void plaintextSecretRuleAllowsSecretKeyRef() {
        var yaml = validDeployment("", """
                      env:
                        - name: DB_PASSWORD
                          valueFrom:
                            secretKeyRef:
                              name: db-creds
                              key: password
            """, "2") + """
            ---
            apiVersion: v1
            kind: Secret
            metadata:
              name: db-creds
            stringData:
              password: "injected-outside-git"
            """;
        var findings = validator.validate(yaml, "1.32");
        assertFalse(rules(findings).contains("plaintext-secret"));
    }

    @Test
    void emptyManifestReportsNotEvaluatedNeverPass() {
        var result = validator.analyze("---\n", "1.32");
        assertTrue(result.checks().stream().anyMatch(c -> c.status().equals("NOT_EVALUATED")));
        assertTrue(result.checks().stream().noneMatch(c -> c.status().equals("PASS")));
    }
}
