package io.risk;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

class CrossResourceValidatorTest {
    private final Validator validator = new Validator();

    private static Set<String> rules(List<Validator.Finding> findings) {
        return findings.stream().map(Validator.Finding::rule).collect(Collectors.toSet());
    }

    @Test
    void matchingServiceConfigSecretAndPdbProduceNoCrossResourceFindings() {
        var yaml = """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: app-cfg
            data:
              MODE: prod
            ---
            apiVersion: v1
            kind: Secret
            metadata:
              name: app-secret
            stringData:
              token: placeholder
            ---
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: api
            spec:
              replicas: 2
              selector:
                matchLabels:
                  app: api
              template:
                metadata:
                  labels:
                    app: api
                spec:
                  securityContext:
                    runAsNonRoot: true
                  volumes:
                    - name: cfg
                      configMap:
                        name: app-cfg
                  containers:
                    - name: app
                      image: nginx:1.27.3
                      ports:
                        - name: http
                          containerPort: 8080
                      env:
                        - name: APP_MODE
                          valueFrom:
                            configMapKeyRef:
                              name: app-cfg
                              key: MODE
                        - name: APP_TOKEN
                          valueFrom:
                            secretKeyRef:
                              name: app-secret
                              key: token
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
            ---
            apiVersion: v1
            kind: Service
            metadata:
              name: api
            spec:
              selector:
                app: api
              ports:
                - port: 80
                  targetPort: http
            ---
            apiVersion: policy/v1
            kind: PodDisruptionBudget
            metadata:
              name: api-pdb
            spec:
              minAvailable: 1
              selector:
                matchLabels:
                  app: api
            """;
        var result = validator.analyze(yaml, "1.32");
        assertTrue(result.findings().isEmpty(), () -> "Unexpected findings: " + result.findings());
    }

    @Test
    void serviceSelectorAndPortMismatchesAreFlagged() {
        var yaml = """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: api
            spec:
              replicas: 2
              selector:
                matchLabels:
                  app: api
              template:
                metadata:
                  labels:
                    app: api
                spec:
                  containers:
                    - name: app
                      image: nginx:1.27.3
                      ports:
                        - name: http
                          containerPort: 8080
            ---
            apiVersion: v1
            kind: Service
            metadata:
              name: wrong-selector
            spec:
              selector:
                app: missing
              ports:
                - port: 80
                  targetPort: 8080
            ---
            apiVersion: v1
            kind: Service
            metadata:
              name: wrong-port
            spec:
              selector:
                app: api
              ports:
                - port: 80
                  targetPort: 9090
                - port: 81
                  targetPort: grpc
            ---
            apiVersion: v1
            kind: Service
            metadata:
              name: ext
            spec:
              type: ExternalName
              externalName: example.com
            """;
        var findings = validator.validate(yaml, "1.32");
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("service-selector")
            && f.resource().equals("Service/wrong-selector") && f.severity().equals("HIGH")));
        assertEquals(2, findings.stream().filter(f -> f.rule().equals("service-port")
            && f.resource().equals("Service/wrong-port") && f.severity().equals("HIGH")).count());
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("service-selector")
            && f.resource().equals("Service/ext") && f.severity().equals("NOT_EVALUATED")));
    }

    @Test
    void servicePortWithoutDeclaredContainerPortsReportsNotEvaluated() {
        var yaml = """
            apiVersion: v1
            kind: Pod
            metadata:
              name: web
              labels:
                app: web
            spec:
              containers:
                - name: app
                  image: nginx:1.27.3
            ---
            apiVersion: v1
            kind: Service
            metadata:
              name: web
            spec:
              selector:
                app: web
              ports:
                - port: 80
            """;
        var findings = validator.validate(yaml, "1.32");
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("service-port") && f.severity().equals("NOT_EVALUATED")));
    }

    @Test
    void missingConfigMapsSecretsAndKeysAreFlaggedAndOptionalIgnored() {
        var yaml = """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: present-cm
            data:
              EXISTING: "1"
            ---
            apiVersion: v1
            kind: Pod
            metadata:
              name: worker
            spec:
              imagePullSecrets:
                - name: regcred
              volumes:
                - name: missing-cm-vol
                  configMap:
                    name: absent-cm
                - name: opt-cm-vol
                  configMap:
                    name: optional-cm
                    optional: true
                - name: missing-sec-vol
                  secret:
                    secretName: absent-sec
              containers:
                - name: app
                  image: nginx:1.27.3
                  envFrom:
                    - configMapRef:
                        name: envfrom-cm
                    - secretRef:
                        name: envfrom-sec
                  env:
                    - name: BAD_KEY
                      valueFrom:
                        configMapKeyRef:
                          name: present-cm
                          key: MISSING
            """;
        var findings = validator.validate(yaml, "1.32");
        assertEquals(2, findings.stream().filter(f -> f.rule().equals("missing-configmap")).count());
        assertEquals(3, findings.stream().filter(f -> f.rule().equals("missing-secret")).count());
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("missing-configmap-key")));
        assertTrue(findings.stream().noneMatch(f -> f.message().contains("optional-cm")));
    }

    @Test
    void pdbChecksBlockingNoProtectionInvalidMissingAndNotEvaluated() {
        var yaml = """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: web
            spec:
              replicas: 2
              selector:
                matchLabels:
                  app: web
              template:
                metadata:
                  labels:
                    app: web
                spec:
                  containers:
                    - name: app
                      image: nginx:1.27.3
            ---
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: unguarded
            spec:
              replicas: 3
              selector:
                matchLabels:
                  app: unguarded
              template:
                metadata:
                  labels:
                    app: unguarded
                spec:
                  containers:
                    - name: app
                      image: nginx:1.27.3
            ---
            apiVersion: policy/v1
            kind: PodDisruptionBudget
            metadata:
              name: blocking-pdb
            spec:
              minAvailable: 2
              selector:
                matchLabels:
                  app: web
            ---
            apiVersion: policy/v1
            kind: PodDisruptionBudget
            metadata:
              name: zero-max-pdb
            spec:
              maxUnavailable: 0
              selector:
                matchExpressions:
                  - key: app
                    operator: In
                    values: ["web"]
            ---
            apiVersion: policy/v1
            kind: PodDisruptionBudget
            metadata:
              name: weak-pdb
            spec:
              minAvailable: 0
              selector:
                matchLabels:
                  app: web
            ---
            apiVersion: policy/v1
            kind: PodDisruptionBudget
            metadata:
              name: orphan-pdb
            spec:
              minAvailable: 1
              selector:
                matchLabels:
                  app: nobody
            ---
            apiVersion: policy/v1
            kind: PodDisruptionBudget
            metadata:
              name: both-pdb
            spec:
              minAvailable: 1
              maxUnavailable: 1
              selector:
                matchLabels:
                  app: web
            ---
            apiVersion: policy/v1
            kind: PodDisruptionBudget
            metadata:
              name: empty-budget-pdb
            spec:
              selector:
                matchLabels:
                  app: web
            """;
        var findings = validator.validate(yaml, "1.32");
        assertEquals(2, findings.stream().filter(f -> f.rule().equals("pdb-blocking") && f.severity().equals("HIGH")).count());
        assertTrue(rules(findings).contains("pdb-no-protection"));
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("pdb-selector") && f.resource().equals("PodDisruptionBudget/orphan-pdb")));
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("pdb-invalid") && f.resource().equals("PodDisruptionBudget/both-pdb")));
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("pdb-budget") && f.severity().equals("NOT_EVALUATED")));
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("pdb-missing") && f.resource().equals("Deployment/unguarded")));
    }

    @Test
    void serviceAndConfigMapAreNamespaceScoped() {
        var yaml = """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: shared-cm
              namespace: other
            data:
              k: v
            ---
            apiVersion: v1
            kind: Pod
            metadata:
              name: app
              namespace: prod
              labels:
                app: demo
            spec:
              containers:
                - name: app
                  image: nginx:1.27.3
                  envFrom:
                    - configMapRef:
                        name: shared-cm
            ---
            apiVersion: v1
            kind: Service
            metadata:
              name: demo
              namespace: other
            spec:
              selector:
                app: demo
              ports:
                - port: 80
            """;
        var findings = validator.validate(yaml, "1.32");
        assertTrue(rules(findings).contains("missing-configmap"));
        assertTrue(rules(findings).contains("service-selector"));
    }
}
