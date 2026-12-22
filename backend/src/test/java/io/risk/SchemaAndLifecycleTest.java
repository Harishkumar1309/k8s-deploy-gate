package io.risk;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SchemaAndLifecycleTest {
    private final Validator validator = new Validator();

    @ParameterizedTest
    @ValueSource(strings = {"1.29", "1.30", "1.31", "1.32", "1.33"})
    void validDeploymentPassesSchemaForEverySelectableVersion(String version) {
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
                          path: /health
                          port: 8080
                      securityContext:
                        allowPrivilegeEscalation: false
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
            """;
        var result = validator.analyze(yaml, version);
        assertEquals(version, result.k8sVersion());
        assertTrue(result.findings().stream().noneMatch(f -> f.rule().equals("schema")),
            () -> "Unexpected schema findings for " + version + ": " + result.findings());
        assertTrue(result.checks().stream()
            .filter(c -> c.name().startsWith("Schema validation"))
            .allMatch(c -> c.status().equals("PASS")));
    }

    @Test
    void schemaRejectsUnknownStrictFieldAndWrongType() {
        var yaml = """
            apiVersion: apps/v1
            kind: Deployment
            metadata:
              name: bad-schema
            spec:
              replicas: "two"
              unknownTypoField: true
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
            """;
        var result = validator.analyze(yaml, "1.32");
        var schemaFindings = result.findings().stream().filter(f -> f.rule().equals("schema")).toList();
        assertTrue(schemaFindings.size() >= 2, () -> "Expected >=2 schema errors, got: " + schemaFindings);
        assertTrue(schemaFindings.stream().allMatch(f -> f.severity().equals("CRITICAL")));
    }

    @Test
    void missingBundledSchemaReportsNotEvaluated() {
        var yaml = """
            apiVersion: example.org/v1
            kind: Widget
            metadata:
              name: demo
            """;
        var result = validator.analyze(yaml, "1.32");
        var schemaFinding = result.findings().stream()
            .filter(f -> f.rule().equals("schema"))
            .findFirst()
            .orElseThrow();
        assertEquals("NOT_EVALUATED", schemaFinding.severity());
        assertTrue(schemaFinding.message().startsWith("Not evaluated:"));
        assertTrue(result.checks().stream()
            .filter(c -> c.name().startsWith("Schema validation"))
            .allMatch(c -> c.status().equals("NOT_EVALUATED")));
    }

    @Test
    void unsupportedK8sVersionReportsNotEvaluatedForSchemaAndLifecycle() {
        var yaml = """
            apiVersion: v1
            kind: Service
            metadata:
              name: svc
            spec:
              selector:
                app: web
              ports:
                - port: 80
            """;
        var result = validator.analyze(yaml, "1.99");
        assertTrue(result.findings().stream()
            .anyMatch(f -> f.rule().equals("api-lifecycle") && f.severity().equals("NOT_EVALUATED")));
        assertTrue(result.findings().stream()
            .anyMatch(f -> f.rule().equals("schema") && f.severity().equals("NOT_EVALUATED")));
    }

    @Test
    void versionAwareApiDeprecationAndRemoval() {
        var flowSchema = """
            apiVersion: flowcontrol.apiserver.k8s.io/v1beta3
            kind: FlowSchema
            metadata:
              name: sample
            """;
        var on130 = validator.validate(flowSchema, "1.30");
        assertTrue(on130.stream().anyMatch(f -> f.rule().equals("deprecated-api") && f.severity().equals("MEDIUM")));
        assertTrue(on130.stream().noneMatch(f -> f.rule().equals("removed-api")));

        var on132 = validator.validate(flowSchema, "1.32");
        assertTrue(on132.stream().anyMatch(f -> f.rule().equals("removed-api") && f.severity().equals("CRITICAL")));

        var endpoints = """
            apiVersion: v1
            kind: Endpoints
            metadata:
              name: manual-ep
            """;
        var epOn132 = validator.validate(endpoints, "1.32");
        assertTrue(epOn132.stream().noneMatch(f -> f.rule().equals("deprecated-api")));

        var epOn133 = validator.validate(endpoints, "1.33");
        assertTrue(epOn133.stream().anyMatch(f -> f.rule().equals("deprecated-api") && f.severity().equals("MEDIUM")));
    }

    @Test
    void schemaLoaderFailureReportsNotEvaluated() {
        var missingBase = new Validator(new SchemaValidator("/nonexistent-schemas"));
        var yaml = """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: cfg
            data:
              k: v
            """;
        var result = missingBase.analyze(yaml, "1.32");
        assertTrue(result.findings().stream()
            .anyMatch(f -> f.rule().equals("schema") && f.severity().equals("NOT_EVALUATED")));
    }
}
