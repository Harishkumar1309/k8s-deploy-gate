package io.risk;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.web.server.ResponseStatusException;

class HistoryExportAndRenderTest {

    static boolean hasHelm() {
        return commandAvailable("helm", "version", "--short");
    }

    static boolean hasKustomize() {
        return commandAvailable("kustomize", "version");
    }

    private static boolean commandAvailable(String... cmd) {
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            return p.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    @Test
    void sarifExportProducesValid210WithLevelsAndSuppressions() {
        var now = Instant.now();
        var report = new AnalysisController.Report(
            UUID.randomUUID(), "sample", "team-a", "alice", "abc123", "1.32", "BLOCK", 55, now,
            List.of(
                new Validator.Finding("CRITICAL", "privileged", "Deployment/web container app", "Do not run privileged."),
                new Validator.Finding("MEDIUM", "non-root", "Deployment/web container app", "Set runAsNonRoot."),
                new Validator.Finding("NOT_EVALUATED", "schema", "Widget/x", "Not evaluated: no schema.")
            ),
            List.of(
                new WaiverService.WaivedFinding("MEDIUM", "replicas", "Deployment/web", "Run 2 replicas.",
                    UUID.randomUUID(), "bob", "Dev service", now.plusSeconds(3600))
            ),
            List.of()
        );
        var sarif = SarifExporter.toSarif(report);
        assertEquals("2.1.0", sarif.get("version"));
        assertEquals("https://json.schemastore.org/sarif-2.1.0.json", sarif.get("$schema"));
        @SuppressWarnings("unchecked")
        var runs = (List<Map<String, Object>>) sarif.get("runs");
        assertEquals(1, runs.size());
        @SuppressWarnings("unchecked")
        var results = (List<Map<String, Object>>) runs.getFirst().get("results");
        assertEquals(4, results.size());
        assertEquals("error", results.get(0).get("level"));
        assertEquals("warning", results.get(1).get("level"));
        assertEquals("note", results.get(2).get("level"));
        assertTrue(results.get(3).containsKey("suppressions"));
    }

    @Test
    void diffReportsComputesAddedResolvedSeverityChangedAndUnchanged() {
        var now = Instant.now();
        var base = new AnalysisController.Report(
            UUID.randomUUID(), "app", "default", "alice", "h1", "1.32", "BLOCK", 60, now,
            List.of(
                new Validator.Finding("CRITICAL", "privileged", "Deployment/web", "priv"),
                new Validator.Finding("MEDIUM", "replicas", "Deployment/web", "rep"),
                new Validator.Finding("HIGH", "image-tag", "Deployment/web", "tag")
            ), List.of(), List.of());
        var target = new AnalysisController.Report(
            UUID.randomUUID(), "app", "default", "alice", "h2", "1.32", "WARN", 20, now,
            List.of(
                new Validator.Finding("HIGH", "image-tag", "Deployment/web", "tag"),
                new Validator.Finding("CRITICAL", "replicas", "Deployment/web", "rep"),
                new Validator.Finding("MEDIUM", "non-root", "Deployment/web", "nr")
            ), List.of(), List.of());

        var diff = AnalysisController.diffReports(base, target);
        assertEquals(-40, diff.scoreDelta());
        assertEquals(1, diff.unchangedCount());
        assertEquals(1, diff.added().size());
        assertEquals("non-root", diff.added().getFirst().rule());
        assertEquals(1, diff.resolved().size());
        assertEquals("privileged", diff.resolved().getFirst().rule());
        assertEquals(1, diff.severityChanged().size());
        assertEquals("MEDIUM", diff.severityChanged().getFirst().beforeSeverity());
        assertEquals("CRITICAL", diff.severityChanged().getFirst().afterSeverity());
    }

    @Test
    void rendererBlocksPathTraversalAndRemoteReferences() {
        var renderer = new ManifestRenderer();
        assertThrows(ResponseStatusException.class, () -> ManifestRenderer.validateRelativePath("../secret.yaml"));
        assertThrows(ResponseStatusException.class, () -> ManifestRenderer.validateRelativePath("/etc/passwd"));
        assertThrows(ResponseStatusException.class, () -> ManifestRenderer.validateRelativePath("a\\b.yaml"));
        assertThrows(ResponseStatusException.class, () -> ManifestRenderer.validateRelativePath("a\0b.yaml"));

        var remoteHelm = List.of(new ManifestRenderer.SourceFile("Chart.yaml", """
            apiVersion: v2
            name: demo
            version: 0.1.0
            dependencies:
              - name: redis
                version: 1.0.0
                repository: https://charts.example.com
            """));
        assertThrows(ResponseStatusException.class, () -> ManifestRenderer.rejectRemoteHelmDependencies(remoteHelm));

        var remoteKustomize = List.of(new ManifestRenderer.SourceFile("kustomization.yaml", """
            apiVersion: kustomize.config.k8s.io/v1beta1
            kind: Kustomization
            resources:
              - https://github.com/org/repo//base?ref=main
            """));
        assertThrows(ResponseStatusException.class, () -> ManifestRenderer.rejectRemoteKustomizeReferences(remoteKustomize));

        var helmInKustomize = List.of(new ManifestRenderer.SourceFile("kustomization.yaml", """
            apiVersion: kustomize.config.k8s.io/v1beta1
            kind: Kustomization
            helmCharts:
              - name: nginx
            """));
        assertThrows(ResponseStatusException.class, () -> ManifestRenderer.rejectRemoteKustomizeReferences(helmInKustomize));

        var badDns = new ManifestRenderer.RenderRequest("bad", "helm",
            List.of(new ManifestRenderer.SourceFile("Chart.yaml", "apiVersion: v2\nname: x\nversion: 0.1.0\n")),
            null, "--evil", "default", "1.32", "default");
        assertEquals(400, assertThrows(ResponseStatusException.class, () -> renderer.render(badDns)).getStatusCode().value());
    }

    @Test
    @EnabledIf("hasHelm")
    void helmSandboxedRenderProducesValidManifest() {
        var renderer = new ManifestRenderer();
        var req = new ManifestRenderer.RenderRequest("demo-helm", "helm",
            List.of(
                new ManifestRenderer.SourceFile("Chart.yaml", "apiVersion: v2\nname: demo\nversion: 0.1.0\n"),
                new ManifestRenderer.SourceFile("templates/cm.yaml", """
                    apiVersion: v1
                    kind: ConfigMap
                    metadata:
                      name: {{ .Release.Name }}-cfg
                    data:
                      ENV: {{ .Values.env | quote }}
                    """)
            ),
            "env: staging\n", "myrel", "demo-ns", "1.32", "default");
        var rendered = renderer.render(req);
        assertTrue(rendered.contains("name: myrel-cfg"));
        assertTrue(rendered.contains("ENV: \"staging\""));
    }

    @Test
    @EnabledIf("hasKustomize")
    void kustomizeSandboxedRenderProducesValidManifest() {
        var renderer = new ManifestRenderer();
        var req = new ManifestRenderer.RenderRequest("demo-kust", "kustomize",
            List.of(
                new ManifestRenderer.SourceFile("kustomization.yaml", """
                    apiVersion: kustomize.config.k8s.io/v1beta1
                    kind: Kustomization
                    namePrefix: prod-
                    resources:
                      - cm.yaml
                    """),
                new ManifestRenderer.SourceFile("cm.yaml", """
                    apiVersion: v1
                    kind: ConfigMap
                    metadata:
                      name: cfg
                    data:
                      MODE: prod
                    """)
            ),
            null, "myrel", "default", "1.32", "default");
        var rendered = renderer.render(req);
        assertTrue(rendered.contains("name: prod-cfg"));
        assertTrue(rendered.contains("MODE: prod"));
    }
}
