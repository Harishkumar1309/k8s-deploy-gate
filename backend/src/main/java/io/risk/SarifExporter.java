package io.risk;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Converts an analysis {@link AnalysisController.Report} into a SARIF 2.1.0 document
 * suitable for CI code-scanning integrations (e.g. GitHub Advanced Security).
 */
public final class SarifExporter {
    private static final String SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    private static final String SARIF_VERSION = "2.1.0";
    private static final String TOOL_NAME = "k8s-risk";
    private static final String TOOL_VERSION = "0.1.0";

    private SarifExporter() {}

    public static Map<String, Object> toSarif(AnalysisController.Report report) {
        Map<String, Map<String, Object>> rulesById = new LinkedHashMap<>();
        List<Map<String, Object>> results = new ArrayList<>();

        for (Validator.Finding finding : report.findings()) {
            registerRule(rulesById, finding.rule(), finding.severity());
            results.add(buildResult(
                finding.rule(),
                finding.severity(),
                finding.resource(),
                finding.message(),
                null));
        }

        for (WaiverService.WaivedFinding waived : report.waivedFindings()) {
            registerRule(rulesById, waived.rule(), waived.severity());
            Map<String, Object> suppression = Map.of(
                "kind", "external",
                "status", "accepted",
                "justification",
                "Owner: " + waived.owner() + "; Reason: " + waived.reason() + "; Expires: " + waived.expiresAt());
            results.add(buildResult(
                waived.rule(),
                waived.severity(),
                waived.resource(),
                waived.message(),
                suppression));
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", TOOL_NAME);
        driver.put("version", TOOL_VERSION);
        driver.put("rules", new ArrayList<>(rulesById.values()));

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", Map.of("driver", driver));
        run.put("results", results);
        run.put("properties", Map.of(
            "analysisId", report.id().toString(),
            "team", report.team(),
            "k8sVersion", report.k8sVersion(),
            "verdict", report.verdict(),
            "score", report.score()));

        Map<String, Object> sarif = new LinkedHashMap<>();
        sarif.put("$schema", SARIF_SCHEMA);
        sarif.put("version", SARIF_VERSION);
        sarif.put("runs", List.of(run));
        return sarif;
    }

    private static Map<String, Object> buildResult(
            String ruleId,
            String severity,
            String resource,
            String message,
            Map<String, Object> suppression) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ruleId", ruleId);
        result.put("level", sarifLevel(severity));
        result.put("message", Map.of("text", message));
        result.put("locations", List.of(location(resource)));

        if (suppression != null) {
            result.put("suppressions", List.of(suppression));
            result.put("properties", Map.of("severity", severity, "resource", resource, "waived", true));
        } else {
            result.put("properties", Map.of("severity", severity, "resource", resource));
        }
        return result;
    }

    private static void registerRule(Map<String, Map<String, Object>> rulesById, String ruleId, String severity) {
        rulesById.computeIfAbsent(ruleId, id -> Map.of(
            "id", id,
            "shortDescription", Map.of("text", "Kubernetes deployment risk rule: " + id),
            "defaultConfiguration", Map.of("level", sarifLevel(severity))));
    }

    private static String sarifLevel(String severity) {
        return switch (severity) {
            case "CRITICAL", "HIGH" -> "error";
            case "MEDIUM" -> "warning";
            default -> "note";
        };
    }

    private static Map<String, Object> location(String resource) {
        return Map.of(
            "physicalLocation", Map.of("artifactLocation", Map.of("uri", resource)),
            "logicalLocations", List.of(Map.of("fullyQualifiedName", resource)));
    }
}
