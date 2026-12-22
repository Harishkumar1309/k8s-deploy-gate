package io.risk;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Orchestrates static validation of Kubernetes YAML manifests across five stages:
 * YAML parsing, API lifecycle checks, offline JSON schema validation, workload
 * security/reliability rules, and cross-resource reference checks.
 */
@Component
public class Validator {
    public record Finding(String severity, String rule, String resource, String message) {}
    public record CheckStatus(String name, String status, String detail) {}
    public record ValidationResult(String k8sVersion, List<Finding> findings, List<CheckStatus> checks) {}

    private static final int MAX_YAML_CODE_POINTS = 500_000;
    private static final int MAX_YAML_ALIASES = 20;

    private static final Set<String> SERVICE_WORKLOADS = Set.of("Deployment", "StatefulSet", "DaemonSet");
    private static final Set<String> SUPPORTED_NON_WORKLOAD_KINDS = Set.of(
        "Service", "ConfigMap", "Secret", "PodDisruptionBudget");
    private static final Set<String> SCHEMA_RULES = Set.of("schema");
    private static final Set<String> API_RULES = Set.of("removed-api", "deprecated-api", "api-lifecycle");
    private static final Set<String> CROSS_RULES = Set.of(
        "service-selector", "service-port", "missing-configmap", "missing-configmap-key",
        "missing-secret", "missing-secret-key", "pdb-selector", "pdb-invalid",
        "pdb-budget", "pdb-blocking", "pdb-no-protection", "pdb-missing");

    private final SchemaValidator schemaValidator;

    public Validator() {
        this(new SchemaValidator());
    }

    @Autowired
    public Validator(SchemaValidator schemaValidator) {
        this.schemaValidator = schemaValidator;
    }

    public List<Finding> validate(String text) {
        return validate(text, K8sApiLifecycle.DEFAULT_VERSION);
    }

    public List<Finding> validate(String text, String k8sVersion) {
        return analyze(text, k8sVersion).findings();
    }

    /**
     * Parses and validates every YAML document against the requested Kubernetes minor version.
     * Checks that cannot run (missing schemas, parse failures, unsupported kinds, or no workloads)
     * are explicitly reported as {@code NOT_EVALUATED} rather than silently passing.
     */
    public ValidationResult analyze(String text, String k8sVersion) {
        String normalizedVersion = K8sApiLifecycle.normalizeVersion(k8sVersion);
        List<Finding> findings = new ArrayList<>();
        List<Map<?, ?>> parsedDocs = new ArrayList<>();
        int checkedWorkloads = 0;
        boolean yamlError = false;

        try {
            Yaml parser = createSafeYamlParser();
            for (Object doc : parser.loadAll(text)) {
                if (doc == null) {
                    continue;
                }
                Map<?, ?> root = asMap(doc);
                parsedDocs.add(root);

                String kind = String.valueOf(root.get("kind"));
                String resource = kind + "/" + asMap(root.get("metadata")).get("name");
                if (root.get("apiVersion") == null || root.get("kind") == null) {
                    findings.add(new Finding("CRITICAL", "structure", resource, "Add apiVersion and kind."));
                    continue;
                }

                String apiVersion = String.valueOf(root.get("apiVersion"));
                K8sApiLifecycle.LifecycleResult lifecycle =
                    K8sApiLifecycle.check(apiVersion, kind, resource, normalizedVersion);
                lifecycle.finding().ifPresent(findings::add);

                // Skip schema validation when an API was already removed for the target version
                // to avoid flooding the report with duplicate "schema not found" findings.
                if (!lifecycle.removed()) {
                    findings.addAll(schemaValidator.validate(root, apiVersion, kind, resource, normalizedVersion));
                }

                Map<?, ?> spec = asMap(root.get("spec"));
                Map<?, ?> podSpec = extractPodSpec(kind, spec);
                if (podSpec == null) {
                    if (!SUPPORTED_NON_WORKLOAD_KINDS.contains(kind)) {
                        findings.add(new Finding(
                            "NOT_EVALUATED",
                            "not-evaluated",
                            resource,
                            "Not evaluated: no workload security rules cover kind " + kind + "."));
                    }
                    continue;
                }

                checkedWorkloads++;
                checkPod(kind, resource, podSpec, findings);
                if (kind.equals("Deployment") && spec.get("replicas") instanceof Number n && n.intValue() < 2) {
                    findings.add(new Finding(
                        "MEDIUM", "replicas", resource, "Run at least 2 replicas for availability."));
                }
            }
        } catch (RuntimeException e) {
            yamlError = true;
            findings.add(new Finding(
                "CRITICAL", "yaml", "document", "The YAML could not be parsed. Check syntax and size."));
        }

        if (checkedWorkloads == 0) {
            findings.add(new Finding(
                "NOT_EVALUATED", "not-evaluated", "document", "Not evaluated: no workload was checked."));
        }
        if (!yamlError && !parsedDocs.isEmpty()) {
            findings.addAll(CrossResourceValidator.validate(parsedDocs));
        }

        List<CheckStatus> checks =
            buildCheckSummary(findings, yamlError, checkedWorkloads, parsedDocs.isEmpty(), normalizedVersion);
        return new ValidationResult(normalizedVersion, findings, checks);
    }

    private static Yaml createSafeYamlParser() {
        // Bound document size, alias expansion ("billion laughs"), and duplicate keys.
        LoaderOptions options = new LoaderOptions();
        options.setCodePointLimit(MAX_YAML_CODE_POINTS);
        options.setMaxAliasesForCollections(MAX_YAML_ALIASES);
        options.setAllowDuplicateKeys(false);
        return new Yaml(new SafeConstructor(options));
    }

    private static Map<?, ?> extractPodSpec(String kind, Map<?, ?> spec) {
        return switch (kind) {
            case "Pod" -> spec;
            case "Deployment", "StatefulSet", "DaemonSet", "Job" ->
                asMap(asMap(spec.get("template")).get("spec"));
            case "CronJob" ->
                asMap(asMap(asMap(asMap(spec.get("jobTemplate")).get("spec")).get("template")).get("spec"));
            default -> null;
        };
    }

    private static List<CheckStatus> buildCheckSummary(
            List<Finding> findings,
            boolean yamlError,
            int checkedWorkloads,
            boolean noDocs,
            String version) {
        if (yamlError || noDocs) {
            String reason = yamlError
                ? "Not evaluated: YAML could not be parsed."
                : "Not evaluated: no documents found.";
            return List.of(
                new CheckStatus("YAML parsing", yamlError ? "FAIL" : "NOT_EVALUATED",
                    yamlError ? "YAML syntax or limit error." : reason),
                new CheckStatus("API lifecycle (" + version + ")", "NOT_EVALUATED", reason),
                new CheckStatus("Schema validation (" + version + ")", "NOT_EVALUATED", reason),
                new CheckStatus("Workload rules", "NOT_EVALUATED", reason),
                new CheckStatus("Cross-resource checks", "NOT_EVALUATED", reason));
        }
        return List.of(
            new CheckStatus("YAML parsing", "PASS", "Parsed cleanly."),
            summarize("API lifecycle (" + version + ")", findings, f -> API_RULES.contains(f.rule()), false),
            summarize("Schema validation (" + version + ")", findings, f -> SCHEMA_RULES.contains(f.rule()), false),
            summarize(
                "Workload rules",
                findings,
                f -> !API_RULES.contains(f.rule())
                    && !SCHEMA_RULES.contains(f.rule())
                    && !CROSS_RULES.contains(f.rule()),
                checkedWorkloads == 0),
            summarize("Cross-resource checks", findings, f -> CROSS_RULES.contains(f.rule()), false));
    }

    private static CheckStatus summarize(
            String name, List<Finding> findings, Predicate<Finding> filter, boolean forceNotEvaluated) {
        if (forceNotEvaluated) {
            return new CheckStatus(name, "NOT_EVALUATED", "Not evaluated: no workload resources in manifest.");
        }
        List<Finding> matched = findings.stream().filter(filter).toList();
        if (matched.isEmpty()) {
            return new CheckStatus(name, "PASS", "No issues found.");
        }

        boolean hasCriticalOrHigh = matched.stream()
            .anyMatch(f -> f.severity().equals("CRITICAL") || f.severity().equals("HIGH"));
        boolean hasMedium = matched.stream().anyMatch(f -> f.severity().equals("MEDIUM"));
        boolean hasNotEvaluated = matched.stream().anyMatch(f -> f.severity().equals("NOT_EVALUATED"));

        if (hasCriticalOrHigh) {
            return new CheckStatus(name, "FAIL", matched.size() + " finding(s).");
        }
        if (hasMedium) {
            return new CheckStatus(name, "WARN", matched.size() + " finding(s).");
        }
        if (hasNotEvaluated) {
            return new CheckStatus(name, "NOT_EVALUATED", matched.size() + " check(s) not evaluated.");
        }
        return new CheckStatus(name, "PASS", "No issues found.");
    }

    private void checkPod(String kind, String resource, Map<?, ?> pod, List<Finding> out) {
        if (Boolean.TRUE.equals(pod.get("hostNetwork"))) {
            out.add(new Finding("HIGH", "host-network", resource, "Turn off hostNetwork."));
        }
        for (Object volume : asList(pod.get("volumes"))) {
            if (asMap(volume).containsKey("hostPath")) {
                out.add(new Finding("HIGH", "host-path", resource, "Remove hostPath volumes."));
            }
        }

        List<Object> containers = new ArrayList<>(asList(pod.get("containers")));
        if (containers.isEmpty()) {
            out.add(new Finding("CRITICAL", "containers", resource, "Add at least one container."));
        }
        int mainContainerCount = containers.size();
        containers.addAll(asList(pod.get("initContainers")));

        for (int i = 0; i < containers.size(); i++) {
            boolean isInitContainer = i >= mainContainerCount;
            checkContainer(kind, resource, pod, asMap(containers.get(i)), isInitContainer, out);
        }
    }

    private static void checkContainer(
            String kind,
            String resource,
            Map<?, ?> pod,
            Map<?, ?> container,
            boolean isInitContainer,
            List<Finding> out) {
        String where = resource + " container " + container.get("name");

        String image = String.valueOf(container.get("image"));
        String lastSegment = image.substring(image.lastIndexOf('/') + 1);
        if (!image.contains("@sha256:") && (!lastSegment.contains(":") || lastSegment.endsWith(":latest"))) {
            out.add(new Finding("HIGH", "image-tag", where, "Pin the image to a version or digest."));
        }

        Map<?, ?> resources = asMap(container.get("resources"));
        Map<?, ?> requests = asMap(resources.get("requests"));
        if (!requests.containsKey("cpu") || !requests.containsKey("memory")) {
            out.add(new Finding("HIGH", "requests", where, "Set CPU and memory requests."));
        }
        if (!asMap(resources.get("limits")).containsKey("memory")) {
            out.add(new Finding("HIGH", "memory-limit", where, "Set a memory limit."));
        }

        // Init containers run to completion before the pod starts and do not accept readiness probes.
        if (!isInitContainer && SERVICE_WORKLOADS.contains(kind) && !container.containsKey("readinessProbe")) {
            out.add(new Finding("HIGH", "readiness", where, "Add a readiness probe."));
        }

        Map<?, ?> security = asMap(container.get("securityContext"));
        if (Boolean.TRUE.equals(security.get("privileged"))) {
            out.add(new Finding("CRITICAL", "privileged", where, "Do not run privileged containers."));
        }
        if (!Boolean.FALSE.equals(security.get("allowPrivilegeEscalation"))) {
            out.add(new Finding("MEDIUM", "escalation", where, "Set allowPrivilegeEscalation to false."));
        }

        Object nonRoot = security.containsKey("runAsNonRoot")
            ? security.get("runAsNonRoot")
            : asMap(pod.get("securityContext")).get("runAsNonRoot");
        if (!Boolean.TRUE.equals(nonRoot)) {
            out.add(new Finding("MEDIUM", "non-root", where, "Set runAsNonRoot to true."));
        }

        for (Object envObj : asList(container.get("env"))) {
            Map<?, ?> env = asMap(envObj);
            String envName = String.valueOf(env.get("name"));
            if (envName.matches("(?i).*(password|secret|token|api_?key).*") && env.containsKey("value")) {
                out.add(new Finding("CRITICAL", "plaintext-secret", where, "Use secretKeyRef for " + envName + "."));
            }
        }
    }

    private static Map<?, ?> asMap(Object value) {
        return value instanceof Map<?, ?> map ? map : Map.of();
    }

    private static List<?> asList(Object value) {
        return value instanceof List<?> list ? list : List.of();
    }
}
