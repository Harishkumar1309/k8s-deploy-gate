package io.risk;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Tracks Kubernetes API deprecation and removal milestones for the supported cluster
 * minor versions so manifests are flagged before upgrades break.
 */
public final class K8sApiLifecycle {
    public static final String DEFAULT_VERSION = "1.32";
    public static final List<String> SUPPORTED_VERSIONS = List.of("1.29", "1.30", "1.31", "1.32", "1.33");

    private static final Set<String> SUPPORTED_SET = Set.copyOf(SUPPORTED_VERSIONS);
    private static final Pattern VERSION_PATTERN = Pattern.compile("^v?(\\d+)\\.(\\d+)(?:\\.\\d+)?$");

    public record Rule(String apiVersion, String kind, int deprecatedMinor, Integer removedMinor, String replacement) {}
    public record LifecycleResult(Optional<Validator.Finding> finding, boolean removed) {}

    private static final List<Rule> RULES = List.of(
        new Rule("extensions/v1beta1", "Deployment", 9, 16, "apps/v1 Deployment"),
        new Rule("extensions/v1beta1", "DaemonSet", 9, 16, "apps/v1 DaemonSet"),
        new Rule("extensions/v1beta1", "ReplicaSet", 9, 16, "apps/v1 ReplicaSet"),
        new Rule("extensions/v1beta1", "StatefulSet", 9, 16, "apps/v1 StatefulSet"),
        new Rule("extensions/v1beta1", "NetworkPolicy", 9, 16, "networking.k8s.io/v1 NetworkPolicy"),
        new Rule("extensions/v1beta1", "PodSecurityPolicy", 10, 16, "Pod Security Admission"),
        new Rule("extensions/v1beta1", "Ingress", 14, 22, "networking.k8s.io/v1 Ingress"),
        new Rule("apps/v1beta1", "*", 9, 16, "apps/v1"),
        new Rule("apps/v1beta2", "*", 9, 16, "apps/v1"),
        new Rule("networking.k8s.io/v1beta1", "Ingress", 19, 22, "networking.k8s.io/v1 Ingress"),
        new Rule("networking.k8s.io/v1beta1", "IngressClass", 19, 22, "networking.k8s.io/v1 IngressClass"),
        new Rule("apiextensions.k8s.io/v1beta1", "CustomResourceDefinition", 16, 22, "apiextensions.k8s.io/v1 CustomResourceDefinition"),
        new Rule("admissionregistration.k8s.io/v1beta1", "MutatingWebhookConfiguration", 16, 22, "admissionregistration.k8s.io/v1 MutatingWebhookConfiguration"),
        new Rule("admissionregistration.k8s.io/v1beta1", "ValidatingWebhookConfiguration", 16, 22, "admissionregistration.k8s.io/v1 ValidatingWebhookConfiguration"),
        new Rule("rbac.authorization.k8s.io/v1beta1", "*", 17, 22, "rbac.authorization.k8s.io/v1"),
        new Rule("batch/v1beta1", "CronJob", 21, 25, "batch/v1 CronJob"),
        new Rule("policy/v1beta1", "PodSecurityPolicy", 21, 25, "Pod Security Admission"),
        new Rule("policy/v1beta1", "PodDisruptionBudget", 21, 25, "policy/v1 PodDisruptionBudget"),
        new Rule("discovery.k8s.io/v1beta1", "EndpointSlice", 21, 25, "discovery.k8s.io/v1 EndpointSlice"),
        new Rule("autoscaling/v2beta1", "HorizontalPodAutoscaler", 19, 25, "autoscaling/v2 HorizontalPodAutoscaler"),
        new Rule("autoscaling/v2beta2", "HorizontalPodAutoscaler", 23, 26, "autoscaling/v2 HorizontalPodAutoscaler"),
        new Rule("node.k8s.io/v1beta1", "RuntimeClass", 22, 25, "node.k8s.io/v1 RuntimeClass"),
        new Rule("storage.k8s.io/v1beta1", "CSIDriver", 19, 27, "storage.k8s.io/v1 CSIDriver"),
        new Rule("storage.k8s.io/v1beta1", "CSINode", 19, 27, "storage.k8s.io/v1 CSINode"),
        new Rule("storage.k8s.io/v1beta1", "CSIStorageCapacity", 22, 27, "storage.k8s.io/v1 CSIStorageCapacity"),
        new Rule("flowcontrol.apiserver.k8s.io/v1beta2", "FlowSchema", 26, 29, "flowcontrol.apiserver.k8s.io/v1 FlowSchema"),
        new Rule("flowcontrol.apiserver.k8s.io/v1beta2", "PriorityLevelConfiguration", 26, 29, "flowcontrol.apiserver.k8s.io/v1 PriorityLevelConfiguration"),
        new Rule("flowcontrol.apiserver.k8s.io/v1beta3", "FlowSchema", 29, 32, "flowcontrol.apiserver.k8s.io/v1 FlowSchema"),
        new Rule("flowcontrol.apiserver.k8s.io/v1beta3", "PriorityLevelConfiguration", 29, 32, "flowcontrol.apiserver.k8s.io/v1 PriorityLevelConfiguration"),
        new Rule("v1", "Endpoints", 33, null, "discovery.k8s.io/v1 EndpointSlice")
    );

    private K8sApiLifecycle() {}

    /**
     * Strips optional {@code v} prefix and patch segment (e.g. {@code v1.32.2} -> {@code 1.32}).
     */
    public static String normalizeVersion(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_VERSION;
        }
        var matcher = VERSION_PATTERN.matcher(raw.trim());
        if (!matcher.matches()) {
            return raw.trim();
        }
        return matcher.group(1) + "." + matcher.group(2);
    }

    public static boolean isSupportedVersion(String normalized) {
        return SUPPORTED_SET.contains(normalized);
    }

    public static int minorOf(String normalized) {
        var matcher = VERSION_PATTERN.matcher(normalized);
        if (!matcher.matches() || !"1".equals(matcher.group(1))) {
            return -1;
        }
        return Integer.parseInt(matcher.group(2));
    }

    /**
     * Evaluates whether {@code apiVersion} + {@code kind} is removed or deprecated in
     * {@code normalizedK8sVersion}. Unsupported target versions produce {@code NOT_EVALUATED}.
     */
    public static LifecycleResult check(
            String apiVersion, String kind, String resource, String normalizedK8sVersion) {
        if (!isSupportedVersion(normalizedK8sVersion)) {
            return new LifecycleResult(
                Optional.of(new Validator.Finding(
                    "NOT_EVALUATED",
                    "api-lifecycle",
                    resource,
                    "Not evaluated: Kubernetes version '" + normalizedK8sVersion
                        + "' is not supported (supported: " + String.join(", ", SUPPORTED_VERSIONS) + ").")),
                false);
        }

        int minor = minorOf(normalizedK8sVersion);
        Rule matched = findMatchingRule(apiVersion, kind);
        if (matched == null) {
            return new LifecycleResult(Optional.empty(), false);
        }

        if (matched.removedMinor() != null && minor >= matched.removedMinor()) {
            return new LifecycleResult(
                Optional.of(new Validator.Finding(
                    "CRITICAL",
                    "removed-api",
                    resource,
                    apiVersion + " " + kind + " was removed in Kubernetes 1." + matched.removedMinor()
                        + " (selected: " + normalizedK8sVersion + "). Migrate to " + matched.replacement() + ".")),
                true);
        }

        if (minor >= matched.deprecatedMinor()) {
            String removal = matched.removedMinor() != null
                ? " and removed in 1." + matched.removedMinor()
                : "";
            return new LifecycleResult(
                Optional.of(new Validator.Finding(
                    "MEDIUM",
                    "deprecated-api",
                    resource,
                    apiVersion + " " + kind + " is deprecated since Kubernetes 1." + matched.deprecatedMinor()
                        + removal + " (selected: " + normalizedK8sVersion + "). Migrate to " + matched.replacement() + ".")),
                false);
        }

        return new LifecycleResult(Optional.empty(), false);
    }

    public static Map<String, Object> metadata() {
        return Map.of("defaultVersion", DEFAULT_VERSION, "supportedVersions", SUPPORTED_VERSIONS);
    }

    private static Rule findMatchingRule(String apiVersion, String kind) {
        Rule wildcardMatch = null;
        for (Rule rule : RULES) {
            if (!rule.apiVersion().equals(apiVersion)) {
                continue;
            }
            if (rule.kind().equals(kind)) {
                return rule;
            }
            if (rule.kind().equals("*")) {
                wildcardMatch = rule;
            }
        }
        return wildcardMatch;
    }
}
