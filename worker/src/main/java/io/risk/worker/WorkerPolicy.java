package io.risk.worker;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Worker-side defense-in-depth policy validator and namespace rewriter. Re-validates every
 * manifest queued in the database before invoking {@code kubectl}, ensuring disallowed kinds,
 * unapproved registries, privileged specs, and secret values are blocked or replaced even if
 * the API layer was bypassed.
 *
 * <p>Intentionally maintained separately from {@code backend/src/main/java/io/risk/SimulationPolicy.java}
 * so the API and worker images remain completely independent.
 */
public final class WorkerPolicy {
    public static final Set<String> ALLOWED_KINDS = Set.of(
        "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
        "Pod", "Job", "CronJob", "Service", "ConfigMap", "Secret", "PodDisruptionBudget");

    public static final Set<String> DEFAULT_ALLOWED_REGISTRIES = Set.of(
        "docker.io", "registry.k8s.io", "ghcr.io", "public.ecr.aws", "gcr.io");

    private static final int MAX_YAML_CHARS = 500_000;
    private static final int MAX_YAML_ALIASES = 20;
    private static final String DUMMY_SECRET_TEXT = "dummy-value";
    private static final String DUMMY_SECRET_B64 =
        Base64.getEncoder().encodeToString(DUMMY_SECRET_TEXT.getBytes(StandardCharsets.UTF_8));
    private static final String DUMMY_ENV_TEXT = "dummy-redacted";
    private static final List<String> CONTAINER_FIELDS = List.of("containers", "initContainers", "ephemeralContainers");

    private static final Pattern SENSITIVE_KEY = Pattern.compile(
        "(?i).*(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|auth[_-]?key|client[_-]?secret).*");
    private static final Pattern SECRET_VALUE = Pattern.compile(
        "(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
            + "|eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{5,}"
            + "|AKIA[0-9A-Z]{16}"
            + "|(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"
            + "|bearer\\s+[A-Za-z0-9._\\-]{10,}"
            + "|[a-z][a-z0-9+.-]*://[^/\\s:@]+:[^/\\s@]+@"
            + "|(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret)\\s*[:=]\\s*[^\\s,;\"']+)");
    private static final Pattern SECRET_FLAG = Pattern.compile(
        "(?i)^--?(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret)(?:=.*)?$");

    public record ResourceRef(String apiVersion, String kind, String name) {
        public String key() {
            return kind.toLowerCase(Locale.ROOT) + "/" + name;
        }
    }

    public record Result(
        boolean allowed,
        List<String> rejections,
        String sanitizedYaml,
        List<ResourceRef> resources) {}

    private WorkerPolicy() {}

    public static Set<String> parseRegistries(String csv) {
        if (csv == null || csv.isBlank()) {
            return DEFAULT_ALLOWED_REGISTRIES;
        }
        Set<String> registries = new LinkedHashSet<>();
        for (String part : csv.split(",")) {
            String normalized = part.trim().toLowerCase(Locale.ROOT);
            if (!normalized.isEmpty()) {
                registries.add(normalized);
            }
        }
        return registries.isEmpty() ? DEFAULT_ALLOWED_REGISTRIES : Collections.unmodifiableSet(registries);
    }

    public static Result validateAndSanitizeForNamespace(
            String yamlText, String targetNamespace, Set<String> allowedRegistries) {
        if (yamlText == null || yamlText.isBlank() || yamlText.length() > MAX_YAML_CHARS) {
            return new Result(
                false, List.of("Manifest YAML must be non-empty and under 500,000 characters."), "", List.of());
        }

        List<String> rejections = new ArrayList<>();
        List<ResourceRef> resources = new ArrayList<>();
        List<Map<String, Object>> docs = new ArrayList<>();

        LoaderOptions loaderOpts = new LoaderOptions();
        loaderOpts.setCodePointLimit(MAX_YAML_CHARS);
        loaderOpts.setMaxAliasesForCollections(MAX_YAML_ALIASES);
        loaderOpts.setAllowDuplicateKeys(false);

        try {
            for (Object obj : new Yaml(new SafeConstructor(loaderOpts)).loadAll(yamlText)) {
                if (obj == null) {
                    continue;
                }
                if (!(obj instanceof Map<?, ?> rawMap)) {
                    rejections.add("Rejected non-object YAML document.");
                    continue;
                }
                processDocument(rawMap, targetNamespace, allowedRegistries, rejections, resources, docs);
            }
        } catch (RuntimeException e) {
            rejections.add("YAML could not be parsed cleanly.");
        }

        if (resources.isEmpty() && rejections.isEmpty()) {
            rejections.add("Manifest contains no allowed Kubernetes resources.");
        }
        if (!rejections.isEmpty()) {
            return new Result(false, rejections, "", List.of());
        }
        return new Result(true, List.of(), dumpYaml(docs), resources);
    }

    /**
     * Identifies resources introduced by the candidate manifest that did not exist in the
     * baseline so rollback deletes them cleanly.
     */
    public static List<ResourceRef> candidateOnlyResources(
            List<ResourceRef> baseline, List<ResourceRef> candidate) {
        Set<String> baselineKeys = new HashSet<>();
        for (ResourceRef ref : baseline) {
            baselineKeys.add(ref.key());
        }
        return candidate.stream().filter(ref -> !baselineKeys.contains(ref.key())).toList();
    }

    public static String registryOf(String image) {
        String trimmed = image.trim();
        int slash = trimmed.indexOf('/');
        if (slash < 0) {
            return "docker.io";
        }
        String firstSegment = trimmed.substring(0, slash);
        if (firstSegment.contains(".") || firstSegment.contains(":") || firstSegment.equals("localhost")) {
            int colon = firstSegment.indexOf(':');
            return (colon >= 0 ? firstSegment.substring(0, colon) : firstSegment).toLowerCase(Locale.ROOT);
        }
        return "docker.io";
    }

    private static void processDocument(
            Map<?, ?> rawMap,
            String targetNamespace,
            Set<String> allowedRegistries,
            List<String> rejections,
            List<ResourceRef> resources,
            List<Map<String, Object>> docs) {
        Map<String, Object> root = deepCopyMap(rawMap);
        String apiVersion = stringOrNull(root.get("apiVersion"));
        String kind = stringOrNull(root.get("kind"));
        Map<String, Object> meta = asMutableMap(root.get("metadata"));
        String name = stringOrNull(meta.get("name"));

        if (apiVersion == null || kind == null || name == null) {
            rejections.add("Every document must define apiVersion, kind, and metadata.name.");
            return;
        }

        String res = kind + "/" + name;
        if (!ALLOWED_KINDS.contains(kind)) {
            rejections.add("Disallowed resource kind '" + kind + "' (" + res + ").");
            return;
        }

        if (targetNamespace != null && !targetNamespace.isBlank()) {
            meta.put("namespace", targetNamespace);
        } else {
            meta.remove("namespace");
        }
        root.put("metadata", meta);
        checkSensitiveEntries(res, "annotation", meta.get("annotations"), rejections);

        switch (kind) {
            case "Service" -> checkService(res, asMutableMap(root.get("spec")), rejections);
            case "ConfigMap" -> checkConfigMap(res, root, rejections);
            case "Secret" -> sanitizeSecret(res, root, rejections);
            default -> {
                // Workload kinds are validated via podTemplateOf below.
            }
        }

        Map<String, Object> template = podTemplateOf(kind, root);
        if (template != null) {
            Map<String, Object> templateMeta = asMutableMap(template.get("metadata"));
            checkSensitiveEntries(res + " template", "annotation", templateMeta.get("annotations"), rejections);
            Map<String, Object> podSpec = asMutableMap(template.get("spec"));
            checkPodSpec(res, podSpec, allowedRegistries, rejections);
            template.put("spec", podSpec);
        }

        resources.add(new ResourceRef(apiVersion, kind, name));
        docs.add(root);
    }

    private static void checkService(String res, Map<String, Object> spec, List<String> rejections) {
        String type = stringOrNull(spec.get("type"));
        if (type != null && !type.equals("ClusterIP")) {
            rejections.add(res + ": Service type '" + type + "' is forbidden.");
        }
        if (spec.get("externalIPs") instanceof List<?> ext && !ext.isEmpty()) {
            rejections.add(res + ": Service externalIPs are forbidden.");
        }
    }

    private static void checkConfigMap(String res, Map<String, Object> root, List<String> rejections) {
        for (String section : List.of("data", "binaryData")) {
            checkSensitiveEntries(res, "ConfigMap key", root.get(section), rejections);
        }
    }

    private static void checkSensitiveEntries(
            String res, String entryLabel, Object rawMap, List<String> rejections) {
        if (!(rawMap instanceof Map<?, ?> map)) {
            return;
        }
        for (var entry : map.entrySet()) {
            String key = String.valueOf(entry.getKey());
            String val = entry.getValue() == null ? "" : String.valueOf(entry.getValue());
            if (SENSITIVE_KEY.matcher(key).matches() || SECRET_VALUE.matcher(val).find()) {
                rejections.add(res + ": " + entryLabel + " '" + key + "' appears secret-bearing.");
            }
        }
    }

    private static void sanitizeSecret(String res, Map<String, Object> root, List<String> rejections) {
        replaceSecretSection(res, root, "data", DUMMY_SECRET_B64, rejections);
        replaceSecretSection(res, root, "stringData", DUMMY_SECRET_TEXT, rejections);
    }

    private static void replaceSecretSection(
            String res, Map<String, Object> root, String section, String dummyValue, List<String> rejections) {
        if (!(root.get(section) instanceof Map<?, ?> values)) {
            return;
        }
        Map<String, Object> replaced = new LinkedHashMap<>();
        for (var entry : values.entrySet()) {
            if (entry.getValue() != null && !(entry.getValue() instanceof String)) {
                rejections.add(res + ": non-string Secret " + section + " key '" + entry.getKey() + "'.");
                continue;
            }
            replaced.put(String.valueOf(entry.getKey()), dummyValue);
        }
        root.put(section, replaced);
    }

    private static void checkPodSpec(
            String res, Map<String, Object> podSpec, Set<String> allowedRegistries, List<String> rejections) {
        if (Boolean.TRUE.equals(podSpec.get("hostNetwork"))) {
            rejections.add(res + ": hostNetwork forbidden.");
        }
        if (Boolean.TRUE.equals(podSpec.get("hostPID"))) {
            rejections.add(res + ": hostPID forbidden.");
        }
        if (Boolean.TRUE.equals(podSpec.get("hostIPC"))) {
            rejections.add(res + ": hostIPC forbidden.");
        }
        if (Boolean.TRUE.equals(podSpec.get("automountServiceAccountToken"))) {
            rejections.add(res + ": automountServiceAccountToken must be false.");
        }
        podSpec.put("automountServiceAccountToken", false);
        podSpec.remove("imagePullSecrets");

        if (podSpec.get("volumes") instanceof List<?> volumes) {
            for (Object volume : volumes) {
                if (volume instanceof Map<?, ?> volumeMap && volumeMap.containsKey("hostPath")) {
                    rejections.add(res + ": hostPath volume forbidden.");
                }
            }
        }

        for (String listKey : CONTAINER_FIELDS) {
            if (!(podSpec.get(listKey) instanceof List<?> containers)) {
                continue;
            }
            for (Object containerObj : containers) {
                if (containerObj instanceof Map<?, ?> rawContainer) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> container = (Map<String, Object>) rawContainer;
                    checkContainer(res + " " + listKey + "[" + container.get("name") + "]",
                        container, allowedRegistries, rejections);
                }
            }
        }
    }

    private static void checkContainer(
            String where, Map<String, Object> container, Set<String> allowedRegistries, List<String> rejections) {
        String image = stringOrNull(container.get("image"));
        if (image == null || !allowedRegistries.contains(registryOf(image))) {
            rejections.add(where + ": unapproved image registry.");
        }

        if (container.get("ports") instanceof List<?> ports) {
            for (Object portObj : ports) {
                if (portObj instanceof Map<?, ?> portMap
                        && portMap.get("hostPort") instanceof Number n
                        && n.intValue() != 0) {
                    rejections.add(where + ": hostPort forbidden.");
                }
            }
        }

        if (container.get("securityContext") instanceof Map<?, ?> sc) {
            if (Boolean.TRUE.equals(sc.get("privileged"))) {
                rejections.add(where + ": privileged forbidden.");
            }
            if (Boolean.TRUE.equals(sc.get("allowPrivilegeEscalation"))) {
                rejections.add(where + ": allowPrivilegeEscalation must be false.");
            }
            if (sc.get("capabilities") instanceof Map<?, ?> caps && caps.get("add") instanceof List<?> adds) {
                for (Object capObj : adds) {
                    if (!String.valueOf(capObj).trim().equalsIgnoreCase("NET_BIND_SERVICE")) {
                        rejections.add(where + ": capability '" + capObj + "' forbidden.");
                    }
                }
            }
        }

        for (String field : List.of("command", "args")) {
            if (container.get(field) instanceof List<?> items) {
                for (int i = 0; i < items.size(); i++) {
                    String item = items.get(i) == null ? "" : String.valueOf(items.get(i));
                    if (SECRET_VALUE.matcher(item).find() || SECRET_FLAG.matcher(item.trim()).matches()) {
                        rejections.add(where + ": " + field + "[" + i + "] appears secret-bearing.");
                    }
                }
            }
        }

        if (container.get("env") instanceof List<?> envList) {
            for (Object envObj : envList) {
                if (!(envObj instanceof Map<?, ?> rawEntry)) {
                    continue;
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> env = (Map<String, Object>) rawEntry;
                String envName = stringOrNull(env.get("name"));
                if (!env.containsKey("value") || env.get("value") == null) {
                    continue;
                }
                String value = String.valueOf(env.get("value"));
                if ((envName != null && SENSITIVE_KEY.matcher(envName).matches())
                        || SECRET_VALUE.matcher(value).find()) {
                    env.put("value", DUMMY_ENV_TEXT);
                }
            }
        }
    }

    private static String dumpYaml(List<Map<String, Object>> docs) {
        DumperOptions dumpOpts = new DumperOptions();
        dumpOpts.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
        dumpOpts.setPrettyFlow(true);
        Yaml dumper = new Yaml(dumpOpts);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < docs.size(); i++) {
            if (i > 0) {
                out.append("---\n");
            }
            out.append(dumper.dump(docs.get(i)));
        }
        return out.toString();
    }

    private static Map<String, Object> podTemplateOf(String kind, Map<String, Object> root) {
        return switch (kind) {
            case "Pod" -> root;
            case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job" -> {
                Map<String, Object> spec = asMutableMap(root.get("spec"));
                root.put("spec", spec);
                Map<String, Object> template = asMutableMap(spec.get("template"));
                spec.put("template", template);
                yield template;
            }
            case "CronJob" -> {
                Map<String, Object> spec = asMutableMap(root.get("spec"));
                root.put("spec", spec);
                Map<String, Object> jobTemplate = asMutableMap(spec.get("jobTemplate"));
                spec.put("jobTemplate", jobTemplate);
                Map<String, Object> jobSpec = asMutableMap(jobTemplate.get("spec"));
                jobTemplate.put("spec", jobSpec);
                Map<String, Object> template = asMutableMap(jobSpec.get("template"));
                jobSpec.put("template", template);
                yield template;
            }
            default -> null;
        };
    }

    private static Map<String, Object> deepCopyMap(Map<?, ?> source) {
        Map<String, Object> copy = new LinkedHashMap<>();
        for (var entry : source.entrySet()) {
            copy.put(String.valueOf(entry.getKey()), deepCopy(entry.getValue()));
        }
        return copy;
    }

    private static Object deepCopy(Object value) {
        if (value instanceof Map<?, ?> map) {
            return deepCopyMap(map);
        }
        if (value instanceof List<?> list) {
            List<Object> copy = new ArrayList<>(list.size());
            for (Object item : list) {
                copy.add(deepCopy(item));
            }
            return copy;
        }
        return value;
    }

    private static Map<String, Object> asMutableMap(Object value) {
        return value instanceof Map<?, ?> map ? deepCopyMap(map) : new LinkedHashMap<>();
    }

    private static String stringOrNull(Object value) {
        if (value == null) {
            return null;
        }
        String str = String.valueOf(value).trim();
        return str.isEmpty() ? null : str;
    }
}
