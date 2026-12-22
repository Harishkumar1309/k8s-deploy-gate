package io.risk;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Checks relationships across resources within the same manifest bundle:
 * Service selectors and target ports, ConfigMap/Secret references and keys, and
 * PodDisruptionBudget coverage and disruption safety.
 */
final class CrossResourceValidator {
    private static final Set<String> WORKLOAD_KINDS = Set.of(
        "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob");
    private static final Set<String> REPLICA_WORKLOADS = Set.of("Deployment", "StatefulSet", "ReplicaSet");
    private static final Set<String> HA_WORKLOADS = Set.of("Deployment", "StatefulSet");
    private static final Set<String> SUPPORTED_MATCH_OPERATORS = Set.of("In", "NotIn", "Exists", "DoesNotExist");

    record Key(String namespace, String name) {}

    record Workload(
        String kind,
        String namespace,
        String name,
        String resource,
        Map<String, String> labels,
        Map<?, ?> podSpec,
        Integer replicas) {}

    private record ResourceIndex(
        List<Workload> workloads,
        Map<Key, Set<String>> configMaps,
        Map<Key, Set<String>> secrets,
        List<Map<?, ?>> services,
        List<Map<?, ?>> pdbs) {}

    private CrossResourceValidator() {}

    static List<Validator.Finding> validate(List<Map<?, ?>> docs) {
        ResourceIndex index = indexDocuments(docs);
        List<Validator.Finding> findings = new ArrayList<>();
        checkServices(index.services(), index.workloads(), findings);
        checkConfigAndSecretRefs(index.workloads(), index.configMaps(), index.secrets(), findings);
        checkPdbs(index.pdbs(), index.workloads(), findings);
        return findings;
    }

    private static ResourceIndex indexDocuments(List<Map<?, ?>> docs) {
        List<Workload> workloads = new ArrayList<>();
        Map<Key, Set<String>> configMaps = new HashMap<>();
        Map<Key, Set<String>> secrets = new HashMap<>();
        List<Map<?, ?>> services = new ArrayList<>();
        List<Map<?, ?>> pdbs = new ArrayList<>();

        for (Map<?, ?> root : docs) {
            String kind = stringOrNull(root.get("kind"));
            String apiVersion = stringOrNull(root.get("apiVersion"));
            if (kind == null || apiVersion == null) {
                continue;
            }
            Map<?, ?> meta = asMap(root.get("metadata"));
            String name = stringOrNull(meta.get("name"));
            if (name == null) {
                continue;
            }
            String namespace = namespaceOf(meta);
            Key key = new Key(namespace, name);
            String resource = formatResource(kind, name, namespace);

            if (kind.equals("ConfigMap")) {
                Set<String> keys = new HashSet<>();
                addKeys(keys, root.get("data"));
                addKeys(keys, root.get("binaryData"));
                configMaps.put(key, keys);
            } else if (kind.equals("Secret")) {
                Set<String> keys = new HashSet<>();
                addKeys(keys, root.get("data"));
                addKeys(keys, root.get("stringData"));
                secrets.put(key, keys);
            } else if (kind.equals("Service")) {
                services.add(root);
            } else if (kind.equals("PodDisruptionBudget")) {
                pdbs.add(root);
            } else if (WORKLOAD_KINDS.contains(kind)) {
                workloads.add(toWorkload(kind, namespace, name, resource, root));
            }
        }
        return new ResourceIndex(workloads, configMaps, secrets, services, pdbs);
    }

    private static Workload toWorkload(
            String kind, String namespace, String name, String resource, Map<?, ?> root) {
        Map<?, ?> spec = asMap(root.get("spec"));
        Map<?, ?> podTemplate = switch (kind) {
            case "Pod" -> root;
            case "CronJob" -> asMap(asMap(asMap(spec.get("jobTemplate")).get("spec")).get("template"));
            default -> asMap(spec.get("template"));
        };
        Map<String, String> labels = stringMap(asMap(podTemplate.get("metadata")).get("labels"));
        Map<?, ?> podSpec = asMap(podTemplate.get("spec"));
        Integer replicas = spec.get("replicas") instanceof Number n ? n.intValue() : null;
        return new Workload(kind, namespace, name, resource, labels, podSpec, replicas);
    }

    private static void checkServices(
            List<Map<?, ?>> services, List<Workload> workloads, List<Validator.Finding> out) {
        for (Map<?, ?> service : services) {
            Map<?, ?> meta = asMap(service.get("metadata"));
            String namespace = namespaceOf(meta);
            String name = String.valueOf(meta.get("name"));
            String resource = formatResource("Service", name, namespace);
            Map<?, ?> spec = asMap(service.get("spec"));
            String type = stringOrNull(spec.get("type"));
            Map<String, String> selector = stringMap(spec.get("selector"));

            if ("ExternalName".equals(type) || selector.isEmpty()) {
                String suffix = "ExternalName".equals(type) ? " (ExternalName)." : " (headless or manual Endpoints).";
                out.add(new Validator.Finding(
                    "NOT_EVALUATED",
                    "service-selector",
                    resource,
                    "Not evaluated: Service has no selector" + suffix));
                continue;
            }

            List<Workload> matched = workloads.stream()
                .filter(w -> w.namespace().equals(namespace) && matchesAll(w.labels(), selector))
                .toList();
            if (matched.isEmpty()) {
                out.add(new Validator.Finding(
                    "HIGH",
                    "service-selector",
                    resource,
                    "Service selector " + selector + " matches no workload labels in this manifest (namespace: "
                        + namespace + ")."));
                continue;
            }

            checkServicePorts(resource, asList(spec.get("ports")), matched, out);
        }
    }

    private static void checkServicePorts(
            String resource, List<?> ports, List<Workload> matchedWorkloads, List<Validator.Finding> out) {
        if (ports.isEmpty()) {
            out.add(new Validator.Finding(
                "NOT_EVALUATED", "service-port", resource, "Not evaluated: Service declares no ports."));
            return;
        }

        Set<Integer> containerPorts = new HashSet<>();
        Set<String> containerPortNames = new HashSet<>();
        boolean anyDeclaredPort = collectContainerPorts(matchedWorkloads, containerPorts, containerPortNames);
        if (!anyDeclaredPort) {
            out.add(new Validator.Finding(
                "NOT_EVALUATED",
                "service-port",
                resource,
                "Not evaluated: matched workload container(s) do not declare any containerPort entries."));
            return;
        }

        for (Object portObj : ports) {
            Map<?, ?> port = asMap(portObj);
            Object target = (port.containsKey("targetPort") && port.get("targetPort") != null)
                ? port.get("targetPort")
                : port.get("port");

            if (target instanceof Number n) {
                if (!containerPorts.contains(n.intValue())) {
                    out.add(new Validator.Finding(
                        "HIGH",
                        "service-port",
                        resource,
                        "Service targetPort " + n.intValue()
                            + " does not match any containerPort on matched workload(s)."));
                }
            } else if (target instanceof String portName && !portName.isBlank()) {
                if (!containerPortNames.contains(portName)) {
                    out.add(new Validator.Finding(
                        "HIGH",
                        "service-port",
                        resource,
                        "Service named targetPort '" + portName
                            + "' does not match any named containerPort on matched workload(s)."));
                }
            } else {
                out.add(new Validator.Finding(
                    "NOT_EVALUATED",
                    "service-port",
                    resource,
                    "Not evaluated: Service port entry is missing port/targetPort."));
            }
        }
    }

    private static boolean collectContainerPorts(
            List<Workload> workloads, Set<Integer> numericPorts, Set<String> namedPorts) {
        boolean foundAny = false;
        for (Workload workload : workloads) {
            for (Object containerObj : asList(workload.podSpec().get("containers"))) {
                for (Object portObj : asList(asMap(containerObj).get("ports"))) {
                    Map<?, ?> port = asMap(portObj);
                    foundAny = true;
                    if (port.get("containerPort") instanceof Number n) {
                        numericPorts.add(n.intValue());
                    }
                    String portName = stringOrNull(port.get("name"));
                    if (portName != null) {
                        namedPorts.add(portName);
                    }
                }
            }
        }
        return foundAny;
    }

    private static void checkConfigAndSecretRefs(
            List<Workload> workloads,
            Map<Key, Set<String>> configMaps,
            Map<Key, Set<String>> secrets,
            List<Validator.Finding> out) {
        for (Workload workload : workloads) {
            checkVolumeRefs(workload, configMaps, secrets, out);
            for (Object pullSecretObj : asList(workload.podSpec().get("imagePullSecrets"))) {
                String name = stringOrNull(asMap(pullSecretObj).get("name"));
                if (name != null) {
                    checkRef(workload, "Secret", name, null, false, secrets, out);
                }
            }

            List<Object> containers = new ArrayList<>(asList(workload.podSpec().get("containers")));
            containers.addAll(asList(workload.podSpec().get("initContainers")));
            for (Object containerObj : containers) {
                checkContainerRefs(workload, asMap(containerObj), configMaps, secrets, out);
            }
        }
    }

    private static void checkVolumeRefs(
            Workload workload,
            Map<Key, Set<String>> configMaps,
            Map<Key, Set<String>> secrets,
            List<Validator.Finding> out) {
        for (Object volumeObj : asList(workload.podSpec().get("volumes"))) {
            Map<?, ?> volume = asMap(volumeObj);
            Map<?, ?> cm = asMap(volume.get("configMap"));
            if (!cm.isEmpty() && cm.get("name") != null) {
                checkRef(
                    workload, "ConfigMap", String.valueOf(cm.get("name")),
                    null, Boolean.TRUE.equals(cm.get("optional")), configMaps, out);
            }
            Map<?, ?> secret = asMap(volume.get("secret"));
            if (!secret.isEmpty() && secret.get("secretName") != null) {
                checkRef(
                    workload, "Secret", String.valueOf(secret.get("secretName")),
                    null, Boolean.TRUE.equals(secret.get("optional")), secrets, out);
            }
        }
    }

    private static void checkContainerRefs(
            Workload workload,
            Map<?, ?> container,
            Map<Key, Set<String>> configMaps,
            Map<Key, Set<String>> secrets,
            List<Validator.Finding> out) {
        for (Object envFromObj : asList(container.get("envFrom"))) {
            Map<?, ?> envFrom = asMap(envFromObj);
            Map<?, ?> cmRef = asMap(envFrom.get("configMapRef"));
            if (!cmRef.isEmpty() && cmRef.get("name") != null) {
                checkRef(
                    workload, "ConfigMap", String.valueOf(cmRef.get("name")),
                    null, Boolean.TRUE.equals(cmRef.get("optional")), configMaps, out);
            }
            Map<?, ?> secretRef = asMap(envFrom.get("secretRef"));
            if (!secretRef.isEmpty() && secretRef.get("name") != null) {
                checkRef(
                    workload, "Secret", String.valueOf(secretRef.get("name")),
                    null, Boolean.TRUE.equals(secretRef.get("optional")), secrets, out);
            }
        }

        for (Object envObj : asList(container.get("env"))) {
            Map<?, ?> valueFrom = asMap(asMap(envObj).get("valueFrom"));
            Map<?, ?> cmKey = asMap(valueFrom.get("configMapKeyRef"));
            if (!cmKey.isEmpty() && cmKey.get("name") != null) {
                checkRef(
                    workload, "ConfigMap", String.valueOf(cmKey.get("name")),
                    stringOrNull(cmKey.get("key")), Boolean.TRUE.equals(cmKey.get("optional")), configMaps, out);
            }
            Map<?, ?> secretKey = asMap(valueFrom.get("secretKeyRef"));
            if (!secretKey.isEmpty() && secretKey.get("name") != null) {
                checkRef(
                    workload, "Secret", String.valueOf(secretKey.get("name")),
                    stringOrNull(secretKey.get("key")), Boolean.TRUE.equals(secretKey.get("optional")), secrets, out);
            }
        }
    }

    private static void checkRef(
            Workload workload,
            String kind,
            String refName,
            String refKey,
            boolean optional,
            Map<Key, Set<String>> present,
            List<Validator.Finding> out) {
        if (optional) {
            return;
        }
        Key key = new Key(workload.namespace(), refName);
        String rulePrefix = kind.equals("ConfigMap") ? "missing-configmap" : "missing-secret";
        if (!present.containsKey(key)) {
            out.add(new Validator.Finding(
                "HIGH",
                rulePrefix,
                workload.resource(),
                "Referenced " + kind + " '" + refName + "' was not found in this manifest (namespace: "
                    + workload.namespace() + ")."));
            return;
        }
        if (refKey != null && !present.get(key).contains(refKey)) {
            out.add(new Validator.Finding(
                "HIGH",
                rulePrefix + "-key",
                workload.resource(),
                "Referenced key '" + refKey + "' was not found in " + kind + " '" + refName + "'."));
        }
    }

    private static void checkPdbs(List<Map<?, ?>> pdbs, List<Workload> workloads, List<Validator.Finding> out) {
        Set<String> coveredWorkloads = new HashSet<>();

        for (Map<?, ?> pdb : pdbs) {
            Map<?, ?> meta = asMap(pdb.get("metadata"));
            String namespace = namespaceOf(meta);
            String name = String.valueOf(meta.get("name"));
            String resource = formatResource("PodDisruptionBudget", name, namespace);
            Map<?, ?> spec = asMap(pdb.get("spec"));

            if (!spec.containsKey("selector") || spec.get("selector") == null) {
                out.add(new Validator.Finding(
                    "HIGH", "pdb-selector", resource, "PodDisruptionBudget has no selector and matches no pods."));
                continue;
            }

            Map<?, ?> selector = asMap(spec.get("selector"));
            Map<String, String> matchLabels = stringMap(selector.get("matchLabels"));
            List<?> matchExpressions = asList(selector.get("matchExpressions"));
            if (hasUnsupportedOperator(matchExpressions)) {
                out.add(new Validator.Finding(
                    "NOT_EVALUATED",
                    "pdb-selector",
                    resource,
                    "Not evaluated: PodDisruptionBudget uses an unrecognized matchExpressions operator."));
                continue;
            }

            List<Workload> matched = workloads.stream()
                .filter(w -> w.namespace().equals(namespace)
                    && matchesAll(w.labels(), matchLabels)
                    && matchesExpressions(w.labels(), matchExpressions))
                .toList();
            if (matched.isEmpty()) {
                out.add(new Validator.Finding(
                    "HIGH",
                    "pdb-selector",
                    resource,
                    "PodDisruptionBudget selector matches no workload in this manifest (namespace: "
                        + namespace + ")."));
                continue;
            }

            for (Workload workload : matched) {
                coveredWorkloads.add(workload.resource());
            }
            evaluatePdbBudget(resource, spec, matched, out);
        }

        // Warn when a multi-replica Deployment or StatefulSet has no PDB protecting voluntary evictions.
        for (Workload workload : workloads) {
            if (HA_WORKLOADS.contains(workload.kind())
                    && workload.replicas() != null
                    && workload.replicas() >= 2
                    && !coveredWorkloads.contains(workload.resource())) {
                out.add(new Validator.Finding(
                    "MEDIUM",
                    "pdb-missing",
                    workload.resource(),
                    "No PodDisruptionBudget in this manifest covers this " + workload.replicas()
                        + "-replica " + workload.kind() + "."));
            }
        }
    }

    private static void evaluatePdbBudget(
            String resource, Map<?, ?> spec, List<Workload> matchedWorkloads, List<Validator.Finding> out) {
        boolean hasMin = spec.get("minAvailable") != null;
        boolean hasMax = spec.get("maxUnavailable") != null;
        if (hasMin && hasMax) {
            out.add(new Validator.Finding(
                "HIGH", "pdb-invalid", resource, "PodDisruptionBudget cannot set both minAvailable and maxUnavailable."));
            return;
        }
        if (!hasMin && !hasMax) {
            out.add(new Validator.Finding(
                "NOT_EVALUATED",
                "pdb-budget",
                resource,
                "Not evaluated: PodDisruptionBudget sets neither minAvailable nor maxUnavailable."));
            return;
        }

        Object rawBudget = hasMin ? spec.get("minAvailable") : spec.get("maxUnavailable");
        for (Workload workload : matchedWorkloads) {
            if (!REPLICA_WORKLOADS.contains(workload.kind())) {
                continue;
            }
            if (workload.replicas() == null && rawBudget instanceof String percent && percent.endsWith("%")) {
                out.add(new Validator.Finding(
                    "NOT_EVALUATED",
                    "pdb-budget",
                    resource,
                    "Not evaluated: cannot evaluate percentage budget '" + percent + "' for "
                        + workload.resource() + " without explicit spec.replicas."));
                continue;
            }

            int replicas = workload.replicas() != null ? workload.replicas() : 1;
            if (hasMin) {
                if (isZero(rawBudget)) {
                    out.add(new Validator.Finding(
                        "MEDIUM",
                        "pdb-no-protection",
                        resource,
                        "minAvailable is " + rawBudget + ", so this PodDisruptionBudget provides no disruption "
                            + "protection for " + workload.resource() + "."));
                } else if (isAtLeastReplicas(rawBudget, replicas)) {
                    out.add(new Validator.Finding(
                        "HIGH",
                        "pdb-blocking",
                        resource,
                        "minAvailable (" + rawBudget + ") equals or exceeds replicas (" + replicas + ") on "
                            + workload.resource() + ", blocking voluntary evictions."));
                }
            } else {
                if (isZero(rawBudget)) {
                    out.add(new Validator.Finding(
                        "HIGH",
                        "pdb-blocking",
                        resource,
                        "maxUnavailable is " + rawBudget + ", blocking voluntary evictions for "
                            + workload.resource() + "."));
                } else if (isAtLeastReplicas(rawBudget, replicas)) {
                    out.add(new Validator.Finding(
                        "MEDIUM",
                        "pdb-no-protection",
                        resource,
                        "maxUnavailable (" + rawBudget + ") allows evicting all " + replicas
                            + " replica(s) of " + workload.resource() + " at once."));
                }
            }
        }
    }

    private static boolean hasUnsupportedOperator(List<?> matchExpressions) {
        for (Object exprObj : matchExpressions) {
            String op = stringOrNull(asMap(exprObj).get("operator"));
            if (op == null || !SUPPORTED_MATCH_OPERATORS.contains(op)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isZero(Object raw) {
        if (raw instanceof Number n) {
            return n.intValue() == 0;
        }
        Integer pct = parsePercent(raw);
        return pct != null && pct == 0;
    }

    private static boolean isAtLeastReplicas(Object raw, int replicas) {
        if (raw instanceof Number n) {
            return n.intValue() >= replicas;
        }
        Integer pct = parsePercent(raw);
        return pct != null && pct >= 100;
    }

    private static Integer parsePercent(Object raw) {
        if (!(raw instanceof String str) || !str.endsWith("%")) {
            return null;
        }
        try {
            return Integer.parseInt(str.substring(0, str.length() - 1).trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static boolean matchesAll(Map<String, String> labels, Map<String, String> selector) {
        for (var entry : selector.entrySet()) {
            if (!Objects.equals(labels.get(entry.getKey()), entry.getValue())) {
                return false;
            }
        }
        return true;
    }

    private static boolean matchesExpressions(Map<String, String> labels, List<?> expressions) {
        for (Object obj : expressions) {
            Map<?, ?> expr = asMap(obj);
            String key = stringOrNull(expr.get("key"));
            String op = stringOrNull(expr.get("operator"));
            if (key == null || op == null) {
                return false;
            }
            List<String> values = asList(expr.get("values")).stream().map(String::valueOf).toList();
            String actual = labels.get(key);
            boolean matched = switch (op) {
                case "In" -> actual != null && values.contains(actual);
                case "NotIn" -> actual == null || !values.contains(actual);
                case "Exists" -> labels.containsKey(key);
                case "DoesNotExist" -> !labels.containsKey(key);
                default -> false;
            };
            if (!matched) {
                return false;
            }
        }
        return true;
    }

    private static String formatResource(String kind, String name, String namespace) {
        return kind + "/" + name + (namespace.equals("default") ? "" : " (ns: " + namespace + ")");
    }

    private static String namespaceOf(Map<?, ?> metadata) {
        String ns = stringOrNull(metadata.get("namespace"));
        return ns != null ? ns : "default";
    }

    private static void addKeys(Set<String> keys, Object maybeMap) {
        for (Object key : asMap(maybeMap).keySet()) {
            if (key != null) {
                keys.add(String.valueOf(key));
            }
        }
    }

    private static Map<String, String> stringMap(Object value) {
        if (!(value instanceof Map<?, ?> map)) {
            return Map.of();
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (var entry : map.entrySet()) {
            if (entry.getKey() != null && entry.getValue() != null) {
                out.put(String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
            }
        }
        return out;
    }

    private static String stringOrNull(Object value) {
        if (value == null) {
            return null;
        }
        String str = String.valueOf(value);
        return str.isBlank() ? null : str;
    }

    private static Map<?, ?> asMap(Object value) {
        return value instanceof Map<?, ?> map ? map : Map.of();
    }

    private static List<?> asList(Object value) {
        return value instanceof List<?> list ? list : List.of();
    }
}
