package io.risk;

import com.networknt.schema.Error;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.GZIPInputStream;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Validates parsed Kubernetes resources against bundled, offline gzipped JSON schemas
 * (zero network lookups at runtime).
 */
@Component
public class SchemaValidator {
    private static final int MAX_ERRORS_PER_RESOURCE = 15;

    private final ObjectMapper mapper = new ObjectMapper();
    private final SchemaRegistry registry = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_7);
    private final Map<String, Optional<Schema>> cache = new ConcurrentHashMap<>();
    private final String schemaBasePath;

    public SchemaValidator() {
        this("/schemas");
    }

    SchemaValidator(String schemaBasePath) {
        this.schemaBasePath = schemaBasePath;
    }

    /**
     * Validates a single resource document. Missing or unreadable schemas are reported as
     * {@code NOT_EVALUATED}; schema violation messages on {@code Secret} objects are redacted
     * so secret values never leak into reports or logs.
     */
    public List<Validator.Finding> validate(
            Map<?, ?> doc, String apiVersion, String kind, String resource, String k8sVersion) {
        if (!K8sApiLifecycle.isSupportedVersion(k8sVersion)) {
            return List.of(new Validator.Finding(
                "NOT_EVALUATED",
                "schema",
                resource,
                "Not evaluated: no schemas bundled for Kubernetes version '" + k8sVersion + "'."));
        }

        String fileName = schemaFileName(apiVersion, kind);
        String resourcePath = schemaBasePath + "/" + k8sVersion + "/" + fileName;
        Optional<Schema> loaded;
        try {
            loaded = loadSchema(resourcePath);
        } catch (RuntimeException e) {
            return List.of(new Validator.Finding(
                "NOT_EVALUATED",
                "schema",
                resource,
                "Not evaluated: failed to load schema '" + fileName + "' for Kubernetes " + k8sVersion + "."));
        }

        if (loaded.isEmpty()) {
            return List.of(new Validator.Finding(
                "NOT_EVALUATED",
                "schema",
                resource,
                "Not evaluated: no bundled schema for " + apiVersion + " " + kind
                    + " on Kubernetes " + k8sVersion + "."));
        }

        JsonNode instance = mapper.valueToTree(normalize(doc));
        List<Error> errors = loaded.get().validate(instance);
        if (errors.isEmpty()) {
            return List.of();
        }

        List<Validator.Finding> out = new ArrayList<>();
        int limit = Math.min(errors.size(), MAX_ERRORS_PER_RESOURCE);
        boolean isSecret = "Secret".equals(kind);

        for (int i = 0; i < limit; i++) {
            Error err = errors.get(i);
            String location = err.getInstanceLocation() != null ? err.getInstanceLocation().toString() : "$";
            String message = isSecret
                ? "Schema violation at " + location + " (details redacted for Secret resource)."
                : "Schema violation at " + location + ": " + err.getMessage();
            out.add(new Validator.Finding("CRITICAL", "schema", resource, message));
        }

        if (errors.size() > MAX_ERRORS_PER_RESOURCE) {
            out.add(new Validator.Finding(
                "CRITICAL",
                "schema",
                resource,
                "...and " + (errors.size() - MAX_ERRORS_PER_RESOURCE) + " more schema violation(s)."));
        }
        return out;
    }

    private Optional<Schema> loadSchema(String resourcePath) {
        return cache.computeIfAbsent(resourcePath, path -> {
            try (InputStream raw = SchemaValidator.class.getResourceAsStream(path)) {
                if (raw == null) {
                    return Optional.empty();
                }
                try (GZIPInputStream gzip = new GZIPInputStream(raw)) {
                    String json = new String(gzip.readAllBytes(), StandardCharsets.UTF_8);
                    JsonNode node = mapper.readTree(json);
                    if (node instanceof ObjectNode obj) {
                        // Upstream schemas declare the generic "$schema" URI; pin Draft-07
                        // so the validator stays strictly offline and deterministic.
                        obj.put("$schema", "http://json-schema.org/draft-07/schema#");
                    }
                    return Optional.of(registry.getSchema(node));
                }
            } catch (IOException e) {
                throw new IllegalStateException("Failed reading schema " + path, e);
            }
        });
    }

    static String schemaFileName(String apiVersion, String kind) {
        String lowerKind = kind.toLowerCase(Locale.ROOT);
        int slash = apiVersion.indexOf('/');
        if (slash < 0) {
            return lowerKind + "-" + apiVersion.toLowerCase(Locale.ROOT) + ".json.gz";
        }
        String group = apiVersion.substring(0, slash);
        String version = apiVersion.substring(slash + 1);
        int dot = group.indexOf('.');
        String shortGroup = dot >= 0 ? group.substring(0, dot) : group;
        return lowerKind + "-" + shortGroup.toLowerCase(Locale.ROOT) + "-" + version.toLowerCase(Locale.ROOT) + ".json.gz";
    }

    // SnakeYAML returns Date objects for unquoted ISO timestamps and allows non-String map keys;
    // convert both before passing the tree to Jackson for JSON Schema validation.
    private static Object normalize(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (var entry : map.entrySet()) {
                out.put(String.valueOf(entry.getKey()), normalize(entry.getValue()));
            }
            return out;
        }
        if (value instanceof List<?> list) {
            List<Object> out = new ArrayList<>(list.size());
            for (Object item : list) {
                out.add(normalize(item));
            }
            return out;
        }
        if (value instanceof Date date) {
            return Instant.ofEpochMilli(date.getTime()).toString();
        }
        return value;
    }
}
