package io.risk;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Renders Helm charts and Kustomize overlays inside an ephemeral temporary directory with a
 * stripped environment (no credentials, proxies, or kubeconfig) and strict file/remote-ref
 * checks. In Docker Compose the API container also runs on an {@code internal: true} network
 * with no external egress.
 */
@Component
public class ManifestRenderer {
    public record SourceFile(String path, String content) {}

    public record RenderRequest(
        String name,
        String mode,
        List<SourceFile> files,
        String valuesYaml,
        String releaseName,
        String namespace,
        String k8sVersion,
        String team) {}

    private record SandboxDirs(
        Path root,
        Path input,
        Path home,
        Path cache,
        Path config,
        Path data,
        Path emptyRepos) {}

    private static final int MAX_FILES = 100;
    private static final int MAX_TOTAL_BYTES = 1_000_000;
    private static final int MAX_OUTPUT_BYTES = 500_000;
    private static final int MAX_STDERR_BYTES = 8_192;
    private static final int MAX_METADATA_YAML_CODE_POINTS = 200_000;
    private static final long TIMEOUT_SECONDS = 15;

    private static final Pattern DNS_LABEL = Pattern.compile("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$");
    private static final Pattern REMOTE_REF = Pattern.compile("(?i)^(https?://|oci://|ssh://|git::|file://|github\\.com/)");
    private static final List<String> KUSTOMIZE_REF_KEYS =
        List.of("resources", "bases", "components", "crds", "configurations");

    /**
     * Validates the uploaded bundle, writes it to a fresh sandbox directory, invokes
     * {@code helm template} or {@code kustomize build}, and removes the sandbox on exit.
     */
    public String render(RenderRequest req) {
        String mode = validateRequest(req);
        String release = defaultIfBlank(req.releaseName(), "release");
        String namespace = defaultIfBlank(req.namespace(), "default");
        if (!DNS_LABEL.matcher(release).matches() || !DNS_LABEL.matcher(namespace).matches()) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST, "releaseName and namespace must be valid DNS labels.");
        }

        String k8sVersion = K8sApiLifecycle.normalizeVersion(req.k8sVersion());
        Path sandboxRoot = null;
        try {
            SandboxDirs dirs = createSandboxDirectories();
            sandboxRoot = dirs.root();
            writeInputFiles(dirs.input(), req.files());

            List<String> command = buildCommand(mode, req, dirs, release, namespace, k8sVersion);
            return executeSandboxed(mode, command, dirs);
        } catch (ResponseStatusException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Render interrupted.");
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Render sandbox setup failed.");
        } finally {
            deleteQuietly(sandboxRoot);
        }
    }

    private static String validateRequest(RenderRequest req) {
        if (req.mode() == null || req.files() == null || req.files().isEmpty()) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST, "Provide mode ('helm' or 'kustomize') and at least one file.");
        }
        String mode = req.mode().trim().toLowerCase(Locale.ROOT);
        if (!mode.equals("helm") && !mode.equals("kustomize")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported render mode: " + mode);
        }
        if (req.files().size() > MAX_FILES) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Too many files (max " + MAX_FILES + ").");
        }

        int totalBytes = 0;
        for (SourceFile file : req.files()) {
            validateRelativePath(file.path());
            if (file.content() == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "File content missing for " + file.path());
            }
            totalBytes += file.content().getBytes(StandardCharsets.UTF_8).length;
        }
        if (req.valuesYaml() != null) {
            totalBytes += req.valuesYaml().getBytes(StandardCharsets.UTF_8).length;
        }
        if (totalBytes > MAX_TOTAL_BYTES) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST, "Total upload exceeds " + MAX_TOTAL_BYTES + " bytes.");
        }
        return mode;
    }

    private static SandboxDirs createSandboxDirectories() throws IOException {
        Path root = Files.createTempDirectory("k8s-risk-render-");
        Path input = Files.createDirectory(root.resolve("input"));
        Path home = Files.createDirectory(root.resolve("home"));
        Path cache = Files.createDirectory(root.resolve("cache"));
        Path config = Files.createDirectory(root.resolve("config"));
        Path data = Files.createDirectory(root.resolve("data"));
        Path emptyRepos = Files.createFile(config.resolve("repositories.yaml"));
        return new SandboxDirs(root, input, home, cache, config, data, emptyRepos);
    }

    private static void writeInputFiles(Path inputDir, List<SourceFile> files) throws IOException {
        for (SourceFile file : files) {
            Path target = inputDir.resolve(file.path()).normalize();
            if (!target.startsWith(inputDir)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid file path: " + file.path());
            }
            Files.createDirectories(target.getParent());
            Files.writeString(target, file.content(), StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
        }
    }

    private static List<String> buildCommand(
            String mode,
            RenderRequest req,
            SandboxDirs dirs,
            String release,
            String namespace,
            String k8sVersion) throws IOException {
        if (mode.equals("helm")) {
            rejectRemoteHelmDependencies(req.files());
            List<String> cmd = new ArrayList<>(List.of(
                "helm", "template", release, dirs.input().toString(),
                "--namespace", namespace,
                "--kube-version", k8sVersion + ".0",
                "--repository-config", dirs.emptyRepos().toString(),
                "--repository-cache", dirs.cache().toString(),
                "--skip-tests"));
            if (req.valuesYaml() != null && !req.valuesYaml().isBlank()) {
                Path valuesFile = dirs.root().resolve("values.yaml");
                Files.writeString(valuesFile, req.valuesYaml(), StandardCharsets.UTF_8);
                cmd.add("--values");
                cmd.add(valuesFile.toString());
            }
            return cmd;
        }

        rejectRemoteKustomizeReferences(req.files());
        return List.of(
            "kustomize", "build",
            "--load-restrictor", "LoadRestrictionsRootOnly",
            dirs.input().toString());
    }

    private static String executeSandboxed(String mode, List<String> cmd, SandboxDirs dirs)
            throws InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(dirs.root().toFile());

        // Clear all inherited env vars so chart templates cannot read DB, OIDC, or cloud secrets.
        Map<String, String> env = pb.environment();
        env.clear();
        env.put("PATH", "/usr/local/bin:/usr/bin:/bin");
        env.put("HOME", dirs.home().toString());
        env.put("XDG_CACHE_HOME", dirs.cache().toString());
        env.put("XDG_CONFIG_HOME", dirs.config().toString());
        env.put("XDG_DATA_HOME", dirs.data().toString());
        env.put("HELM_CACHE_HOME", dirs.cache().toString());
        env.put("HELM_CONFIG_HOME", dirs.config().toString());
        env.put("HELM_DATA_HOME", dirs.data().toString());
        env.put("KUBECONFIG", "/dev/null");

        Process proc;
        try {
            proc = pb.start();
        } catch (IOException e) {
            throw new ResponseStatusException(
                HttpStatus.SERVICE_UNAVAILABLE,
                "Not evaluated: '" + mode + "' binary is not available in this environment.");
        }

        ByteArrayOutputStream stdoutBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream stderrBuf = new ByteArrayOutputStream();
        Thread outReader = Thread.ofVirtual().start(() -> copyBounded(proc.getInputStream(), stdoutBuf, MAX_OUTPUT_BYTES));
        Thread errReader = Thread.ofVirtual().start(() -> copyBounded(proc.getErrorStream(), stderrBuf, MAX_STDERR_BYTES));

        boolean finished = proc.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            throw new ResponseStatusException(
                HttpStatus.REQUEST_TIMEOUT, mode + " render timed out after " + TIMEOUT_SECONDS + "s.");
        }
        outReader.join(2_000);
        errReader.join(2_000);

        if (proc.exitValue() != 0) {
            String err = AuditService.sanitize(stderrBuf.toString(StandardCharsets.UTF_8).trim());
            if (err.length() > 300) {
                err = err.substring(0, 300);
            }
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                mode + " render failed: " + (err.isBlank() ? "exit code " + proc.exitValue() : err));
        }
        if (stdoutBuf.size() >= MAX_OUTPUT_BYTES) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST, "Rendered manifest exceeds " + MAX_OUTPUT_BYTES + " bytes.");
        }
        String rendered = stdoutBuf.toString(StandardCharsets.UTF_8);
        if (rendered.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, mode + " rendered empty output.");
        }
        return rendered;
    }

    static void validateRelativePath(String path) {
        if (path == null || path.isBlank() || path.contains("\0") || path.contains("\\")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid file path.");
        }
        if (path.startsWith("/") || path.matches("^[A-Za-z]:.*")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Absolute paths are not allowed: " + path);
        }
        for (String segment : path.split("/")) {
            if (segment.equals("..")) {
                throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "Parent traversal ('..') is not allowed: " + path);
            }
        }
    }

    static void rejectRemoteHelmDependencies(List<SourceFile> files) {
        for (SourceFile file : files) {
            String baseName = fileNameOf(file.path());
            if (!baseName.equals("Chart.yaml") && !baseName.equals("Chart.yml")) {
                continue;
            }
            Map<?, ?> chart = parseYamlMap(file.content());
            if (chart == null || !(chart.get("dependencies") instanceof List<?> deps)) {
                continue;
            }
            for (Object dep : deps) {
                if (dep instanceof Map<?, ?> depMap && depMap.get("repository") != null) {
                    String repo = String.valueOf(depMap.get("repository")).trim();
                    if (!repo.isEmpty() && REMOTE_REF.matcher(repo).find()) {
                        throw new ResponseStatusException(
                            HttpStatus.BAD_REQUEST,
                            "Remote or external Helm repository references are blocked in sandbox mode.");
                    }
                }
            }
        }
    }

    static void rejectRemoteKustomizeReferences(List<SourceFile> files) {
        for (SourceFile file : files) {
            String baseName = fileNameOf(file.path());
            if (!baseName.equals("kustomization.yaml")
                    && !baseName.equals("kustomization.yml")
                    && !baseName.equals("Kustomization")) {
                continue;
            }
            Map<?, ?> kustomization = parseYamlMap(file.content());
            if (kustomization == null) {
                continue;
            }
            if (kustomization.containsKey("helmCharts") || kustomization.containsKey("helmGlobals")) {
                throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "Kustomize Helm inflation is disabled in sandbox mode.");
            }
            for (String key : KUSTOMIZE_REF_KEYS) {
                if (!(kustomization.get(key) instanceof List<?> items)) {
                    continue;
                }
                for (Object item : items) {
                    String ref = String.valueOf(item).trim();
                    if (REMOTE_REF.matcher(ref).find() || ref.contains("?ref=")) {
                        throw new ResponseStatusException(
                            HttpStatus.BAD_REQUEST, "Remote Kustomize reference blocked in sandbox mode.");
                    }
                }
            }
        }
    }

    private static Map<?, ?> parseYamlMap(String content) {
        LoaderOptions opts = new LoaderOptions();
        opts.setAllowDuplicateKeys(false);
        opts.setCodePointLimit(MAX_METADATA_YAML_CODE_POINTS);
        Object parsed = new Yaml(new SafeConstructor(opts)).load(content);
        return parsed instanceof Map<?, ?> map ? map : null;
    }

    private static String fileNameOf(String path) {
        int slash = path.lastIndexOf('/');
        return slash >= 0 ? path.substring(slash + 1) : path;
    }

    private static String defaultIfBlank(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value.trim();
    }

    private static void copyBounded(InputStream in, ByteArrayOutputStream out, int maxBytes) {
        try {
            byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) != -1) {
                int remaining = maxBytes - out.size();
                if (remaining <= 0) {
                    continue;
                }
                out.write(buffer, 0, Math.min(read, remaining));
            }
        } catch (IOException ignored) {
            // Stream closed when the child process terminates or is forcibly destroyed.
        }
    }

    private static void deleteQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (var walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                    // Best-effort temp cleanup.
                }
            });
        } catch (IOException ignored) {
            // Best-effort temp cleanup.
        }
    }
}
