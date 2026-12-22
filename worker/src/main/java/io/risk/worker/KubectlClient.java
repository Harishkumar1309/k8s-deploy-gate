package io.risk.worker;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.springframework.stereotype.Component;

/**
 * Runs {@code kubectl} against the worker's dedicated, read-only kubeconfig inside a
 * stripped process environment with bounded stdout/stderr buffers and hard timeouts.
 */
@Component
public class KubectlClient {
    public record CmdResult(int exitCode, String stdout, String stderr, boolean timedOut) {
        public boolean ok() {
            return !timedOut && exitCode == 0;
        }
    }

    private static final int MAX_STDOUT_BYTES = 128_000;
    private static final int MAX_STDERR_BYTES = 16_384;

    private final SimulationConfig config;

    public KubectlClient(SimulationConfig config) {
        this.config = config;
    }

    public CmdResult run(Duration timeout, List<String> args) {
        return runWithStdin(timeout, args, null);
    }

    public CmdResult runWithStdin(Duration timeout, List<String> args, String stdin) {
        if (config.kubeconfig().isBlank() || !Files.isReadable(Path.of(config.kubeconfig()))) {
            return new CmdResult(-1, "", "SIM_KUBECONFIG is missing or unreadable.", false);
        }

        List<String> command = new ArrayList<>(args.size() + 1);
        command.add("kubectl");
        command.addAll(args);

        ProcessBuilder pb = new ProcessBuilder(command);
        // Strip inherited env vars so kubectl cannot inherit DB, cloud, proxy, or ambient credentials.
        Map<String, String> env = pb.environment();
        env.clear();
        env.put("PATH", "/usr/local/bin:/usr/bin:/bin");
        env.put("HOME", "/tmp");
        env.put("KUBECONFIG", config.kubeconfig());

        try {
            Process proc = pb.start();
            writeStdin(proc, stdin);

            ByteArrayOutputStream stdoutBuf = new ByteArrayOutputStream();
            ByteArrayOutputStream stderrBuf = new ByteArrayOutputStream();
            Thread outReader = Thread.ofVirtual().start(() -> copyBounded(proc.getInputStream(), stdoutBuf, MAX_STDOUT_BYTES));
            Thread errReader = Thread.ofVirtual().start(() -> copyBounded(proc.getErrorStream(), stderrBuf, MAX_STDERR_BYTES));

            boolean finished = proc.waitFor(Math.max(1, timeout.toMillis()), TimeUnit.MILLISECONDS);
            if (!finished) {
                proc.destroyForcibly();
                outReader.join(1_000);
                errReader.join(1_000);
                return new CmdResult(-1, stdoutBuf.toString(StandardCharsets.UTF_8), "kubectl timed out", true);
            }
            outReader.join(2_000);
            errReader.join(2_000);

            return new CmdResult(
                proc.exitValue(),
                stdoutBuf.toString(StandardCharsets.UTF_8),
                EventSanitizer.sanitize(stderrBuf.toString(StandardCharsets.UTF_8)),
                false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new CmdResult(-1, "", "kubectl interrupted", false);
        } catch (IOException e) {
            return new CmdResult(
                -1, "", "kubectl execution failed: " + EventSanitizer.sanitize(e.getMessage()), false);
        }
    }

    private static void writeStdin(Process proc, String stdin) throws IOException {
        if (stdin == null) {
            proc.getOutputStream().close();
            return;
        }
        try (var os = proc.getOutputStream()) {
            os.write(stdin.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // Child process may exit early before reading all stdin; exitCode/stderr captures the cause.
        }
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
            // Stream closed when kubectl exits or is forcibly terminated.
        }
    }
}
