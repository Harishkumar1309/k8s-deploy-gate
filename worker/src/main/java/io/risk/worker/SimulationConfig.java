package io.risk.worker;

import java.time.Duration;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Validated configuration for the simulation worker, enforcing that step timeout budgets
 * fit inside the overall simulation deadline and leaving a separate budget for cleanup.
 */
@Component
public class SimulationConfig {
    private final String kubeconfig;
    private final String allowedContextPrefix;
    private final Set<String> allowedRegistries;
    private final String probeImage;
    private final Duration stabilityWindow;
    private final Duration totalTimeout;
    private final Duration preflightTimeout;
    private final Duration baselineTimeout;
    private final Duration candidateTimeout;
    private final Duration rollbackTimeout;
    private final Duration cleanupTimeout;

    public SimulationConfig(
            @Value("${sim.kubeconfig:}") String kubeconfig,
            @Value("${sim.allowed-context-prefix:kind-}") String allowedContextPrefix,
            @Value("${sim.allowed-registries:docker.io,registry.k8s.io,ghcr.io,public.ecr.aws,gcr.io}") String allowedRegistriesCsv,
            @Value("${sim.probe-image:docker.io/library/busybox:1.36.1}") String probeImage,
            @Value("${sim.stability-seconds:15}") long stabilitySeconds,
            @Value("${sim.timeout.total-seconds:210}") long totalSeconds,
            @Value("${sim.timeout.preflight-seconds:40}") long preflightSeconds,
            @Value("${sim.timeout.baseline-seconds:45}") long baselineSeconds,
            @Value("${sim.timeout.candidate-seconds:60}") long candidateSeconds,
            @Value("${sim.timeout.rollback-seconds:45}") long rollbackSeconds,
            @Value("${sim.timeout.cleanup-seconds:30}") long cleanupSeconds) {
        validateBudgets(totalSeconds, preflightSeconds, baselineSeconds, candidateSeconds, rollbackSeconds, cleanupSeconds);
        if (stabilitySeconds < 0 || stabilitySeconds >= candidateSeconds) {
            throw new IllegalStateException("sim.stability-seconds must be >= 0 and less than candidate timeout.");
        }
        this.kubeconfig = kubeconfig == null ? "" : kubeconfig.trim();
        this.allowedContextPrefix = (allowedContextPrefix == null || allowedContextPrefix.isBlank())
            ? "kind-"
            : allowedContextPrefix.trim();
        this.allowedRegistries = WorkerPolicy.parseRegistries(allowedRegistriesCsv);
        this.probeImage = probeImage;
        this.stabilityWindow = Duration.ofSeconds(stabilitySeconds);
        this.totalTimeout = Duration.ofSeconds(totalSeconds);
        this.preflightTimeout = Duration.ofSeconds(preflightSeconds);
        this.baselineTimeout = Duration.ofSeconds(baselineSeconds);
        this.candidateTimeout = Duration.ofSeconds(candidateSeconds);
        this.rollbackTimeout = Duration.ofSeconds(rollbackSeconds);
        this.cleanupTimeout = Duration.ofSeconds(cleanupSeconds);
    }

    /**
     * Verifies every timeout is positive and that preflight + baseline + candidate + rollback
     * do not exceed the overall simulation deadline. Cleanup runs under its own budget.
     */
    public static void validateBudgets(
            long total, long preflight, long baseline, long candidate, long rollback, long cleanup) {
        if (preflight <= 0 || baseline <= 0 || candidate <= 0 || rollback <= 0 || cleanup <= 0 || total <= 0) {
            throw new IllegalStateException("All simulation timeouts must be positive seconds.");
        }
        long stepSum = preflight + baseline + candidate + rollback;
        if (stepSum > total) {
            throw new IllegalStateException(
                "Sum of step timeouts (" + stepSum + "s) exceeds total timeout (" + total + "s).");
        }
    }

    public String kubeconfig() { return kubeconfig; }
    public String allowedContextPrefix() { return allowedContextPrefix; }
    public Set<String> allowedRegistries() { return allowedRegistries; }
    public String probeImage() { return probeImage; }
    public Duration stabilityWindow() { return stabilityWindow; }
    public Duration totalTimeout() { return totalTimeout; }
    public Duration preflightTimeout() { return preflightTimeout; }
    public Duration baselineTimeout() { return baselineTimeout; }
    public Duration candidateTimeout() { return candidateTimeout; }
    public Duration rollbackTimeout() { return rollbackTimeout; }
    public Duration cleanupTimeout() { return cleanupTimeout; }
}
