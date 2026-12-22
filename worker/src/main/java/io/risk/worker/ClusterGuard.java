package io.risk.worker;

import java.time.Duration;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Verifies before every simulation that the configured kubeconfig points to an explicitly
 * marked disposable cluster running a NetworkPolicy-enforcing CNI (Calico or Cilium).
 */
@Component
public class ClusterGuard {
    public record Result(boolean ok, boolean notEvaluated, String reason) {}

    private final KubectlClient kubectl;
    private final SimulationConfig config;

    public ClusterGuard(KubectlClient kubectl, SimulationConfig config) {
        this.kubectl = kubectl;
        this.config = config;
    }

    public Result verifyDisposableCluster(Duration timeout) {
        var ctxRes = kubectl.run(timeout, List.of("config", "current-context"));
        if (!ctxRes.ok()) {
            return new Result(
                false, true, "Not evaluated: could not read kubeconfig context (" + ctxRes.stderr() + ").");
        }

        String context = ctxRes.stdout().trim();
        if (!isAllowedContext(context, config.allowedContextPrefix())) {
            return new Result(
                false,
                false,
                "Refusing to run against non-disposable context '" + context
                    + "' (must start with '" + config.allowedContextPrefix() + "').");
        }

        var markerRes = kubectl.run(timeout, List.of(
            "get", "configmap", "k8s-risk-disposable", "-n", "kube-system",
            "-o", "jsonpath={.data.disposable}"));
        if (!markerRes.ok() || !"true".equalsIgnoreCase(markerRes.stdout().trim())) {
            return new Result(
                false,
                false,
                "Refusing to run: missing kube-system/k8s-risk-disposable marker with disposable=true.");
        }

        var cniRes = kubectl.run(timeout, List.of(
            "get", "pods", "-n", "kube-system",
            "-o", "jsonpath={range .items[*]}{.metadata.name}:{.status.phase}:"
                + "{range .status.conditions[?(@.type=='Ready')]}{.status}{end}{\"\\n\"}{end}"));
        if (!cniRes.ok()) {
            return new Result(false, true, "Not evaluated: could not verify NetworkPolicy CNI pods.");
        }
        if (!hasReadyEnforcingCni(cniRes.stdout())) {
            return new Result(false, true, "Not evaluated: no ready Calico or Cilium pod found in kube-system.");
        }

        return new Result(true, false, "Verified disposable cluster '" + context + "' with enforcing CNI.");
    }

    static boolean isAllowedContext(String context, String prefix) {
        return context != null && !context.isBlank() && context.startsWith(prefix);
    }

    static boolean hasReadyEnforcingCni(String podSummaryLines) {
        if (podSummaryLines == null) {
            return false;
        }
        for (String line : podSummaryLines.split("\\R")) {
            String trimmed = line.trim();
            boolean isEnforcingCni = trimmed.startsWith("calico-node") || trimmed.startsWith("cilium-");
            if (isEnforcingCni && trimmed.contains(":Running:True")) {
                return true;
            }
        }
        return false;
    }
}
