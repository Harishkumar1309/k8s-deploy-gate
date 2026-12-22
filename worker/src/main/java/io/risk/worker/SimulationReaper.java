package io.risk.worker;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Reclaims stuck {@code RUNNING} simulations, expired payload rows, and orphaned
 * {@code sim-*} namespaces left behind if the worker crashes mid-execution.
 */
@Component
public class SimulationReaper {
    private static final String WORKER_LABEL_SELECTOR = "k8s-risk.io/managed-by=k8s-risk-worker";

    private final JdbcClient db;
    private final KubectlClient kubectl;
    private final ClusterGuard guard;
    private final SimulationConfig config;

    public SimulationReaper(
            JdbcClient db,
            KubectlClient kubectl,
            ClusterGuard guard,
            SimulationConfig config) {
        this.db = db;
        this.kubectl = kubectl;
        this.guard = guard;
        this.config = config;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onStartup() {
        reap();
    }

    @Scheduled(fixedDelayString = "${sim.reaper-interval-ms:30000}")
    public void reap() {
        reapDatabase();
        reapNamespaces();
    }

    private void reapDatabase() {
        var stuck = db.sql("""
            select id, team, namespace_name
            from simulation
            where status = 'RUNNING'
              and deadline_at is not null
              and deadline_at < now() - interval '60 seconds'
            """).query().listOfRows();

        for (var row : stuck) {
            UUID id = UUID.fromString(String.valueOf(row.get("id")));
            String team = String.valueOf(row.get("team"));
            String namespace = row.get("namespace_name") != null ? String.valueOf(row.get("namespace_name")) : null;

            // Guard against racing between onStartup() and the periodic @Scheduled sweep so
            // exactly one SIMULATION_TIMED_OUT audit entry is recorded per crashed run.
            int updated = db.sql("""
                update simulation
                set status = 'TIMED_OUT',
                    summary = 'Reaped after worker deadline expired.',
                    finished_at = now()
                where id = ? and status = 'RUNNING'
                """).params(id).update();
            if (updated == 0) {
                continue;
            }

            db.sql("delete from simulation_payload where simulation_id = ?").params(id).update();
            db.sql("""
                insert into audit_log(actor, team, action, target_type, target_id, detail)
                values ('worker-reaper', ?, 'SIMULATION_TIMED_OUT', 'simulation', ?, ?)
                """)
                .params(team, id.toString(), EventSanitizer.sanitize("Reaped stuck simulation; ns=" + namespace))
                .update();

            if (namespace != null && namespace.startsWith("sim-")) {
                deleteNamespaceAsync(namespace);
                deleteNamespaceAsync(namespace.replaceFirst("^sim-", "sim-probe-"));
            }
        }

        // Purge expired payloads even if the parent simulation already transitioned to a terminal state.
        db.sql("delete from simulation_payload where expires_at < now()").update();
    }

    private void reapNamespaces() {
        if (!guard.verifyDisposableCluster(Duration.ofSeconds(10)).ok()) {
            return;
        }
        var res = kubectl.run(Duration.ofSeconds(15), List.of(
            "get", "namespaces", "-l", WORKER_LABEL_SELECTOR,
            "-o", "jsonpath={range .items[*]}{.metadata.name}|"
                + "{.metadata.annotations.k8s-risk\\.io/expires-at}|{.metadata.creationTimestamp}{\"\\n\"}{end}"));
        if (!res.ok() || res.stdout().isBlank()) {
            return;
        }

        Instant now = Instant.now();
        long fallbackSeconds = config.totalTimeout().toSeconds() + config.cleanupTimeout().toSeconds() + 60;
        for (String line : res.stdout().split("\\R")) {
            if (line.isBlank()) {
                continue;
            }
            String[] parts = line.split("\\|", -1);
            String namespace = parts[0].trim();
            if (!namespace.startsWith("sim-")) {
                continue;
            }
            String expiresRaw = parts.length > 1 ? parts[1].trim() : "";
            String createdRaw = parts.length > 2 ? parts[2].trim() : "";
            if (isExpired(expiresRaw, createdRaw, now, fallbackSeconds)) {
                deleteNamespaceAsync(namespace);
            }
        }
    }

    private void deleteNamespaceAsync(String namespace) {
        kubectl.run(config.cleanupTimeout(),
            List.of("delete", "namespace", namespace, "--ignore-not-found=true", "--wait=false"));
    }

    static boolean isExpired(
            String expiresAtIso, String createdAtIso, Instant now, long fallbackMaxAgeSeconds) {
        if (expiresAtIso != null && !expiresAtIso.isBlank()) {
            try {
                return Instant.parse(expiresAtIso).isBefore(now);
            } catch (RuntimeException ignored) {
                // Fall back to creationTimestamp when the annotation is missing or malformed.
            }
        }
        if (createdAtIso != null && !createdAtIso.isBlank()) {
            try {
                return Instant.parse(createdAtIso).plusSeconds(fallbackMaxAgeSeconds).isBefore(now);
            } catch (RuntimeException ignored) {
                return false;
            }
        }
        return false;
    }
}
