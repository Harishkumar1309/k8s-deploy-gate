package io.risk.worker;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.ObjectMapper;

/**
 * Polls the PostgreSQL simulation queue using {@code FOR UPDATE SKIP LOCKED}, runs each
 * claimed simulation via {@link SimulationRunner}, purges the ephemeral payload immediately,
 * and writes the final status and audit log entry.
 */
@Component
public class SimulationPoller {
    private record Claimed(UUID id, String team, String namespace, String baselineYaml, String candidateYaml) {}

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final JdbcClient db;
    private final TransactionTemplate tx;
    private final SimulationRunner runner;
    private final SimulationConfig config;

    public SimulationPoller(
            JdbcClient db,
            TransactionTemplate tx,
            SimulationRunner runner,
            SimulationConfig config) {
        this.db = db;
        this.tx = tx;
        this.runner = runner;
        this.config = config;
    }

    @Scheduled(fixedDelayString = "${sim.poll-interval-ms:3000}")
    public void pollOnce() {
        Claimed claimed = tx.execute(status -> claimNext());
        if (claimed == null) {
            return;
        }

        SimulationRunner.SimulationOutcome outcome;
        try {
            outcome = runner.run(claimed.id(), claimed.namespace(), claimed.baselineYaml(), claimed.candidateYaml());
        } catch (RuntimeException e) {
            outcome = new SimulationRunner.SimulationOutcome(
                "FAILED",
                EventSanitizer.sanitize("Worker error: " + e.getMessage()),
                List.of());
        } finally {
            // Always purge submitted YAML manifests as soon as execution completes.
            db.sql("delete from simulation_payload where simulation_id = ?")
                .params(claimed.id())
                .update();
        }

        persistOutcome(claimed, outcome);
    }

    private Claimed claimNext() {
        var rows = db.sql("""
            select s.id, s.team, s.namespace_name, p.baseline_yaml, p.candidate_yaml
            from simulation s
            join simulation_payload p on p.simulation_id = s.id
            where s.status = 'QUEUED'
            order by s.created_at asc
            for update of s skip locked
            limit 1
            """).query().listOfRows();
        if (rows.isEmpty()) {
            return null;
        }

        var row = rows.getFirst();
        UUID id = UUID.fromString(String.valueOf(row.get("id")));
        Instant deadline = Instant.now().plus(config.totalTimeout());
        db.sql("update simulation set status = 'RUNNING', started_at = now(), deadline_at = ? where id = ?")
            .params(Timestamp.from(deadline), id)
            .update();

        return new Claimed(
            id,
            String.valueOf(row.get("team")),
            String.valueOf(row.get("namespace_name")),
            String.valueOf(row.get("baseline_yaml")),
            String.valueOf(row.get("candidate_yaml")));
    }

    private void persistOutcome(Claimed claimed, SimulationRunner.SimulationOutcome outcome) {
        String eventsJson = MAPPER.writeValueAsString(outcome.events());
        String summary = EventSanitizer.sanitize(outcome.summary());

        db.sql("update simulation set status = ?, summary = ?, events_json = ?, finished_at = now() where id = ?")
            .params(outcome.status(), summary, eventsJson, claimed.id())
            .update();

        String auditAction = switch (outcome.status()) {
            case "PASSED" -> "SIMULATION_COMPLETED";
            case "REJECTED" -> "SIMULATION_REJECTED";
            case "TIMED_OUT" -> "SIMULATION_TIMED_OUT";
            case "NOT_EVALUATED" -> "SIMULATION_NOT_EVALUATED";
            default -> "SIMULATION_FAILED";
        };
        db.sql("""
            insert into audit_log(actor, team, action, target_type, target_id, detail)
            values ('simulation-worker', ?, ?, 'simulation', ?, ?)
            """)
            .params(claimed.team(), auditAction, claimed.id().toString(), summary)
            .update();
    }
}
