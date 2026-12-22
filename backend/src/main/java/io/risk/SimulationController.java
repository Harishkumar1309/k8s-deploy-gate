package io.risk;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Queues disposable-cluster rollout simulations after strict policy validation and secret
 * redaction. The API itself holds no cluster credentials; sanitized manifests are passed to
 * the isolated simulation worker via the ephemeral {@code simulation_payload} table.
 */
@RestController
@RequestMapping("/api/simulations")
public class SimulationController {
    public record CreateRequest(
        String name,
        String team,
        String k8sVersion,
        String baselineYaml,
        String candidateYaml) {}

    private static final int SIMULATION_QUERY_LIMIT = 50;
    private static final long PAYLOAD_TTL_GRACE_SECONDS = 120;

    private final JdbcClient db;
    private final UserContext userContext;
    private final AuditService audit;
    private final Set<String> allowedRegistries;
    private final Duration totalTimeout;
    private final Duration cleanupTimeout;

    SimulationController(
            JdbcClient db,
            UserContext userContext,
            AuditService audit,
            @Value("${app.simulation.allowed-registries:}") String registriesCsv,
            @Value("${app.simulation.total-timeout-seconds:180}") long totalTimeoutSeconds,
            @Value("${app.simulation.cleanup-timeout-seconds:30}") long cleanupTimeoutSeconds) {
        this.db = db;
        this.userContext = userContext;
        this.audit = audit;
        this.allowedRegistries = SimulationPolicy.parseRegistries(registriesCsv);
        this.totalTimeout = Duration.ofSeconds(totalTimeoutSeconds);
        this.cleanupTimeout = Duration.ofSeconds(cleanupTimeoutSeconds);
    }

    @PostMapping
    @ResponseStatus(HttpStatus.ACCEPTED)
    @Transactional
    public Map<String, Object> enqueue(@RequestBody CreateRequest req) throws NoSuchAlgorithmException {
        String team = userContext.resolveAndAuthorizeTeam(req.team(), "simulation:create");
        UserContext.Principal user = userContext.current();
        String k8sVersion = K8sApiLifecycle.normalizeVersion(req.k8sVersion());
        String name = (req.name() == null || req.name().isBlank()) ? "simulation" : req.name().trim();

        SimulationPolicy.Result baseResult =
            SimulationPolicy.validateAndSanitize(req.baselineYaml(), allowedRegistries);
        SimulationPolicy.Result candResult =
            SimulationPolicy.validateAndSanitize(req.candidateYaml(), allowedRegistries);

        List<String> rejections = combinePrefixed(baseResult.rejections(), candResult.rejections());
        UUID id = UUID.randomUUID();
        String baseHash = sha256(req.baselineYaml() == null ? "" : req.baselineYaml());
        String candHash = sha256(req.candidateYaml() == null ? "" : req.candidateYaml());

        if (!rejections.isEmpty()) {
            return recordRejection(id, team, user.actor(), name, k8sVersion, baseHash, candHash, rejections);
        }
        return recordQueued(id, team, user.actor(), name, k8sVersion, baseHash, candHash, baseResult, candResult);
    }

    @GetMapping
    public List<Map<String, Object>> list() {
        UserContext.Principal user = userContext.current();
        if (user.admin()) {
            return db.sql("""
                select id, team, created_by, name, k8s_version, status,
                       namespace_name, summary, started_at, finished_at, created_at
                from simulation
                order by created_at desc
                limit ?
                """)
                .params(SIMULATION_QUERY_LIMIT)
                .query()
                .listOfRows();
        }
        if (user.teams().isEmpty()) {
            return List.of();
        }

        List<String> teams = new ArrayList<>(user.teams());
        String placeholders = String.join(",", Collections.nCopies(teams.size(), "?"));
        List<Object> params = new ArrayList<>(teams);
        params.add(SIMULATION_QUERY_LIMIT);

        return db.sql("""
            select id, team, created_by, name, k8s_version, status,
                   namespace_name, summary, started_at, finished_at, created_at
            from simulation
            where team in (""" + placeholders + """
            )
            order by created_at desc
            limit ?
            """)
            .params(params)
            .query()
            .listOfRows();
    }

    @GetMapping("/{id}")
    public Map<String, Object> detail(@PathVariable UUID id) {
        UserContext.Principal user = userContext.current();
        List<Map<String, Object>> rows = db.sql("""
            select id, team, created_by, name, k8s_version, status,
                   baseline_sha256, candidate_sha256, namespace_name,
                   summary, events_json, started_at, finished_at, created_at
            from simulation
            where id = ?
            """).params(id).query().listOfRows();
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Simulation not found.");
        }
        Map<String, Object> row = rows.getFirst();
        userContext.requireTeamAccess(user, String.valueOf(row.get("team")), "simulation:read");
        return row;
    }

    private Map<String, Object> recordRejection(
            UUID id,
            String team,
            String actor,
            String name,
            String k8sVersion,
            String baseHash,
            String candHash,
            List<String> rejections) {
        String summary = AuditService.sanitize(String.join(" | ", rejections));
        db.sql("""
            insert into simulation(
                id, team, created_by, name, k8s_version, status,
                baseline_sha256, candidate_sha256, summary, finished_at)
            values (?, ?, ?, ?, ?, 'REJECTED', ?, ?, ?, now())
            """)
            .params(id, team, actor, name, k8sVersion, baseHash, candHash, summary)
            .update();

        audit.record(
            actor,
            team,
            "SIMULATION_REJECTED",
            "simulation",
            id.toString(),
            "reasons=" + rejections.size() + " base=" + baseHash.substring(0, 12) + " cand=" + candHash.substring(0, 12));

        return Map.of(
            "id", id,
            "team", team,
            "status", "REJECTED",
            "summary", summary,
            "rejections", rejections);
    }

    private Map<String, Object> recordQueued(
            UUID id,
            String team,
            String actor,
            String name,
            String k8sVersion,
            String baseHash,
            String candHash,
            SimulationPolicy.Result baseResult,
            SimulationPolicy.Result candResult) {
        String namespaceName = "sim-" + id.toString().substring(0, 12);
        Instant expiresAt = Instant.now()
            .plus(totalTimeout)
            .plus(cleanupTimeout)
            .plusSeconds(PAYLOAD_TTL_GRACE_SECONDS);

        List<String> redactions = combinePrefixed(baseResult.redactions(), candResult.redactions());
        String summary = redactions.isEmpty()
            ? "Queued for disposable cluster simulation."
            : AuditService.sanitize("Queued. Redactions: " + String.join("; ", redactions));

        db.sql("""
            insert into simulation(
                id, team, created_by, name, k8s_version, status,
                baseline_sha256, candidate_sha256, summary, namespace_name)
            values (?, ?, ?, ?, ?, 'QUEUED', ?, ?, ?, ?)
            """)
            .params(id, team, actor, name, k8sVersion, baseHash, candHash, summary, namespaceName)
            .update();

        db.sql("""
            insert into simulation_payload(simulation_id, baseline_yaml, candidate_yaml, expires_at)
            values (?, ?, ?, ?)
            """)
            .params(id, baseResult.sanitizedYaml(), candResult.sanitizedYaml(), Timestamp.from(expiresAt))
            .update();

        audit.record(
            actor,
            team,
            "SIMULATION_QUEUED",
            "simulation",
            id.toString(),
            "k8s=" + k8sVersion + " ns=" + namespaceName + " redactions=" + redactions.size());

        return Map.of(
            "id", id,
            "team", team,
            "namespace", namespaceName,
            "status", "QUEUED",
            "redactions", redactions,
            "summary", summary);
    }

    private static List<String> combinePrefixed(List<String> baselineItems, List<String> candidateItems) {
        List<String> combined = new ArrayList<>(baselineItems.size() + candidateItems.size());
        for (String item : baselineItems) {
            combined.add("[baseline] " + item);
        }
        for (String item : candidateItems) {
            combined.add("[candidate] " + item);
        }
        return combined;
    }

    private static String sha256(String content) throws NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(content.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }
}
