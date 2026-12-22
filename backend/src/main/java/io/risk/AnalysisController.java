package io.risk;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/**
 * REST endpoints for running manifest risk analyses (raw YAML or sandbox-rendered Helm/Kustomize),
 * querying history, comparing revisions, and exporting reports as JSON or SARIF.
 */
@RestController
@RequestMapping("/api/analyses")
public class AnalysisController {
    public record Request(String name, String yaml, String k8sVersion, String team) {}

    public record Report(
        UUID id,
        String name,
        String team,
        String createdBy,
        String sha256,
        String k8sVersion,
        String verdict,
        int score,
        Instant createdAt,
        List<Validator.Finding> findings,
        List<WaiverService.WaivedFinding> waivedFindings,
        List<Validator.CheckStatus> checks) {}

    public record SeverityChange(
        String rule,
        String resource,
        String beforeSeverity,
        String afterSeverity,
        String message) {}

    public record Comparison(
        UUID baseId,
        UUID targetId,
        String baseVerdict,
        String targetVerdict,
        int baseScore,
        int targetScore,
        int scoreDelta,
        List<Validator.Finding> added,
        List<Validator.Finding> resolved,
        List<SeverityChange> severityChanged,
        int unchangedCount) {}

    private record WaiverPartition(
        List<Validator.Finding> activeFindings,
        List<WaiverService.WaivedFinding> waivedFindings) {}

    private static final int MAX_YAML_CHARS = 500_000;
    private static final int HISTORY_QUERY_LIMIT = 50;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Validator validator;
    private final JdbcClient db;
    private final UserContext userContext;
    private final WaiverService waivers;
    private final AuditService audit;
    private final ManifestRenderer renderer;

    AnalysisController(
            Validator validator,
            JdbcClient db,
            UserContext userContext,
            WaiverService waivers,
            AuditService audit,
            ManifestRenderer renderer) {
        this.validator = validator;
        this.db = db;
        this.userContext = userContext;
        this.waivers = waivers;
        this.audit = audit;
        this.renderer = renderer;
    }

    @GetMapping("/versions")
    public Map<String, Object> versions() {
        return K8sApiLifecycle.metadata();
    }

    @PostMapping
    @Transactional
    public Report analyze(@RequestBody Request request) throws NoSuchAlgorithmException {
        String team = userContext.resolveAndAuthorizeTeam(request.team(), "analysis:create");
        return runAnalysis(request.name(), request.yaml(), request.k8sVersion(), team, "yaml");
    }

    @PostMapping("/render")
    @Transactional
    public Report renderAndAnalyze(@RequestBody ManifestRenderer.RenderRequest request) throws NoSuchAlgorithmException {
        String team = userContext.resolveAndAuthorizeTeam(request.team(), "analysis:render");
        String rendered = renderer.render(request);
        String label = (request.name() == null || request.name().isBlank())
            ? request.mode() + " bundle"
            : request.name();
        return runAnalysis(label, rendered, request.k8sVersion(), team, request.mode());
    }

    @GetMapping
    public List<Map<String, Object>> history(@RequestParam(required = false) String name) {
        UserContext.Principal user = userContext.current();
        List<Object> params = new ArrayList<>();
        StringBuilder sql = new StringBuilder(
            "select id, name, team, created_by, verdict, score, k8s_version, waived_count, created_at "
                + "from analysis where 1 = 1");

        if (!user.admin()) {
            if (user.teams().isEmpty()) {
                return List.of();
            }
            List<String> teams = new ArrayList<>(user.teams());
            sql.append(" and team in (")
                .append(String.join(",", Collections.nCopies(teams.size(), "?")))
                .append(")");
            params.addAll(teams);
        }

        if (name != null && !name.isBlank()) {
            sql.append(" and lower(name) like ?");
            params.add("%" + name.trim().toLowerCase(Locale.ROOT) + "%");
        }
        sql.append(" order by created_at desc limit ?");
        params.add(HISTORY_QUERY_LIMIT);

        return db.sql(sql.toString()).params(params).query().listOfRows();
    }

    @GetMapping("/{id}")
    public Report detail(@PathVariable UUID id) {
        return loadAuthorizedReport(id, "analysis:read");
    }

    @GetMapping("/compare")
    public Comparison compare(@RequestParam UUID base, @RequestParam UUID target) {
        Report baseReport = loadAuthorizedReport(base, "analysis:compare");
        Report targetReport = loadAuthorizedReport(target, "analysis:compare");
        return diffReports(baseReport, targetReport);
    }

    @GetMapping("/{id}/export")
    public ResponseEntity<Object> export(
            @PathVariable UUID id, @RequestParam(defaultValue = "json") String format) {
        Report report = loadAuthorizedReport(id, "analysis:export");
        UserContext.Principal user = userContext.current();
        String normalizedFormat = format.trim().toLowerCase(Locale.ROOT);
        audit.record(user.actor(), report.team(), "ANALYSIS_EXPORTED", "analysis", id.toString(),
            "format=" + normalizedFormat);

        if (normalizedFormat.equals("sarif")) {
            return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"analysis-" + id + ".sarif.json\"")
                .contentType(MediaType.parseMediaType("application/sarif+json"))
                .body(SarifExporter.toSarif(report));
        }
        if (normalizedFormat.equals("json")) {
            return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"analysis-" + id + ".json\"")
                .contentType(MediaType.APPLICATION_JSON)
                .body(report);
        }
        throw new ResponseStatusException(
            HttpStatus.BAD_REQUEST, "Unsupported export format (use 'json' or 'sarif').");
    }

    private Report runAnalysis(String rawName, String yaml, String k8sVersion, String team, String source)
            throws NoSuchAlgorithmException {
        if (yaml == null || yaml.isBlank() || yaml.length() > MAX_YAML_CHARS) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST, "Provide YAML under 500,000 characters.");
        }

        UserContext.Principal user = userContext.current();
        Validator.ValidationResult result = validator.analyze(yaml, k8sVersion);
        WaiverPartition partitioned = applyWaivers(team, result.findings());

        int score = calculateScore(partitioned.activeFindings());
        String verdict = determineVerdict(partitioned.activeFindings());
        UUID id = UUID.randomUUID();
        String name = (rawName == null || rawName.isBlank()) ? "untitled" : rawName.trim();
        Instant createdAt = Instant.now();
        String hash = sha256(yaml);

        persistAnalysis(id, name, hash, verdict, score, result, team, user.actor(), createdAt, partitioned);
        audit.record(
            user.actor(),
            team,
            "ANALYSIS_RUN",
            "analysis",
            id.toString(),
            "source=" + source + " verdict=" + verdict + " score=" + score
                + " k8s=" + result.k8sVersion()
                + " findings=" + partitioned.activeFindings().size()
                + " waived=" + partitioned.waivedFindings().size()
                + " sha256=" + hash.substring(0, 12));

        return new Report(
            id, name, team, user.actor(), hash, result.k8sVersion(), verdict, score,
            createdAt, partitioned.activeFindings(), partitioned.waivedFindings(), result.checks());
    }

    private WaiverPartition applyWaivers(String team, List<Validator.Finding> findings) {
        List<WaiverService.Waiver> activeWaivers = waivers.activeForTeam(team);
        List<Validator.Finding> active = new ArrayList<>();
        List<WaiverService.WaivedFinding> waived = new ArrayList<>();

        for (Validator.Finding finding : findings) {
            Optional<WaiverService.Waiver> matched = waivers.matching(activeWaivers, finding);
            if (matched.isPresent()) {
                WaiverService.Waiver waiver = matched.get();
                waived.add(new WaiverService.WaivedFinding(
                    finding.severity(),
                    finding.rule(),
                    finding.resource(),
                    finding.message(),
                    waiver.id(),
                    waiver.owner(),
                    waiver.reason(),
                    waiver.expiresAt()));
            } else {
                active.add(finding);
            }
        }
        return new WaiverPartition(active, waived);
    }

    private static int calculateScore(List<Validator.Finding> activeFindings) {
        int rawScore = activeFindings.stream().mapToInt(finding -> switch (finding.severity()) {
            case "CRITICAL" -> 40;
            case "HIGH" -> 15;
            case "NOT_EVALUATED" -> 0;
            default -> 5;
        }).sum();
        return Math.min(100, rawScore);
    }

    private static String determineVerdict(List<Validator.Finding> activeFindings) {
        boolean hasCritical = activeFindings.stream().anyMatch(f -> f.severity().equals("CRITICAL"));
        boolean hasRisk = activeFindings.stream()
            .anyMatch(f -> f.severity().equals("HIGH") || f.severity().equals("MEDIUM"));
        boolean hasNotEvaluated = activeFindings.stream().anyMatch(f -> f.severity().equals("NOT_EVALUATED"));

        if (hasCritical) {
            return "BLOCK";
        }
        if (hasRisk) {
            return "WARN";
        }
        if (hasNotEvaluated) {
            return "NOT_EVALUATED";
        }
        return "PASS";
    }

    private void persistAnalysis(
            UUID id,
            String name,
            String sha256,
            String verdict,
            int score,
            Validator.ValidationResult result,
            String team,
            String actor,
            Instant createdAt,
            WaiverPartition partitioned) {
        String checksJson = MAPPER.writeValueAsString(result.checks());
        db.sql("""
            insert into analysis(
                id, name, sha256, verdict, score, k8s_version, team,
                created_by, waived_count, checks_json, created_at)
            values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """)
            .params(
                id, name, sha256, verdict, score, result.k8sVersion(), team,
                actor, partitioned.waivedFindings().size(), checksJson, Timestamp.from(createdAt))
            .update();

        for (Validator.Finding finding : partitioned.activeFindings()) {
            db.sql("""
                insert into finding(analysis_id, severity, rule, resource, message, waived)
                values (?, ?, ?, ?, ?, false)
                """)
                .params(id, finding.severity(), finding.rule(), finding.resource(), finding.message())
                .update();
        }
        for (WaiverService.WaivedFinding waived : partitioned.waivedFindings()) {
            db.sql("""
                insert into finding(
                    analysis_id, severity, rule, resource, message,
                    waived, waiver_owner, waiver_reason, waiver_expires_at)
                values (?, ?, ?, ?, ?, true, ?, ?, ?)
                """)
                .params(
                    id, waived.severity(), waived.rule(), waived.resource(), waived.message(),
                    waived.owner(), waived.reason(), Timestamp.from(waived.expiresAt()))
                .update();
        }
    }

    private Report loadAuthorizedReport(UUID id, String action) {
        UserContext.Principal user = userContext.current();
        List<Map<String, Object>> rows = db.sql("""
            select id, name, sha256, verdict, score, k8s_version, team,
                   created_by, checks_json, created_at
            from analysis
            where id = ?
            """).params(id).query().listOfRows();
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Analysis not found.");
        }

        Map<String, Object> row = rows.getFirst();
        String team = String.valueOf(row.get("team"));
        userContext.requireTeamAccess(user, team, action);

        List<Map<String, Object>> findingRows = db.sql("""
            select severity, rule, resource, message, waived,
                   waiver_owner, waiver_reason, waiver_expires_at
            from finding
            where analysis_id = ?
            """).params(id).query().listOfRows();

        List<Validator.Finding> active = new ArrayList<>();
        List<WaiverService.WaivedFinding> waived = new ArrayList<>();
        mapFindingRows(findingRows, active, waived);

        List<Validator.CheckStatus> checks = parseChecksJson(row.get("checks_json"));
        Instant createdAt = row.get("created_at") instanceof Timestamp ts ? ts.toInstant() : Instant.now();

        return new Report(
            UUID.fromString(String.valueOf(row.get("id"))),
            String.valueOf(row.get("name")),
            team,
            String.valueOf(row.get("created_by")),
            String.valueOf(row.get("sha256")),
            String.valueOf(row.get("k8s_version")),
            String.valueOf(row.get("verdict")),
            ((Number) row.get("score")).intValue(),
            createdAt,
            active,
            waived,
            checks);
    }

    private static void mapFindingRows(
            List<Map<String, Object>> rows,
            List<Validator.Finding> active,
            List<WaiverService.WaivedFinding> waived) {
        for (Map<String, Object> row : rows) {
            String severity = String.valueOf(row.get("severity"));
            String rule = String.valueOf(row.get("rule"));
            String resource = String.valueOf(row.get("resource"));
            String message = String.valueOf(row.get("message"));

            if (Boolean.TRUE.equals(row.get("waived"))) {
                Instant expiresAt = row.get("waiver_expires_at") instanceof Timestamp ts ? ts.toInstant() : null;
                String owner = row.get("waiver_owner") != null ? String.valueOf(row.get("waiver_owner")) : "";
                String reason = row.get("waiver_reason") != null ? String.valueOf(row.get("waiver_reason")) : "";
                waived.add(new WaiverService.WaivedFinding(
                    severity, rule, resource, message, null, owner, reason, expiresAt));
            } else {
                active.add(new Validator.Finding(severity, rule, resource, message));
            }
        }
    }

    private static List<Validator.CheckStatus> parseChecksJson(Object rawChecks) {
        if (rawChecks == null || String.valueOf(rawChecks).isBlank()) {
            return List.of();
        }
        try {
            return MAPPER.readValue(String.valueOf(rawChecks), new TypeReference<>() {});
        } catch (RuntimeException malformed) {
            return List.of();
        }
    }

    private static String sha256(String content) throws NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(content.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest);
    }

    static Comparison diffReports(Report base, Report target) {
        Map<String, Validator.Finding> baseMap = indexByRuleAndResource(base.findings());
        Map<String, Validator.Finding> targetMap = indexByRuleAndResource(target.findings());

        List<Validator.Finding> added = new ArrayList<>();
        List<Validator.Finding> resolved = new ArrayList<>();
        List<SeverityChange> changed = new ArrayList<>();
        int unchanged = 0;

        for (var entry : targetMap.entrySet()) {
            Validator.Finding baseFinding = baseMap.get(entry.getKey());
            Validator.Finding targetFinding = entry.getValue();
            if (baseFinding == null) {
                added.add(targetFinding);
            } else if (!baseFinding.severity().equals(targetFinding.severity())) {
                changed.add(new SeverityChange(
                    targetFinding.rule(),
                    targetFinding.resource(),
                    baseFinding.severity(),
                    targetFinding.severity(),
                    targetFinding.message()));
            } else {
                unchanged++;
            }
        }
        for (var entry : baseMap.entrySet()) {
            if (!targetMap.containsKey(entry.getKey())) {
                resolved.add(entry.getValue());
            }
        }

        return new Comparison(
            base.id(), target.id(), base.verdict(), target.verdict(),
            base.score(), target.score(), target.score() - base.score(),
            added, resolved, changed, unchanged);
    }

    private static Map<String, Validator.Finding> indexByRuleAndResource(List<Validator.Finding> findings) {
        Map<String, Validator.Finding> indexed = new LinkedHashMap<>();
        for (Validator.Finding finding : findings) {
            indexed.putIfAbsent(finding.rule() + "|" + finding.resource(), finding);
        }
        return indexed;
    }
}
