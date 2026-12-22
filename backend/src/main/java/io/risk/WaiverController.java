package io.risk;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * REST endpoints for listing, creating, and revoking scoped finding waivers.
 * Every waiver must carry an owner, reason, and expiry within 365 days.
 */
@RestController
@RequestMapping("/api/waivers")
class WaiverController {
    record CreateRequest(
        String team,
        String rule,
        String resource,
        String owner,
        String reason,
        Instant expiresAt) {}

    private static final Duration MAX_WAIVER_DURATION = Duration.ofDays(365);
    private static final int WAIVER_QUERY_LIMIT = 100;

    private final JdbcClient db;
    private final UserContext userContext;
    private final AuditService audit;

    WaiverController(JdbcClient db, UserContext userContext, AuditService audit) {
        this.db = db;
        this.userContext = userContext;
        this.audit = audit;
    }

    @GetMapping
    public List<Map<String, Object>> list(@RequestParam(defaultValue = "false") boolean includeInactive) {
        UserContext.Principal user = userContext.current();
        String activeClause = includeInactive ? "" : " and revoked_at is null and expires_at > now()";

        if (user.admin()) {
            return db.sql("""
                select id, team, rule, resource, owner, reason, expires_at,
                       created_by, created_at, revoked_at, revoked_by
                from waiver
                where 1 = 1""" + activeClause + """
                 order by created_at desc
                limit ?
                """)
                .params(WAIVER_QUERY_LIMIT)
                .query()
                .listOfRows();
        }
        if (user.teams().isEmpty()) {
            return List.of();
        }

        List<String> teams = new ArrayList<>(user.teams());
        String placeholders = String.join(",", Collections.nCopies(teams.size(), "?"));
        List<Object> params = new ArrayList<>(teams);
        params.add(WAIVER_QUERY_LIMIT);

        return db.sql("""
            select id, team, rule, resource, owner, reason, expires_at,
                   created_by, created_at, revoked_at, revoked_by
            from waiver
            where team in (""" + placeholders + ")" + activeClause + """
             order by created_at desc
            limit ?
            """)
            .params(params)
            .query()
            .listOfRows();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, Object> create(@RequestBody CreateRequest req) {
        String team = userContext.resolveAndAuthorizeTeam(req.team(), "waiver:create");
        UserContext.Principal user = userContext.current();
        validateCreateRequest(req);

        UUID id = UUID.randomUUID();
        String safeRule = req.rule().trim();
        String safeResource = req.resource().trim();
        String safeOwner = req.owner().trim();
        String safeReason = AuditService.sanitize(req.reason().trim());

        db.sql("""
            insert into waiver(id, team, rule, resource, owner, reason, expires_at, created_by)
            values (?, ?, ?, ?, ?, ?, ?, ?)
            """)
            .params(
                id,
                team,
                safeRule,
                safeResource,
                safeOwner,
                safeReason,
                WaiverService.toTimestamp(req.expiresAt()),
                user.actor())
            .update();

        audit.record(
            user.actor(),
            team,
            "WAIVER_CREATED",
            "waiver",
            id.toString(),
            "rule=" + safeRule + " resource=" + safeResource + " owner=" + safeOwner + " expiresAt=" + req.expiresAt());

        return Map.of(
            "id", id,
            "team", team,
            "rule", safeRule,
            "resource", safeResource,
            "owner", safeOwner,
            "reason", safeReason,
            "expiresAt", req.expiresAt());
    }

    @DeleteMapping("/{id}")
    public Map<String, Object> revoke(@PathVariable UUID id) {
        UserContext.Principal user = userContext.current();
        List<Map<String, Object>> rows = db.sql("select team from waiver where id = ?")
            .params(id)
            .query()
            .listOfRows();
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Waiver not found.");
        }

        String team = String.valueOf(rows.getFirst().get("team"));
        userContext.requireTeamAccess(user, team, "waiver:revoke");

        db.sql("update waiver set revoked_at = now(), revoked_by = ? where id = ? and revoked_at is null")
            .params(user.actor(), id)
            .update();
        audit.record(user.actor(), team, "WAIVER_REVOKED", "waiver", id.toString(), "Revoked waiver " + id + ".");
        return Map.of("id", id, "revoked", true);
    }

    private static void validateCreateRequest(CreateRequest req) {
        if (isBlank(req.rule())
                || isBlank(req.resource())
                || isBlank(req.owner())
                || isBlank(req.reason())
                || req.expiresAt() == null) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "team, rule, resource, owner, reason, and expiresAt are required.");
        }
        Instant now = Instant.now();
        if (!req.expiresAt().isAfter(now)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "expiresAt must be in the future.");
        }
        if (Duration.between(now, req.expiresAt()).compareTo(MAX_WAIVER_DURATION) > 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Waiver expiry cannot exceed 365 days.");
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
