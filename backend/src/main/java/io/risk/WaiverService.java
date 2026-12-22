package io.risk;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * Loads active team waivers and matches them against validator findings.
 * Separated from {@link WaiverController} to keep HTTP concerns distinct from query logic.
 */
@Service
class WaiverService {
    record Waiver(
        UUID id,
        String team,
        String rule,
        String resource,
        String owner,
        String reason,
        Instant expiresAt,
        String createdBy,
        Instant createdAt,
        Instant revokedAt,
        String revokedBy) {}

    record WaivedFinding(
        String severity,
        String rule,
        String resource,
        String message,
        UUID waiverId,
        String owner,
        String reason,
        Instant expiresAt) {}

    private final JdbcClient db;

    WaiverService(JdbcClient db) {
        this.db = db;
    }

    /**
     * Fetches unrevoked, unexpired waivers scoped to {@code team}, ordered soonest-expiring first.
     */
    List<Waiver> activeForTeam(String team) {
        return db.sql("""
            select id, team, rule, resource, owner, reason, expires_at,
                   created_by, created_at, revoked_at, revoked_by
            from waiver
            where team = ? and revoked_at is null and expires_at > now()
            order by expires_at asc
            """)
            .params(team)
            .query((rs, rowNum) -> new Waiver(
                UUID.fromString(rs.getString("id")),
                rs.getString("team"),
                rs.getString("rule"),
                rs.getString("resource"),
                rs.getString("owner"),
                rs.getString("reason"),
                rs.getTimestamp("expires_at").toInstant(),
                rs.getString("created_by"),
                rs.getTimestamp("created_at").toInstant(),
                rs.getTimestamp("revoked_at") != null ? rs.getTimestamp("revoked_at").toInstant() : null,
                rs.getString("revoked_by")))
            .list();
    }

    /**
     * Returns the first active waiver matching both rule ID and resource (or wildcard {@code *}).
     */
    Optional<Waiver> matching(List<Waiver> activeWaivers, Validator.Finding finding) {
        for (Waiver waiver : activeWaivers) {
            boolean sameRule = waiver.rule().equals(finding.rule());
            boolean sameResource = waiver.resource().equals("*") || waiver.resource().equals(finding.resource());
            if (sameRule && sameResource) {
                return Optional.of(waiver);
            }
        }
        return Optional.empty();
    }

    static Timestamp toTimestamp(Instant instant) {
        return Timestamp.from(instant);
    }
}
