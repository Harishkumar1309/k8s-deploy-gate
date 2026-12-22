package io.risk;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * Persists and queries the append-only audit log while ensuring secret values are
 * redacted before anything reaches the database.
 */
@Service
public class AuditService {
    private static final int MAX_DETAIL_LENGTH = 500;
    private static final int AUDIT_QUERY_LIMIT = 100;

    // Order matters during sanitization: structural patterns (PEM, JWT, cloud keys, URI
    // credentials, Bearer tokens) run before generic key=value matching so multi-part
    // tokens are replaced cleanly rather than partially stripped.
    private static final Pattern PEM_KEY = Pattern.compile(
        "(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
            + "|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----");
    private static final Pattern JWT = Pattern.compile(
        "eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{5,}");
    private static final Pattern AWS_KEY = Pattern.compile("AKIA[0-9A-Z]{16}");
    private static final Pattern GH_TOKEN = Pattern.compile(
        "(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})");
    private static final Pattern URI_CREDS = Pattern.compile(
        "(?i)([a-z][a-z0-9+.-]*://[^/\\s:@]+):[^/\\s@]+@");
    private static final Pattern BEARER = Pattern.compile("(?i)bearer\\s+[A-Za-z0-9._\\-]+");
    private static final Pattern SENSITIVE_KV = Pattern.compile(
        "(?i)(password|passwd|secret|token|api[_-]?key|client[_-]?secret|authorization)\\s*[:=]\\s*[^\\s,;\"']+");

    private final JdbcClient db;

    public AuditService(JdbcClient db) {
        this.db = db;
    }

    /**
     * Appends an audit entry after redacting sensitive values from actor and detail text.
     */
    public void record(String actor, String team, String action, String targetType, String targetId, String detail) {
        String safeActor = sanitize((actor == null || actor.isBlank()) ? "unknown" : actor);
        String safeDetail = sanitize(detail == null ? "" : detail);

        db.sql("""
            insert into audit_log(actor, team, action, target_type, target_id, detail)
            values (?, ?, ?, ?, ?, ?)
            """)
            .params(safeActor, team, action, targetType, targetId, safeDetail)
            .update();
    }

    /**
     * Returns recent audit rows visible to the caller: all teams for admins, or strictly
     * the caller's assigned teams otherwise.
     */
    public List<Map<String, Object>> list(UserContext.Principal user) {
        if (user.admin()) {
            return db.sql("""
                select id, actor, team, action, target_type, target_id, detail, created_at
                from audit_log
                order by created_at desc, id desc
                limit ?
                """)
                .params(AUDIT_QUERY_LIMIT)
                .query()
                .listOfRows();
        }
        if (user.teams().isEmpty()) {
            return List.of();
        }

        List<String> teams = new ArrayList<>(user.teams());
        String placeholders = String.join(",", Collections.nCopies(teams.size(), "?"));
        List<Object> params = new ArrayList<>(teams);
        params.add(AUDIT_QUERY_LIMIT);

        return db.sql("""
            select id, actor, team, action, target_type, target_id, detail, created_at
            from audit_log
            where team in (""" + placeholders + """
            )
            order by created_at desc, id desc
            limit ?
            """)
            .params(params)
            .query()
            .listOfRows();
    }

    /**
     * Redacts common secret patterns (private keys, JWTs, AWS/GitHub tokens, URI passwords,
     * Bearer tokens, and sensitive key/value pairs) and caps length for safe storage.
     */
    public static String sanitize(String input) {
        if (input == null) {
            return "";
        }
        String sanitized = PEM_KEY.matcher(input).replaceAll("[REDACTED_KEY]");
        sanitized = JWT.matcher(sanitized).replaceAll("[REDACTED_JWT]");
        sanitized = AWS_KEY.matcher(sanitized).replaceAll("[REDACTED_AWS_KEY]");
        sanitized = GH_TOKEN.matcher(sanitized).replaceAll("[REDACTED_TOKEN]");
        sanitized = URI_CREDS.matcher(sanitized).replaceAll("$1:[REDACTED]@");
        sanitized = BEARER.matcher(sanitized).replaceAll("Bearer [REDACTED]");
        sanitized = SENSITIVE_KV.matcher(sanitized).replaceAll("$1=[REDACTED]");
        return sanitized.length() > MAX_DETAIL_LENGTH
            ? sanitized.substring(0, MAX_DETAIL_LENGTH)
            : sanitized;
    }
}
