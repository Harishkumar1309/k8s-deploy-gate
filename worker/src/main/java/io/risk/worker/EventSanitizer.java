package io.risk.worker;

import java.util.regex.Pattern;

/**
 * Redacts secrets and collapses control characters from pod events, command output, and
 * error messages before they are persisted to the database or audit log.
 *
 * <p>Intentionally maintained separately from {@code backend}'s {@code AuditService.sanitize}
 * so the isolated worker image shares no runtime library with the API.
 */
public final class EventSanitizer {
    private static final int MAX_MESSAGE_LENGTH = 500;

    // Apply structural patterns before generic key=value matching so multi-part tokens
    // are scrubbed cleanly rather than partially matched.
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

    private EventSanitizer() {}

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
        sanitized = sanitized.replaceAll("[\\r\\n]+", " ").trim();
        return sanitized.length() > MAX_MESSAGE_LENGTH
            ? sanitized.substring(0, MAX_MESSAGE_LENGTH)
            : sanitized;
    }
}
