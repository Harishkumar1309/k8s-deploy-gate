package io.risk;

import java.util.Collections;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

/**
 * Resolves the active caller identity and enforces team-based access control across
 * both OIDC browser sessions and Bearer JWT API requests.
 */
@Component
public class UserContext {
    public record Principal(String actor, Set<String> teams, boolean admin, boolean authenticated) {}

    private static final String TEAM_PREFIX = "TEAM_";
    private static final String ADMIN_ROLE = "ROLE_ADMIN";

    private final boolean oidcEnabled;
    private final String localTeam;
    private final AuditService audit;

    public UserContext(
            @Value("${app.security.oidc.enabled:false}") boolean oidcEnabled,
            @Value("${app.security.local-team:default}") String localTeam,
            AuditService audit) {
        this.oidcEnabled = oidcEnabled;
        this.localTeam = normalizeTeam(localTeam);
        this.audit = audit;
    }

    public boolean isOidcEnabled() {
        return oidcEnabled;
    }

    /**
     * Returns the authenticated caller principal. When OIDC is disabled for local
     * development, falls back to a synthetic single-team {@code local-dev} user.
     */
    public Principal current() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.isAuthenticated() && !"anonymousUser".equals(auth.getPrincipal())) {
            String actor = extractActor(auth);
            Set<String> teams = new TreeSet<>();
            boolean admin = false;

            for (GrantedAuthority authority : auth.getAuthorities()) {
                String value = authority.getAuthority();
                if (ADMIN_ROLE.equals(value)) {
                    admin = true;
                } else if (value != null && value.startsWith(TEAM_PREFIX)) {
                    String normalized = normalizeTeam(value.substring(TEAM_PREFIX.length()));
                    if (!normalized.isBlank()) {
                        teams.add(normalized);
                    }
                }
            }
            return new Principal(actor, Collections.unmodifiableSet(teams), admin, true);
        }

        if (oidcEnabled) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required.");
        }
        return new Principal("local-dev", Set.of(localTeam), false, false);
    }

    /**
     * Picks the caller's default team when omitted, normalizes it, and asserts access.
     */
    public String resolveAndAuthorizeTeam(String requestedTeam, String action) {
        Principal user = current();
        String team;

        if (requestedTeam == null || requestedTeam.isBlank()) {
            if (!user.teams().isEmpty()) {
                team = user.teams().iterator().next();
            } else if (user.admin()) {
                team = "default";
            } else {
                audit.record(user.actor(), null, "ACCESS_DENIED", "team", null,
                    "User has no team membership for action " + action + ".");
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "No team assigned to your account.");
            }
        } else {
            team = normalizeTeam(requestedTeam);
        }

        requireTeamAccess(user, team, action);
        return team;
    }

    /**
     * Verifies that {@code user} belongs to {@code team} or holds {@code ROLE_ADMIN}.
     * Denied attempts are recorded in the audit log before returning HTTP 403.
     */
    public void requireTeamAccess(Principal user, String team, String action) {
        String normalized = normalizeTeam(team);
        if (user.admin() || user.teams().contains(normalized)) {
            return;
        }
        audit.record(user.actor(), normalized, "ACCESS_DENIED", "team", normalized,
            "Denied " + action + " for team " + normalized + ".");
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Access denied for team '" + normalized + "'.");
    }

    public static String normalizeTeam(String raw) {
        if (raw == null) {
            return "";
        }
        return raw.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]", "-");
    }

    private static String extractActor(Authentication auth) {
        Object principal = auth.getPrincipal();
        if (principal instanceof OidcUser oidc) {
            if (isNonBlank(oidc.getPreferredUsername())) {
                return oidc.getPreferredUsername();
            }
            if (isNonBlank(oidc.getEmail())) {
                return oidc.getEmail();
            }
        } else if (principal instanceof Jwt jwt) {
            String preferred = jwt.getClaimAsString("preferred_username");
            if (isNonBlank(preferred)) {
                return preferred;
            }
            String email = jwt.getClaimAsString("email");
            if (isNonBlank(email)) {
                return email;
            }
        }
        return auth.getName();
    }

    private static boolean isNonBlank(String value) {
        return value != null && !value.isBlank();
    }
}
