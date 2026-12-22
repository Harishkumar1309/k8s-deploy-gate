package io.risk;

import java.util.List;
import java.util.Map;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Health check and current-session introspection endpoints consumed by the SPA and CI.
 */
@RestController
public class AuthController {
    private final UserContext userContext;

    AuthController(UserContext userContext) {
        this.userContext = userContext;
    }

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        return Map.of("status", "ok");
    }

    /**
     * Returns authentication state and team memberships. Also materializes the CSRF token
     * so browser clients receive the {@code XSRF-TOKEN} cookie on initial page load.
     */
    @GetMapping("/api/auth/me")
    public Map<String, Object> me(CsrfToken csrfToken) {
        if (csrfToken != null) {
            csrfToken.getToken();
        }
        if (userContext.isOidcEnabled()) {
            try {
                UserContext.Principal user = userContext.current();
                return Map.of(
                    "oidcEnabled", true,
                    "authenticated", true,
                    "actor", user.actor(),
                    "teams", user.teams(),
                    "admin", user.admin());
            } catch (Exception unauthenticated) {
                return Map.of(
                    "oidcEnabled", true,
                    "authenticated", false,
                    "loginUrl", "/oauth2/authorization/oidc",
                    "teams", List.of(),
                    "admin", false);
            }
        }

        UserContext.Principal localUser = userContext.current();
        return Map.of(
            "oidcEnabled", false,
            "authenticated", false,
            "actor", localUser.actor(),
            "teams", localUser.teams(),
            "admin", localUser.admin());
    }
}
