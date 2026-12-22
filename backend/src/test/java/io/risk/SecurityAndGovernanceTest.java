package io.risk;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.server.ResponseStatusException;

class SecurityAndGovernanceTest {

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void oidcClaimsMapToTeamAndAdminAuthorities() {
        var listClaims = Map.<String, Object>of("groups", List.of("Team-Alpha", "platform-admins"));
        var auths = SecurityConfig.extractAuthorities(listClaims, "groups", "platform-admins")
            .stream().map(Object::toString).toList();
        assertTrue(auths.contains("TEAM_team-alpha"));
        assertTrue(auths.contains("TEAM_platform-admins"));
        assertTrue(auths.contains("ROLE_ADMIN"));

        var csvClaims = Map.<String, Object>of("teams", "backend, payments");
        var csvAuths = SecurityConfig.extractAuthorities(csvClaims, "teams", "admins")
            .stream().map(Object::toString).toList();
        assertTrue(csvAuths.contains("TEAM_backend"));
        assertTrue(csvAuths.contains("TEAM_payments"));
        assertFalse(csvAuths.contains("ROLE_ADMIN"));
    }

    @Test
    void auditSanitizerRedactsSecretValues() {
        var raw = "login failed password=superSecretValue token=abc123 api_key=sk_live_999 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.foo.bar";
        var safe = AuditService.sanitize(raw);
        assertFalse(safe.contains("superSecretValue"));
        assertFalse(safe.contains("abc123"));
        assertFalse(safe.contains("sk_live_999"));
        assertFalse(safe.contains("eyJhbGciOiJIUzI1NiJ9"));
        assertTrue(safe.contains("[REDACTED]"));
    }

    @Test
    void secretSchemaViolationNeverEchoesSecretValues() {
        var yaml = """
            apiVersion: v1
            kind: Secret
            metadata:
              name: db-creds
            stringData:
              password: 12345-super-secret-value
            unknownField: ultra-secret-leak
            """;
        var findings = new Validator().validate(yaml, "1.32");
        assertTrue(findings.stream().anyMatch(f -> f.rule().equals("schema") && f.severity().equals("CRITICAL")));
        for (var f : findings) {
            assertFalse(f.message().contains("ultra-secret-leak"), () -> "Leaked value in: " + f.message());
            assertFalse(f.message().contains("12345-super-secret-value"), () -> "Leaked value in: " + f.message());
        }
    }

    @Test
    void plaintextSecretFindingDoesNotIncludeSecretValue() {
        var yaml = """
            apiVersion: v1
            kind: Pod
            metadata:
              name: app
            spec:
              containers:
                - name: web
                  image: nginx:1.27.3
                  env:
                    - name: DB_PASSWORD
                      value: "do-not-store-me-9876"
            """;
        var findings = new Validator().validate(yaml, "1.32");
        var secretFinding = findings.stream().filter(f -> f.rule().equals("plaintext-secret")).findFirst().orElseThrow();
        assertTrue(secretFinding.message().contains("DB_PASSWORD"));
        assertFalse(secretFinding.message().contains("do-not-store-me-9876"));
    }

    @Test
    void teamRbacAllowsOwnTeamDeniesOtherTeamAndRecordsAudit() {
        var audit = mock(AuditService.class);
        var ctx = new UserContext(true, "default", audit);

        // Unauthenticated when OIDC enabled -> 401
        assertThrows(ResponseStatusException.class, ctx::current);

        // Authenticated in team-a only
        SecurityContextHolder.getContext().setAuthentication(
            new UsernamePasswordAuthenticationToken("alice", "n/a",
                List.of(new SimpleGrantedAuthority("TEAM_team-a"))));

        assertEquals("team-a", ctx.resolveAndAuthorizeTeam("team-a", "analysis:create"));
        assertEquals("team-a", ctx.resolveAndAuthorizeTeam(null, "analysis:create"));

        var denied = assertThrows(ResponseStatusException.class,
            () -> ctx.resolveAndAuthorizeTeam("team-b", "analysis:create"));
        assertEquals(403, denied.getStatusCode().value());
        verify(audit).record(eq("alice"), eq("team-b"), eq("ACCESS_DENIED"), eq("team"), eq("team-b"), anyString());

        // Admin can access any team
        SecurityContextHolder.getContext().setAuthentication(
            new UsernamePasswordAuthenticationToken("admin", "n/a",
                List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))));
        assertEquals("team-b", ctx.resolveAndAuthorizeTeam("team-b", "waiver:create"));
    }

    @Test
    void waiverMatchingSupportsExactResourceAndWildcard() {
        var db = mock(JdbcClient.class);
        var service = new WaiverService(db);
        var now = Instant.now();
        var wExact = new WaiverService.Waiver(UUID.randomUUID(), "default", "replicas", "Deployment/web",
            "alice", "Single replica dev service", now.plus(7, ChronoUnit.DAYS), "alice", now, null, null);
        var wWild = new WaiverService.Waiver(UUID.randomUUID(), "default", "non-root", "*",
            "bob", "Legacy image migration", now.plus(14, ChronoUnit.DAYS), "bob", now, null, null);

        var f1 = new Validator.Finding("MEDIUM", "replicas", "Deployment/web", "msg");
        var f2 = new Validator.Finding("MEDIUM", "replicas", "Deployment/other", "msg");
        var f3 = new Validator.Finding("MEDIUM", "non-root", "Pod/legacy container app", "msg");

        assertTrue(service.matching(List.of(wExact, wWild), f1).isPresent());
        assertTrue(service.matching(List.of(wExact, wWild), f2).isEmpty());
        assertTrue(service.matching(List.of(wExact, wWild), f3).isPresent());
    }

    @Test
    void waiverControllerValidatesRequiredFieldsAndExpiryWindow() {
        var db = mock(JdbcClient.class);
        var audit = mock(AuditService.class);
        var ctx = new UserContext(false, "default", audit);
        var controller = new WaiverController(db, ctx, audit);

        var missingOwner = new WaiverController.CreateRequest("default", "replicas", "*", "", "reason",
            Instant.now().plus(1, ChronoUnit.DAYS));
        assertEquals(400, assertThrows(ResponseStatusException.class, () -> controller.create(missingOwner)).getStatusCode().value());

        var pastExpiry = new WaiverController.CreateRequest("default", "replicas", "*", "alice", "reason",
            Instant.now().minus(1, ChronoUnit.HOURS));
        assertEquals(400, assertThrows(ResponseStatusException.class, () -> controller.create(pastExpiry)).getStatusCode().value());

        var tooLong = new WaiverController.CreateRequest("default", "replicas", "*", "alice", "reason",
            Instant.now().plus(400, ChronoUnit.DAYS));
        assertEquals(400, assertThrows(ResponseStatusException.class, () -> controller.create(tooLong)).getStatusCode().value());
    }
}
