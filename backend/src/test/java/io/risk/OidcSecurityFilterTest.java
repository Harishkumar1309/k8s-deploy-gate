package io.risk;

import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = {
    AuthController.class, AuditController.class, AnalysisController.class,
    WaiverController.class, SimulationController.class
})
@Import({SecurityConfig.class, UserContext.class, OidcSecurityFilterTest.TestValidatorConfig.class})
@TestPropertySource(properties = {
    "app.security.oidc.enabled=true",
    "app.security.oidc.groups-claim=groups",
    "app.security.oidc.admin-group=platform-admins"
})
class OidcSecurityFilterTest {
    @TestConfiguration
    static class TestValidatorConfig {
        @Bean
        Validator validator() {
            return new Validator();
        }
    }

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private ClientRegistrationRepository clientRegistrationRepository;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    @MockitoBean
    private JdbcClient db;

    @MockitoBean
    private AuditService audit;

    @MockitoBean
    private WaiverService waivers;

    @MockitoBean
    private ManifestRenderer renderer;

    @Test
    void unauthenticatedApiCallsReturn401WhilePublicEndpointsWork() throws Exception {
        mvc.perform(get("/api/health")).andExpect(status().isOk());
        mvc.perform(get("/api/analyses/versions")).andExpect(status().isOk());
        mvc.perform(get("/api/auth/me"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.oidcEnabled").value(true))
            .andExpect(jsonPath("$.authenticated").value(false))
            .andExpect(jsonPath("$.loginUrl").value("/oauth2/authorization/oidc"));

        mvc.perform(get("/api/analyses")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/waivers")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/audit")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/simulations")).andExpect(status().isUnauthorized());
    }

    @Test
    void authenticatedUserCannotAccessAnotherTeamOnAnalysesOrSimulations() throws Exception {
        mvc.perform(post("/api/analyses")
                .with(user("alice").authorities(() -> "TEAM_team-a"))
                .with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"x\",\"team\":\"team-b\",\"yaml\":\"apiVersion: v1\\nkind: Pod\\nmetadata:\\n  name: p\\n\"}"))
            .andExpect(status().isForbidden());

        mvc.perform(post("/api/simulations")
                .with(user("alice").authorities(() -> "TEAM_team-a"))
                .with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"s\",\"team\":\"team-b\",\"baselineYaml\":\"a: 1\",\"candidateYaml\":\"a: 1\"}"))
            .andExpect(status().isForbidden());
    }

    @Test
    void bearerJwtAuthenticatesWithoutCsrfAndEnforcesTeamRbac() throws Exception {
        mvc.perform(post("/api/simulations")
                .with(jwt().jwt(j -> j.claim("preferred_username", "ci-bot").claim("groups", List.of("team-a")))
                    .authorities(() -> "TEAM_team-a"))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"s\",\"team\":\"team-b\",\"baselineYaml\":\"a: 1\",\"candidateYaml\":\"a: 1\"}"))
            .andExpect(status().isForbidden());
    }
}
