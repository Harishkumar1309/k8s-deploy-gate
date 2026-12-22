package io.risk;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

/**
 * Configures HTTP security, CSRF protection, and optional OIDC login + JWT resource-server
 * authentication. When {@code app.security.oidc.enabled=false}, API endpoints remain open
 * for local single-developer testing.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            @Value("${app.security.oidc.enabled:false}") boolean oidcEnabled,
            @Value("${app.security.oidc.groups-claim:groups}") String groupsClaim,
            @Value("${app.security.oidc.admin-group:platform-admins}") String adminGroup,
            AuditService audit) throws Exception {
        configureCsrf(http);

        if (!oidcEnabled) {
            http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
            return http.build();
        }

        configureOidc(http, groupsClaim, adminGroup, audit);
        return http.build();
    }

    @Bean
    @ConditionalOnProperty(name = "app.security.oidc.enabled", havingValue = "true")
    ClientRegistrationRepository clientRegistrationRepository(
            @Value("${OIDC_ISSUER_URI:}") String issuerUri,
            @Value("${OIDC_CLIENT_ID:}") String clientId,
            @Value("${OIDC_CLIENT_SECRET:}") String clientSecret) {
        if (issuerUri.isBlank() || clientId.isBlank() || clientSecret.isBlank()) {
            throw new IllegalStateException(
                "OIDC_ENABLED=true requires OIDC_ISSUER_URI, OIDC_CLIENT_ID, and OIDC_CLIENT_SECRET.");
        }
        ClientRegistration registration = ClientRegistrations.fromIssuerLocation(issuerUri)
            .registrationId("oidc")
            .clientId(clientId)
            .clientSecret(clientSecret)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .scope("openid", "profile", "email")
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .build();
        return new InMemoryClientRegistrationRepository(registration);
    }

    @Bean
    @ConditionalOnProperty(name = "app.security.oidc.enabled", havingValue = "true")
    JwtDecoder jwtDecoder(
            @Value("${OIDC_ISSUER_URI:}") String issuerUri,
            @Value("${OIDC_JWK_SET_URI:}") String jwkSetUri) {
        // Allow explicit JWKS URI overrides for Docker networks where the issuer URL
        // differs from the container-internal address used to fetch signing keys.
        if (jwkSetUri != null && !jwkSetUri.isBlank()) {
            return NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
        }
        return JwtDecoders.fromIssuerLocation(issuerUri);
    }

    /**
     * Converts an identity provider's group claim into Spring {@code TEAM_*} and
     * {@code ROLE_ADMIN} authorities used by {@link UserContext}.
     */
    public static Set<GrantedAuthority> extractAuthorities(
            Map<String, Object> claims, String groupsClaim, String adminGroup) {
        Set<GrantedAuthority> authorities = new LinkedHashSet<>();
        List<String> groups = readGroupValues(claims.get(groupsClaim));
        String normalizedAdmin = UserContext.normalizeTeam(adminGroup);

        for (String group : groups) {
            String normalized = UserContext.normalizeTeam(group);
            if (normalized.isBlank()) {
                continue;
            }
            if (normalized.equals(normalizedAdmin)) {
                authorities.add(new SimpleGrantedAuthority("ROLE_ADMIN"));
            }
            authorities.add(new SimpleGrantedAuthority("TEAM_" + normalized));
        }
        return authorities;
    }

    private static void configureCsrf(HttpSecurity http) throws Exception {
        var csrfHandler = new CsrfTokenRequestAttributeHandler();
        http.csrf(csrf -> csrf
            // Non-HttpOnly cookie lets the SPA read the token and echo it in X-XSRF-TOKEN.
            .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
            .csrfTokenRequestHandler(csrfHandler)
            .ignoringRequestMatchers("/api/auth/logout")
            // Stateless Bearer token requests cannot be forged via ambient browser cookies.
            .ignoringRequestMatchers(req -> {
                String authHeader = req.getHeader("Authorization");
                return authHeader != null && authHeader.startsWith("Bearer ");
            }));
    }

    private static void configureOidc(
            HttpSecurity http, String groupsClaim, String adminGroup, AuditService audit) throws Exception {
        var oidcUserService = new OidcUserService();
        var jwtConverter = new JwtAuthenticationConverter();
        jwtConverter.setJwtGrantedAuthoritiesConverter(
            jwt -> extractAuthorities(jwt.getClaims(), groupsClaim, adminGroup));

        http.authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/auth/me", "/api/analyses/versions", "/api/health", "/oauth2/**", "/login/**").permitAll()
                .requestMatchers("/api/**").authenticated()
                .anyRequest().permitAll())
            .exceptionHandling(ex -> ex.authenticationEntryPoint((req, res, e) -> {
                res.setStatus(HttpStatus.UNAUTHORIZED.value());
                res.setContentType(MediaType.APPLICATION_JSON_VALUE);
                res.getWriter().write("{\"error\":\"Authentication required\"}");
            }))
            .oauth2ResourceServer(rs -> rs.jwt(jwt -> jwt.jwtAuthenticationConverter(jwtConverter)))
            .oauth2Login(oauth -> oauth
                .userInfoEndpoint(ui -> ui.oidcUserService(
                    req -> mapOidcUser(oidcUserService.loadUser(req), req, groupsClaim, adminGroup)))
                .successHandler((req, res, authentication) -> {
                    String actor = authentication.getName();
                    if (authentication.getPrincipal() instanceof OidcUser user
                            && user.getPreferredUsername() != null) {
                        actor = user.getPreferredUsername();
                    }
                    audit.record(actor, null, "LOGIN_SUCCESS", "session", null, "OIDC login succeeded.");
                    res.sendRedirect("/");
                }))
            .logout(logout -> logout
                .logoutUrl("/api/auth/logout")
                .logoutSuccessHandler((req, res, authentication) -> {
                    String actor = authentication != null ? authentication.getName() : "anonymous";
                    audit.record(actor, null, "LOGOUT", "session", null, "User logged out.");
                    res.setStatus(HttpStatus.OK.value());
                    res.setContentType(MediaType.APPLICATION_JSON_VALUE);
                    res.getWriter().write("{\"loggedOut\":true}");
                }));
    }

    private static OidcUser mapOidcUser(
            OidcUser user, OidcUserRequest request, String groupsClaim, String adminGroup) {
        Set<GrantedAuthority> authorities = new LinkedHashSet<>(user.getAuthorities());
        authorities.addAll(extractAuthorities(user.getClaims(), groupsClaim, adminGroup));
        String nameAttribute = user.getClaims().containsKey("preferred_username") ? "preferred_username" : "sub";
        return new DefaultOidcUser(authorities, user.getIdToken(), user.getUserInfo(), nameAttribute);
    }

    private static List<String> readGroupValues(Object rawClaim) {
        List<String> values = new ArrayList<>();
        if (rawClaim instanceof Collection<?> collection) {
            for (Object item : collection) {
                if (item != null) {
                    values.add(String.valueOf(item));
                }
            }
        } else if (rawClaim instanceof String csv && !csv.isBlank()) {
            for (String part : csv.split(",")) {
                values.add(part.trim());
            }
        }
        return values;
    }
}
