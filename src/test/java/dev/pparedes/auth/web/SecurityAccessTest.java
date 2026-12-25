package dev.pparedes.auth.web;

import dev.pparedes.auth.IntegrationTestSupport;
import dev.pparedes.auth.application.AuthService;
import dev.pparedes.auth.domain.Role;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;

import java.util.Map;
import java.util.Set;

import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class SecurityAccessTest extends IntegrationTestSupport {

    @Autowired
    AuthService authService;

    @Test
    void missingTokenReturns401ProblemDetail() throws Exception {
        mvc.perform(get("/api/v1/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, startsWith("Bearer")))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.type").value("urn:problem:auth:unauthorized"));
    }

    @Test
    void tamperedTokenReturns401() throws Exception {
        String email = uniqueEmail();
        register(email);
        String token = loginOk(email).get("accessToken").asText();
        String tampered = token.substring(0, token.length() - 4) + "AAAA";

        mvc.perform(get("/api/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + tampered))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void userCanReadOwnProfileButNotAdminEndpoints() throws Exception {
        String email = uniqueEmail();
        register(email);
        String token = loginOk(email).get("accessToken").asText();

        mvc.perform(get("/api/v1/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.roles[0]").value("USER"));

        mvc.perform(get("/api/v1/admin/audit-events").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.type").value("urn:problem:auth:forbidden"));
    }

    @Test
    void adminCanReadAuditLog() throws Exception {
        String email = uniqueEmail();
        authService.createUser(email, PASSWORD, Set.of(Role.ADMIN, Role.USER));
        String token = loginOk(email).get("accessToken").asText();

        mvc.perform(get("/api/v1/admin/audit-events").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].type", hasItem("LOGIN_SUCCEEDED")));
    }

    @Test
    void jwksPublishesOnlyThePublicKey() throws Exception {
        mvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].alg").value("RS256"))
                .andExpect(jsonPath("$.keys[0].kid").exists())
                .andExpect(jsonPath("$.keys[0].d").doesNotExist());
    }

    @Test
    void invalidRegistrationReturnsValidationProblem() throws Exception {
        postJson("/api/v1/auth/register", Map.of("email", "not-an-email", "password", "short"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400));
    }

    @Test
    void duplicateEmailReturns409() throws Exception {
        String email = uniqueEmail();
        register(email);

        postJson("/api/v1/auth/register", Map.of("email", email.toUpperCase(), "password", PASSWORD))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.type").value("urn:problem:auth:email-taken"));
    }
}
