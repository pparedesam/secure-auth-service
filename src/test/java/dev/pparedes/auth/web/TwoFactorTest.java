package dev.pparedes.auth.web;

import com.fasterxml.jackson.databind.JsonNode;
import dev.pparedes.auth.IntegrationTestSupport;
import dev.pparedes.auth.totp.Base32;
import dev.pparedes.auth.totp.Totp;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

import java.time.Duration;
import java.util.Map;

import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class TwoFactorTest extends IntegrationTestSupport {

    private final Totp totp = Totp.standard();

    @Test
    void enrollThenRequireCodeOnLogin() throws Exception {
        String email = uniqueEmail();
        register(email);
        String access = loginOk(email).get("accessToken").asText();

        JsonNode setup = read(mvc.perform(post("/api/v1/me/2fa/setup")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + access))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.otpauthUri", startsWith("otpauth://totp/"))));
        byte[] secret = Base32.decode(setup.get("secret").asText());

        mvc.perform(post("/api/v1/me/2fa/enable")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + access)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("code", totp.generate(secret, clock.instant())))))
                .andExpect(status().isNoContent());

        login(email, PASSWORD)
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.type").value("urn:problem:auth:mfa-required"));

        clock.advance(Duration.ofSeconds(30));
        String code = totp.generate(secret, clock.instant());
        postJson("/api/v1/auth/login", Map.of("email", email, "password", PASSWORD, "totpCode", code))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty());

        // The same code cannot be replayed within its validity window.
        postJson("/api/v1/auth/login", Map.of("email", email, "password", PASSWORD, "totpCode", code))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.type").value("urn:problem:auth:invalid-mfa-code"));
    }

    @Test
    void enablingWithAWrongCodeFails() throws Exception {
        String email = uniqueEmail();
        register(email);
        String access = loginOk(email).get("accessToken").asText();
        mvc.perform(post("/api/v1/me/2fa/setup").header(HttpHeaders.AUTHORIZATION, "Bearer " + access))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/me/2fa/enable")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + access)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"000000\"}"))
                .andExpect(status().isUnauthorized());
    }
}
