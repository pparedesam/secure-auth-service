package dev.pparedes.auth.web;

import com.fasterxml.jackson.databind.JsonNode;
import dev.pparedes.auth.IntegrationTestSupport;
import dev.pparedes.auth.domain.AuthEventRepository;
import dev.pparedes.auth.domain.AuthEventType;
import dev.pparedes.auth.domain.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class RefreshTokenRotationTest extends IntegrationTestSupport {

    @Autowired
    AuthEventRepository events;
    @Autowired
    UserRepository users;

    @Test
    void refreshRotatesTheToken() throws Exception {
        String email = uniqueEmail();
        register(email);
        String first = loginOk(email).get("refreshToken").asText();

        JsonNode rotated = read(refresh(first).andExpect(status().isOk()));
        String second = rotated.get("refreshToken").asText();

        assertThat(second).isNotEqualTo(first);
        assertThat(rotated.get("accessToken").asText()).isNotBlank();
        refresh(second).andExpect(status().isOk());
    }

    @Test
    void reusingAConsumedTokenRevokesTheWholeFamily() throws Exception {
        String email = uniqueEmail();
        register(email);
        String stolen = loginOk(email).get("refreshToken").asText();
        String legitimate = read(refresh(stolen).andExpect(status().isOk())).get("refreshToken").asText();

        // An attacker replays the old token: rejected, and the family is burned.
        refresh(stolen)
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.type").value("urn:problem:auth:invalid-refresh-token"));

        // The legitimate client's newer token no longer works either, forcing a fresh login.
        refresh(legitimate).andExpect(status().isUnauthorized());

        var userId = users.findByEmail(email).orElseThrow().getId();
        assertThat(events.findByUserIdOrderByIdAsc(userId))
                .extracting(e -> e.getType())
                .contains(AuthEventType.REFRESH_TOKEN_REUSE_DETECTED);
    }

    @Test
    void reuseInOneFamilyDoesNotAffectOtherSessions() throws Exception {
        String email = uniqueEmail();
        register(email);
        String laptop = loginOk(email).get("refreshToken").asText();
        String phone = loginOk(email).get("refreshToken").asText();

        refresh(laptop).andExpect(status().isOk());
        refresh(laptop).andExpect(status().isUnauthorized());

        refresh(phone).andExpect(status().isOk());
    }

    @Test
    void expiredRefreshTokenIsRejected() throws Exception {
        String email = uniqueEmail();
        register(email);
        String token = loginOk(email).get("refreshToken").asText();

        clock.advance(Duration.ofDays(8));

        refresh(token).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutRevokesTheFamily() throws Exception {
        String email = uniqueEmail();
        register(email);
        String token = loginOk(email).get("refreshToken").asText();

        postJson("/api/v1/auth/logout", Map.of("refreshToken", token)).andExpect(status().isNoContent());

        refresh(token).andExpect(status().isUnauthorized());
    }

    @Test
    void unknownTokenIsRejected() throws Exception {
        refresh("does-not-exist").andExpect(status().isUnauthorized());
    }
}
