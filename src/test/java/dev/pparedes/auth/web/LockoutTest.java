package dev.pparedes.auth.web;

import dev.pparedes.auth.IntegrationTestSupport;
import dev.pparedes.auth.domain.AuthEventRepository;
import dev.pparedes.auth.domain.AuthEventType;
import dev.pparedes.auth.domain.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class LockoutTest extends IntegrationTestSupport {

    @Autowired
    UserRepository users;
    @Autowired
    AuthEventRepository events;

    @Test
    void locksAccountAfterFiveFailuresEvenForTheCorrectPassword() throws Exception {
        String email = uniqueEmail();
        register(email);

        for (int i = 0; i < 5; i++) {
            login(email, "wrong-password-" + i).andExpect(status().isUnauthorized());
        }

        login(email, PASSWORD)
                .andExpect(status().isLocked())
                .andExpect(jsonPath("$.type").value("urn:problem:auth:account-locked"));

        var userId = users.findByEmail(email).orElseThrow().getId();
        assertThat(events.findByUserIdOrderByIdAsc(userId))
                .extracting(e -> e.getType())
                .contains(AuthEventType.ACCOUNT_LOCKED, AuthEventType.LOGIN_BLOCKED_LOCKED);
    }

    @Test
    void unlocksAfterTheLockDuration() throws Exception {
        String email = uniqueEmail();
        register(email);
        for (int i = 0; i < 5; i++) {
            login(email, "wrong-password").andExpect(status().isUnauthorized());
        }

        clock.advance(Duration.ofMinutes(14));
        login(email, PASSWORD).andExpect(status().isLocked());

        clock.advance(Duration.ofMinutes(2));
        login(email, PASSWORD).andExpect(status().isOk());
    }

    @Test
    void successfulLoginResetsTheFailureCounter() throws Exception {
        String email = uniqueEmail();
        register(email);
        for (int i = 0; i < 4; i++) {
            login(email, "wrong-password").andExpect(status().isUnauthorized());
        }
        login(email, PASSWORD).andExpect(status().isOk());

        login(email, "wrong-password").andExpect(status().isUnauthorized());
        login(email, PASSWORD).andExpect(status().isOk());
    }

    @Test
    void unknownEmailGetsTheSameAnswerAsAWrongPassword() throws Exception {
        login(uniqueEmail(), PASSWORD)
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.type").value("urn:problem:auth:invalid-credentials"));
    }
}
