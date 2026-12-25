package dev.pparedes.auth.application;

import dev.pparedes.auth.AuthProperties;
import dev.pparedes.auth.domain.AuthEventType;
import dev.pparedes.auth.domain.User;
import dev.pparedes.auth.domain.UserRepository;
import dev.pparedes.auth.totp.Base32;
import dev.pparedes.auth.totp.Totp;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.util.UriUtils;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.OptionalLong;
import java.util.UUID;

@Service
public class TwoFactorService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final UserRepository users;
    private final AuditService audit;
    private final AuthProperties properties;
    private final Clock clock;
    private final Totp totp = Totp.standard();

    public TwoFactorService(UserRepository users, AuditService audit, AuthProperties properties, Clock clock) {
        this.users = users;
        this.audit = audit;
        this.properties = properties;
        this.clock = clock;
    }

    /** Generates a new 160-bit secret. 2FA stays disabled until the user proves they can produce a code. */
    @Transactional
    public Enrollment startEnrollment(UUID userId) {
        User user = users.findById(userId).orElseThrow();
        byte[] secret = new byte[20];
        RANDOM.nextBytes(secret);
        String base32 = Base32.encode(secret);
        user.startTotpEnrollment(base32);
        String issuer = properties.totp().issuer();
        String label = UriUtils.encode(issuer + ":" + user.getEmail(), StandardCharsets.UTF_8);
        String uri = "otpauth://totp/" + label + "?secret=" + base32
                + "&issuer=" + UriUtils.encode(issuer, StandardCharsets.UTF_8)
                + "&algorithm=SHA1&digits=6&period=30";
        return new Enrollment(base32, uri);
    }

    @Transactional
    public void confirmEnrollment(UUID userId, String code) {
        User user = users.findById(userId).orElseThrow();
        if (user.getTotpSecret() == null) {
            throw new AuthException(org.springframework.http.HttpStatus.CONFLICT, "mfa-not-started",
                    "Start the 2FA setup first.");
        }
        OptionalLong step = totp.verify(Base32.decode(user.getTotpSecret()), code, clock.instant());
        if (step.isEmpty() || !user.acceptTotpStep(step.getAsLong())) {
            throw AuthException.invalidMfaCode();
        }
        user.enableTotp();
        audit.record(AuthEventType.MFA_ENABLED, user.getId(), user.getEmail(), null);
    }

    public record Enrollment(String secret, String otpauthUri) {
    }
}
