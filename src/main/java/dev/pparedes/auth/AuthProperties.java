package dev.pparedes.auth;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.io.Resource;

import java.time.Duration;

@ConfigurationProperties(prefix = "auth")
public record AuthProperties(Jwt jwt, Lockout lockout, Totp totp, BootstrapAdmin bootstrapAdmin) {

    public AuthProperties {
        jwt = jwt != null ? jwt : new Jwt(null, null, null, null, null);
        lockout = lockout != null ? lockout : new Lockout(0, null);
        totp = totp != null ? totp : new Totp(null);
        bootstrapAdmin = bootstrapAdmin != null ? bootstrapAdmin : new BootstrapAdmin(null, null);
    }

    /**
     * @param issuer          value of the {@code iss} claim
     * @param accessTokenTtl  lifetime of access tokens (keep short, they cannot be revoked)
     * @param refreshTokenTtl lifetime of a refresh token family member
     * @param privateKey      optional PKCS#8 PEM; when absent a key pair is generated at startup
     * @param publicKey       optional X.509 PEM matching {@code privateKey}
     */
    public record Jwt(String issuer, Duration accessTokenTtl, Duration refreshTokenTtl,
                      Resource privateKey, Resource publicKey) {
        public Jwt {
            issuer = issuer != null ? issuer : "secure-auth-service";
            accessTokenTtl = accessTokenTtl != null ? accessTokenTtl : Duration.ofMinutes(15);
            refreshTokenTtl = refreshTokenTtl != null ? refreshTokenTtl : Duration.ofDays(7);
        }
    }

    public record Lockout(int maxAttempts, Duration duration) {
        public Lockout {
            maxAttempts = maxAttempts > 0 ? maxAttempts : 5;
            duration = duration != null ? duration : Duration.ofMinutes(15);
        }
    }

    public record Totp(String issuer) {
        public Totp {
            issuer = issuer != null ? issuer : "Customer Portal";
        }
    }

    public record BootstrapAdmin(String email, String password) {
        public boolean isConfigured() {
            return email != null && !email.isBlank() && password != null && !password.isBlank();
        }
    }
}
