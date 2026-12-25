package dev.pparedes.auth.application;

import dev.pparedes.auth.AuthProperties;
import dev.pparedes.auth.domain.AuthEventType;
import dev.pparedes.auth.domain.RefreshToken;
import dev.pparedes.auth.domain.RefreshTokenRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

/**
 * Opaque refresh tokens with rotation and reuse detection.
 * <p>
 * The raw token is returned to the client exactly once; only its SHA-256 hash is persisted, so a
 * database leak does not leak usable tokens. A high-entropy random value does not need a slow hash.
 */
@Service
public class RefreshTokenService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final RefreshTokenRepository repository;
    private final AuditService audit;
    private final AuthProperties properties;
    private final Clock clock;

    public RefreshTokenService(RefreshTokenRepository repository, AuditService audit,
                               AuthProperties properties, Clock clock) {
        this.repository = repository;
        this.audit = audit;
        this.properties = properties;
        this.clock = clock;
    }

    /** Starts a new token family, e.g. after a password login. */
    @Transactional
    public IssuedRefreshToken startFamily(UUID userId) {
        return issue(userId, UUID.randomUUID());
    }

    /**
     * Consumes a refresh token and returns its successor in the same family.
     * If the presented token was already consumed, the whole family is revoked.
     */
    @Transactional(noRollbackFor = AuthException.class)
    public Rotation rotate(String rawToken) {
        RefreshToken current = repository.findByTokenHash(hash(rawToken))
                .orElseThrow(AuthException::invalidRefreshToken);
        Instant now = clock.instant();
        if (current.isConsumedOrRevoked()) {
            int revoked = repository.revokeFamily(current.getFamilyId());
            audit.record(AuthEventType.REFRESH_TOKEN_REUSE_DETECTED, current.getUserId(), null,
                    "family=" + current.getFamilyId() + " revoked=" + revoked);
            throw AuthException.invalidRefreshToken();
        }
        if (current.isExpired(now)) {
            current.revoke();
            throw AuthException.invalidRefreshToken();
        }
        IssuedRefreshToken next = issue(current.getUserId(), current.getFamilyId());
        current.replaceWith(next.entity());
        audit.record(AuthEventType.TOKEN_REFRESHED, current.getUserId(), null, "family=" + current.getFamilyId());
        return new Rotation(current.getUserId(), next);
    }

    /** Revokes the family of the given token (logout). Unknown tokens are ignored to avoid an oracle. */
    @Transactional
    public void revokeFamilyOf(String rawToken) {
        repository.findByTokenHash(hash(rawToken)).ifPresent(token -> {
            repository.revokeFamily(token.getFamilyId());
            audit.record(AuthEventType.LOGOUT, token.getUserId(), null, "family=" + token.getFamilyId());
        });
    }

    private IssuedRefreshToken issue(UUID userId, UUID familyId) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Instant now = clock.instant();
        RefreshToken entity = new RefreshToken(userId, familyId, hash(raw), now,
                now.plus(properties.jwt().refreshTokenTtl()));
        repository.save(entity);
        return new IssuedRefreshToken(raw, entity);
    }

    static String hash(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(rawToken.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    public record IssuedRefreshToken(String rawValue, RefreshToken entity) {
        public Instant expiresAt() {
            return entity.getExpiresAt();
        }
    }

    public record Rotation(UUID userId, IssuedRefreshToken token) {
    }
}
