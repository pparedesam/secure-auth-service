package dev.pparedes.auth.application;

import dev.pparedes.auth.AuthProperties;
import dev.pparedes.auth.domain.AuthEventType;
import dev.pparedes.auth.domain.Role;
import dev.pparedes.auth.domain.User;
import dev.pparedes.auth.domain.UserRepository;
import dev.pparedes.auth.security.TokenService;
import dev.pparedes.auth.totp.Base32;
import dev.pparedes.auth.totp.Totp;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.Set;

@Service
public class AuthService {

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokenService;
    private final RefreshTokenService refreshTokens;
    private final AuditService audit;
    private final AuthProperties properties;
    private final Clock clock;
    private final Totp totp = Totp.standard();
    /** Compared against when the email is unknown, so response time does not reveal which accounts exist. */
    private final String dummyHash;

    public AuthService(UserRepository users, PasswordEncoder passwordEncoder, TokenService tokenService,
                       RefreshTokenService refreshTokens, AuditService audit, AuthProperties properties,
                       Clock clock) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.tokenService = tokenService;
        this.refreshTokens = refreshTokens;
        this.audit = audit;
        this.properties = properties;
        this.clock = clock;
        this.dummyHash = passwordEncoder.encode("not-a-real-password");
    }

    @Transactional
    public User register(String email, String password) {
        return createUser(email, password, Set.of(Role.USER));
    }

    @Transactional
    public User createUser(String email, String password, Set<Role> roles) {
        String normalized = normalize(email);
        if (users.existsByEmail(normalized)) {
            throw AuthException.emailTaken();
        }
        User user = users.save(new User(normalized, passwordEncoder.encode(password), roles, clock.instant()));
        audit.record(AuthEventType.USER_REGISTERED, user.getId(), user.getEmail(), "roles=" + roles);
        return user;
    }

    /**
     * Password (+ optional TOTP) login. Failed attempts must be persisted even though the method
     * ends with an exception, hence {@code noRollbackFor}.
     */
    @Transactional(noRollbackFor = AuthException.class)
    public TokenPair login(String email, String password, String totpCode) {
        String normalized = normalize(email);
        User user = users.findByEmail(normalized).orElse(null);
        if (user == null) {
            passwordEncoder.matches(password, dummyHash);
            audit.record(AuthEventType.LOGIN_FAILED, null, normalized, "unknown account");
            throw AuthException.invalidCredentials();
        }
        Instant now = clock.instant();
        if (user.isLocked(now)) {
            audit.record(AuthEventType.LOGIN_BLOCKED_LOCKED, user.getId(), normalized, "locked until " + user.getLockedUntil());
            throw AuthException.accountLocked();
        }
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            failAttempt(user, now, AuthEventType.LOGIN_FAILED, "bad password");
            throw AuthException.invalidCredentials();
        }
        if (user.isTotpEnabled()) {
            if (totpCode == null || totpCode.isBlank()) {
                throw AuthException.mfaRequired();
            }
            OptionalLong step = totp.verify(Base32.decode(user.getTotpSecret()), totpCode, now);
            if (step.isEmpty() || !user.acceptTotpStep(step.getAsLong())) {
                failAttempt(user, now, AuthEventType.MFA_CHALLENGE_FAILED, "bad or replayed code");
                throw AuthException.invalidMfaCode();
            }
        }
        user.registerSuccessfulLogin();
        audit.record(AuthEventType.LOGIN_SUCCEEDED, user.getId(), normalized, null);
        return issueTokens(user, refreshTokens.startFamily(user.getId()));
    }

    @Transactional(noRollbackFor = AuthException.class)
    public TokenPair refresh(String rawRefreshToken) {
        RefreshTokenService.Rotation rotation = refreshTokens.rotate(rawRefreshToken);
        User user = users.findById(rotation.userId()).orElseThrow(AuthException::invalidRefreshToken);
        return issueTokens(user, rotation.token());
    }

    @Transactional
    public void logout(String rawRefreshToken) {
        refreshTokens.revokeFamilyOf(rawRefreshToken);
    }

    private void failAttempt(User user, Instant now, AuthEventType type, String detail) {
        audit.record(type, user.getId(), user.getEmail(), detail);
        AuthProperties.Lockout lockout = properties.lockout();
        if (user.registerFailedAttempt(now, lockout.maxAttempts(), lockout.duration())) {
            audit.record(AuthEventType.ACCOUNT_LOCKED, user.getId(), user.getEmail(),
                    "locked until " + user.getLockedUntil());
        }
    }

    private TokenPair issueTokens(User user, RefreshTokenService.IssuedRefreshToken refresh) {
        TokenService.IssuedAccessToken access = tokenService.issue(user);
        return new TokenPair(access.value(), access.expiresAt(), refresh.rawValue(), refresh.expiresAt());
    }

    static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
