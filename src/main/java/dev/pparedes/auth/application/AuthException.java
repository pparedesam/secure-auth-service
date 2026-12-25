package dev.pparedes.auth.application;

import org.springframework.http.HttpStatus;

/**
 * Base type for expected authentication failures. Each one maps to a problem detail with a stable type.
 */
public class AuthException extends RuntimeException {

    private final HttpStatus status;
    private final String type;

    public AuthException(HttpStatus status, String type, String message) {
        super(message);
        this.status = status;
        this.type = type;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getType() {
        return type;
    }

    public static AuthException invalidCredentials() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "invalid-credentials", "Invalid email or password.");
    }

    public static AuthException accountLocked() {
        return new AuthException(HttpStatus.LOCKED, "account-locked",
                "Account temporarily locked after too many failed attempts. Try again later.");
    }

    public static AuthException mfaRequired() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "mfa-required",
                "A one-time code from your authenticator app is required.");
    }

    public static AuthException invalidMfaCode() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "invalid-mfa-code", "The one-time code is not valid.");
    }

    public static AuthException invalidRefreshToken() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "invalid-refresh-token",
                "Refresh token is invalid, expired or revoked.");
    }

    public static AuthException emailTaken() {
        return new AuthException(HttpStatus.CONFLICT, "email-taken", "An account with this email already exists.");
    }
}
