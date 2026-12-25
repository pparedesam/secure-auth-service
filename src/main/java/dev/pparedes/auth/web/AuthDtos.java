package dev.pparedes.auth.web;

import dev.pparedes.auth.application.TokenPair;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

final class AuthDtos {

    private AuthDtos() {
    }

    record RegisterRequest(
            @NotBlank @Email @Size(max = 254) String email,
            @NotBlank @Size(min = 12, max = 72, message = "must be between 12 and 72 characters") String password) {
    }

    record LoginRequest(
            @NotBlank @Email String email,
            @NotBlank @Size(max = 72) String password,
            @Pattern(regexp = "\\d{6}", message = "must be a 6 digit code") String totpCode) {
    }

    record RefreshRequest(@NotBlank @Size(max = 128) String refreshToken) {
    }

    record TotpCodeRequest(@NotBlank @Pattern(regexp = "\\d{6}", message = "must be a 6 digit code") String code) {
    }

    record TokenResponse(String tokenType, String accessToken, Instant accessTokenExpiresAt,
                         String refreshToken, Instant refreshTokenExpiresAt) {
        static TokenResponse from(TokenPair pair) {
            return new TokenResponse("Bearer", pair.accessToken(), pair.accessTokenExpiresAt(),
                    pair.refreshToken(), pair.refreshTokenExpiresAt());
        }
    }

    record UserResponse(UUID id, String email, Set<String> roles, boolean mfaEnabled) {
    }

    record TotpSetupResponse(String secret, String otpauthUri) {
    }
}
