package dev.pparedes.auth.web;

import dev.pparedes.auth.application.TwoFactorService;
import dev.pparedes.auth.domain.UserRepository;
import dev.pparedes.auth.web.AuthDtos.TotpCodeRequest;
import dev.pparedes.auth.web.AuthDtos.TotpSetupResponse;
import dev.pparedes.auth.web.AuthDtos.UserResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/me")
@Tag(name = "Current user")
@SecurityRequirement(name = "bearer")
public class MeController {

    private final UserRepository users;
    private final TwoFactorService twoFactor;

    public MeController(UserRepository users, TwoFactorService twoFactor) {
        this.users = users;
        this.twoFactor = twoFactor;
    }

    @GetMapping
    @Operation(summary = "Profile of the authenticated user")
    public UserResponse me(@AuthenticationPrincipal Jwt jwt) {
        return users.findById(UUID.fromString(jwt.getSubject()))
                .map(AuthController::toResponse)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    @PostMapping("/2fa/setup")
    @Operation(summary = "Start TOTP enrollment; returns the secret and an otpauth:// URI for a QR code")
    public TotpSetupResponse setup(@AuthenticationPrincipal Jwt jwt) {
        TwoFactorService.Enrollment enrollment = twoFactor.startEnrollment(UUID.fromString(jwt.getSubject()));
        return new TotpSetupResponse(enrollment.secret(), enrollment.otpauthUri());
    }

    @PostMapping("/2fa/enable")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Confirm enrollment with a valid code; 2FA is required on next logins")
    public void enable(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody TotpCodeRequest request) {
        twoFactor.confirmEnrollment(UUID.fromString(jwt.getSubject()), request.code());
    }
}
