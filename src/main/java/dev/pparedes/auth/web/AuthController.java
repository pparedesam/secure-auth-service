package dev.pparedes.auth.web;

import dev.pparedes.auth.application.AuthService;
import dev.pparedes.auth.domain.Role;
import dev.pparedes.auth.domain.User;
import dev.pparedes.auth.web.AuthDtos.LoginRequest;
import dev.pparedes.auth.web.AuthDtos.RefreshRequest;
import dev.pparedes.auth.web.AuthDtos.RegisterRequest;
import dev.pparedes.auth.web.AuthDtos.TokenResponse;
import dev.pparedes.auth.web.AuthDtos.UserResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Create a customer account")
    public UserResponse register(@Valid @RequestBody RegisterRequest request) {
        return toResponse(authService.register(request.email(), request.password()));
    }

    @PostMapping("/login")
    @Operation(summary = "Exchange credentials (and a TOTP code if 2FA is on) for tokens")
    public TokenResponse login(@Valid @RequestBody LoginRequest request) {
        return TokenResponse.from(authService.login(request.email(), request.password(), request.totpCode()));
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate a refresh token; reusing an old one revokes the whole session family")
    public TokenResponse refresh(@Valid @RequestBody RefreshRequest request) {
        return TokenResponse.from(authService.refresh(request.refreshToken()));
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Revoke the session family of a refresh token")
    public void logout(@Valid @RequestBody RefreshRequest request) {
        authService.logout(request.refreshToken());
    }

    static UserResponse toResponse(User user) {
        return new UserResponse(user.getId(), user.getEmail(),
                user.getRoles().stream().map(Role::name).collect(Collectors.toCollection(java.util.TreeSet::new)),
                user.isTotpEnabled());
    }
}
