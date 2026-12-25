package dev.pparedes.auth.application;

import dev.pparedes.auth.AuthProperties;
import dev.pparedes.auth.domain.Role;
import dev.pparedes.auth.domain.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import java.util.Locale;
import java.util.Set;

/** Creates the first administrator from configuration (e.g. a Kubernetes secret) if it does not exist yet. */
@Component
class BootstrapAdmin implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdmin.class);

    private final AuthProperties properties;
    private final UserRepository users;
    private final AuthService authService;

    BootstrapAdmin(AuthProperties properties, UserRepository users, AuthService authService) {
        this.properties = properties;
        this.users = users;
        this.authService = authService;
    }

    @Override
    public void run(ApplicationArguments args) {
        AuthProperties.BootstrapAdmin admin = properties.bootstrapAdmin();
        if (!admin.isConfigured() || users.existsByEmail(admin.email().trim().toLowerCase(Locale.ROOT))) {
            return;
        }
        authService.createUser(admin.email(), admin.password(), Set.of(Role.ADMIN, Role.USER));
        log.info("Bootstrap administrator created");
    }
}
