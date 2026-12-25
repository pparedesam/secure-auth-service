package dev.pparedes.auth.application;

import dev.pparedes.auth.domain.AuthEvent;
import dev.pparedes.auth.domain.AuthEventRepository;
import dev.pparedes.auth.domain.AuthEventType;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Clock;
import java.util.UUID;

/**
 * Writes the audit trail in its own transaction, so an event survives even when the
 * surrounding business transaction is rolled back.
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);

    private final AuthEventRepository repository;
    private final Clock clock;

    public AuditService(AuthEventRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(AuthEventType type, UUID userId, String email, String detail) {
        String ip = currentClientIp();
        repository.save(new AuthEvent(type, userId, email, ip, detail, clock.instant()));
        log.info("auth_event type={} userId={} ip={}", type, userId, ip);
    }

    private static String currentClientIp() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
            HttpServletRequest request = attributes.getRequest();
            return request.getRemoteAddr();
        }
        return null;
    }
}
