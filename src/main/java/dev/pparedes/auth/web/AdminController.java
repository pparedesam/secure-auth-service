package dev.pparedes.auth.web;

import dev.pparedes.auth.domain.AuthEvent;
import dev.pparedes.auth.domain.AuthEventRepository;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.data.domain.PageRequest;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin")
@Tag(name = "Administration")
@SecurityRequirement(name = "bearer")
@Validated
public class AdminController {

    private final AuthEventRepository events;

    public AdminController(AuthEventRepository events) {
        this.events = events;
    }

    @GetMapping("/audit-events")
    @Operation(summary = "Most recent authentication events (ADMIN only)")
    public List<AuditEventResponse> auditEvents(@RequestParam(defaultValue = "0") @Min(0) int page,
                                                @RequestParam(defaultValue = "50") @Min(1) @Max(200) int size) {
        return events.findAllByOrderByOccurredAtDescIdDesc(PageRequest.of(page, size))
                .map(AuditEventResponse::from)
                .getContent();
    }

    record AuditEventResponse(Long id, String type, UUID userId, String email, String ipAddress, String detail,
                              Instant occurredAt) {
        static AuditEventResponse from(AuthEvent e) {
            return new AuditEventResponse(e.getId(), e.getType().name(), e.getUserId(), e.getEmail(),
                    e.getIpAddress(), e.getDetail(), e.getOccurredAt());
        }
    }
}
