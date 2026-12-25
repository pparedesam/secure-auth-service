package dev.pparedes.auth.domain;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface AuthEventRepository extends JpaRepository<AuthEvent, Long> {

    Page<AuthEvent> findAllByOrderByOccurredAtDescIdDesc(Pageable pageable);

    List<AuthEvent> findByUserIdOrderByIdAsc(UUID userId);
}
