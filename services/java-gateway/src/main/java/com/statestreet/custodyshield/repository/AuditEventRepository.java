package com.statestreet.custodyshield.repository;

import com.statestreet.custodyshield.model.AuditEventEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface AuditEventRepository extends JpaRepository<AuditEventEntity, Long> {
    List<AuditEventEntity> findTop50ByOrderByOccurredAtDesc();
}
