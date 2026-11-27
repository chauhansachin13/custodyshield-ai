package com.statestreet.custodyshield.repository;

import com.statestreet.custodyshield.model.RemediationTicketEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface RemediationTicketRepository extends JpaRepository<RemediationTicketEntity, Long> {
    List<RemediationTicketEntity> findTop30ByOrderByCreatedAtDesc();
    long countByStatus(String status);
}
