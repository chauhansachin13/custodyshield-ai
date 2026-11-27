package com.statestreet.custodyshield.repository;

import com.statestreet.custodyshield.model.IncidentEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface IncidentRepository extends JpaRepository<IncidentEntity, Long> {
    List<IncidentEntity> findTop50ByOrderByAnomalyScoreDescCreatedAtDesc();
    List<IncidentEntity> findTop50BySeverityOrderByCreatedAtDesc(String severity);
    long countByStatusIn(List<String> statuses);
    long countBySeverityAndStatusIn(String severity, List<String> statuses);
}
