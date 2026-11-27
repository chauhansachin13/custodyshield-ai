package com.statestreet.custodyshield.repository;

import com.statestreet.custodyshield.model.CveEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface CveRepository extends JpaRepository<CveEntity, String> {
    List<CveEntity> findAllByOrderByCvssScoreDesc();
    long countByStatus(String status);
}
