package com.statestreet.custodyshield.repository;

import com.statestreet.custodyshield.model.SqlTraceEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface SqlTraceRepository extends JpaRepository<SqlTraceEntity, Long> {
    List<SqlTraceEntity> findTop20ByOrderByTracedAtDesc();
}
