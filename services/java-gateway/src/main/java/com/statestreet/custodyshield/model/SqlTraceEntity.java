package com.statestreet.custodyshield.model;

import jakarta.persistence.*;
import java.time.OffsetDateTime;

@Entity
@Table(name = "sql_query_traces")
public class SqlTraceEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "trace_id")
    private Long traceId;

    @Column(name = "traced_at", nullable = false)
    private OffsetDateTime tracedAt;

    @Column(name = "actor", nullable = false)
    private String actor;

    @Column(name = "sql_text", nullable = false)
    private String sqlText;

    @Column(name = "plan_node", nullable = false)
    private String planNode;

    @Column(name = "execution_time_ms", nullable = false)
    private Float executionTimeMs;

    @Column(name = "total_cost", nullable = false)
    private Float totalCost;

    @Column(name = "rows_returned", nullable = false)
    private Integer rowsReturned;

    @Column(name = "index_recommendation")
    private String indexRecommendation;

    public Long getTraceId() { return traceId; }
    public OffsetDateTime getTracedAt() { return tracedAt; }
    public String getActor() { return actor; }
    public String getSqlText() { return sqlText; }
    public String getPlanNode() { return planNode; }
    public Float getExecutionTimeMs() { return executionTimeMs; }
    public Float getTotalCost() { return totalCost; }
    public Integer getRowsReturned() { return rowsReturned; }
    public String getIndexRecommendation() { return indexRecommendation; }
}
