-- CustodyShield AI — SQL Performance Tuning & Indexing Strategy
-- Demonstrates BRIN, Composite B-Tree, Partial, GIN, and Materialized View optimizations
-- designed for high-volume institutional IAM & API audit telemetry.

-- 1. BRIN index on monotonically increasing event_time (tiny memory footprint, fast time-range pruning)
CREATE INDEX IF NOT EXISTS idx_audit_event_time_brin
    ON iam_audit_events USING BRIN (event_time) WITH (pages_per_range = 64);

-- 2. Composite B-Tree (service_name, event_time DESC) for service-scoped SOC timelines
CREATE INDEX IF NOT EXISTS idx_audit_service_time
    ON iam_audit_events (service_name, event_time DESC);

-- 3. Composite Covering Index for user anomaly behavioral lookback (enables Index-Only Scans)
CREATE INDEX IF NOT EXISTS idx_audit_user_time_covering
    ON iam_audit_events (user_id, event_time DESC)
    INCLUDE (action, status_code, bytes_transferred, privilege_delta, is_off_hours);

-- 4. Partial Index exclusively for suspicious/elevated events (dramatically smaller than full-table index)
CREATE INDEX IF NOT EXISTS idx_audit_suspicious_partial
    ON iam_audit_events (event_time DESC, service_name)
    WHERE privilege_delta > 0 OR status_code IN (401, 403, 500) OR bytes_transferred > 5000000;

-- 5. GIN index on JSONB payload for forensic attribute lookups
CREATE INDEX IF NOT EXISTS idx_audit_raw_payload_gin
    ON iam_audit_events USING GIN (raw_payload jsonb_path_ops);

-- 6. Partial Index on active security incidents queue
CREATE INDEX IF NOT EXISTS idx_incidents_open_priority
    ON security_incidents (severity, anomaly_score DESC, created_at DESC)
    WHERE status IN ('OPEN', 'TRIAGED', 'PENDING_APPROVAL');

-- 7. GIN trigram index for fast fuzzy CVE / RAG knowledge search
CREATE INDEX IF NOT EXISTS idx_kb_content_trgm
    ON kb_documents USING GIN (content gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_cve_desc_trgm
    ON cve_vulnerabilities USING GIN (description gin_trgm_ops);

-- 8. Materialized View for instant sub-millisecond self-serve executive KPI aggregations
CREATE MATERIALIZED VIEW IF NOT EXISTS mv_service_hourly_risk AS
SELECT
    date_trunc('hour', event_time) AS bucket_hour,
    service_name,
    COUNT(*) AS total_requests,
    COUNT(*) FILTER (WHERE status_code IN (401, 403)) AS auth_failures,
    COUNT(*) FILTER (WHERE privilege_delta > 0) AS privilege_escalations,
    ROUND(AVG(latency_ms)::numeric, 2) AS avg_latency_ms,
    MAX(bytes_transferred) AS max_bytes_transferred
FROM iam_audit_events
GROUP BY 1, 2
WITH NO DATA;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_service_hourly_risk_pk
    ON mv_service_hourly_risk (bucket_hour, service_name);

-- Refresh planner statistics after index creation
ANALYZE users;
ANALYZE iam_audit_events;
ANALYZE security_incidents;
ANALYZE cve_vulnerabilities;
ANALYZE kb_documents;
