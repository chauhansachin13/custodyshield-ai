# SQL Performance Tuning Report (`EXPLAIN ANALYZE` Benchmarks)

Measured directly against local **PostgreSQL 16** on **250,000+ IAM & API audit telemetry rows**.

| Query | Before Plan | Before (ms) | After Plan | After (ms) | Speedup | Strategy |
| :--- | :--- | ---: | :--- | ---: | ---: | :--- |
| `Q1_SERVICE_TIMELINE` (Service-Scoped Security Timeline (Composite B-Tree Index)) | Limit -> Gather Merge -> Sort | 6.45 | Limit -> Index Scan (idx_audit_service_time) | 0.02 | **339.47x** | Composite B-Tree (service_name, event_time DESC) replaces Parallel Seq Scan + Sort. |
| `Q2_USER_BEHAVIOR_LOOKBACK` (User Behavioral Anomaly Lookback (Covering Index-Only Scan)) | Limit -> Gather Merge -> Sort | 5.62 | Limit -> Index Only Scan (idx_audit_user_time_covering) | 0.03 | **208.15x** | Covering index INCLUDE (action, status_code, bytes_transferred, privilege_delta, is_off_hours) eliminates heap fetches. |
| `Q3_SUSPICIOUS_PARTIAL` (High-Risk Suspicious Event Triage (Partial Index)) | Limit -> Gather Merge -> Sort | 7.14 | Limit -> Index Scan (idx_audit_suspicious_partial) | 0.02 | **396.94x** | Partial index indexes only ~3% anomalous rows instead of 100% of 250k+ rows. |
| `Q4_TIMERANGE_BRIN` (30-Day Chronological Window Aggregation (BRIN Index)) | Aggregate -> Gather Merge -> Sort | 5.81 | Aggregate -> Bitmap Heap Scan -> Bitmap Index Scan (idx_audit_event_time_brin) | 1.04 | **5.59x** | BRIN index on monotonically ordered event_time prunes 95%+ of heap pages at <100 KB index size. |

## Index Footprints & Usage (`pg_stat_user_indexes`)

| Index | Scans | Size |
| :--- | ---: | ---: |
| `idx_audit_user_time_covering` | 0 | 17 MB |
| `idx_audit_raw_payload_gin` | 0 | 14 MB |
| `idx_audit_service_time` | 0 | 9520 kB |
| `iam_audit_events_pkey` | 0 | 5496 kB |
| `idx_audit_suspicious_partial` | 0 | 432 kB |
| `idx_mv_service_hourly_risk_pk` | 0 | 152 kB |
| `idx_kb_content_trgm` | 0 | 88 kB |
| `idx_cve_desc_trgm` | 0 | 40 kB |
| `idx_audit_event_time_brin` | 0 | 24 kB |
| `users_pkey` | 250001 | 16 kB |
| `kb_documents_pkey` | 10 | 16 kB |
| `cve_vulnerabilities_pkey` | 8 | 16 kB |
| `users_username_key` | 0 | 16 kB |
| `governance_audit_log_pkey` | 0 | 16 kB |
| `ml_model_registry_model_name_version_key` | 0 | 8192 bytes |
| `ml_model_registry_pkey` | 0 | 8192 bytes |
| `security_incidents_pkey` | 0 | 8192 bytes |
| `idx_incidents_open_priority` | 0 | 8192 bytes |
