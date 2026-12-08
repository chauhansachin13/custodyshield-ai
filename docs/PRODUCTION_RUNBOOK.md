# Production Operations & Incident Resolution Runbook

## 1. Live Health & Observability Endpoints
* **Liveness:** `GET http://127.0.0.1:8000/health/live`
* **Readiness (Postgres + ML + RAG):** `GET http://127.0.0.1:8000/health/ready`
* **Java Middle-Tier Health:** `GET http://127.0.0.1:8090/api/gateway/health`
* **Prometheus Metrics:** `GET http://127.0.0.1:8000/metrics`

---

## 2. Playbook: PostgreSQL Latency Degradation (>100ms p95)
1. Run `SELECT pid, now() - query_start AS duration, state, query FROM pg_stat_activity WHERE state != 'idle' ORDER BY duration DESC;`
2. Inspect query plan via `POST /api/v1/sql/execute` or `python db/sql_tuning_benchmark.py`.
3. Verify `idx_audit_service_time`, `idx_audit_user_time_covering`, `idx_audit_suspicious_partial`, and `idx_audit_event_time_brin` exist and run `ANALYZE iam_audit_events;` + `REFRESH MATERIALIZED VIEW CONCURRENTLY mv_service_hourly_risk;`.

## 3. Playbook: ML Model Drift or Missing Artifacts (`degraded_mode: true`)
1. Check `GET /health/ready` and `POST /api/v1/ml/drift/check`.
2. Notice the circuit-breaker deterministic fallback continues scoring critical privilege escalations (`privilege_delta >= 2`) and exfiltrations (`bytes_transferred > 5MB`) so SOC alerting never goes blind.
3. Re-run `python ml_pipeline/train_models.py` and verify new PR-AUC/F1 in MLflow (`artifacts/mlflow.db`) before restarting FastAPI.

## 4. Playbook: External LLM Provider Outage
1. `LLMAdapter.synthesize()` enforces a 10s HTTP timeout and automatically transitions to `deterministic_grounded_local` synthesis using retrieved RAG controls (`[NIST-AC-6]`, `[OWASP-API1]`, etc.) and live SQL facts without throwing 500 errors.
2. Java Spring Boot `AiEngineClient` additionally implements gateway-level fallback messaging if `:8000` is unreachable.

## 5. Playbook: Critical IAM Anomaly or CVE (`CVSS >= 9.0`)
1. Review incident in UI (`Incidents & HITL`) or `GET /api/gateway/incidents?severity=CRITICAL`.
2. Escalate via `POST /api/gateway/incidents/{id}/escalate` (`SOC_ANALYST`).
3. Verify least-privilege IAM JSON diff and execute `POST /api/v1/incidents/{id}/decision` (`SECURITY_ADMIN` only), which logs an immutable entry to `governance_audit_log`.
