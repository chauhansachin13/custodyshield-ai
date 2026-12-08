"""Integration tests for FastAPI endpoints, JWT RBAC, RPA automation, SQL advisor, chaos drill & rate limiting."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "services/ai-engine"))

from app.main import app, rate_limiter  # noqa: E402

client = TestClient(app)


def _login(username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return resp.json()["access_token"]


def test_health_and_prometheus_metrics() -> None:
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "alive"
    assert live.headers.get("X-Content-Type-Options") == "nosniff"
    assert "Content-Security-Policy" in live.headers

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["postgres"]["healthy"] is True

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "custodyshield_http_requests_total" in metrics.text


def test_rbac_sql_advisor_automation_chaos_and_rate_limit() -> None:
    analyst_tok = _login("soc_analyst", "Analyst@2026")
    auditor_tok = _login("auditor", "Auditor@2026")
    admin_tok = _login("sec_admin", "Admin@2026")

    # 1. ML inference & Chaos circuit-breaker drill
    pred = client.post(
        "/api/v1/ml/predict",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={
            "user_id": 42,
            "service_name": "custody-ledger",
            "action": "EXPORT_CLIENT_POSITIONS",
            "geo_country": "RU",
            "status_code": 200,
            "latency_ms": 980.0,
            "bytes_transferred": 48_000_000,
            "privilege_delta": 3,
            "is_off_hours": True,
        },
    )
    assert pred.status_code == 200
    assert pred.json()["is_anomaly"] is True
    assert len(pred.json()["feature_attributions"]) >= 1

    lora_cls = client.post(
        "/api/v1/ml/classify-text",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"text": "AssumeRole off-hours privilege escalation on iam-sts without MFA"},
    )
    assert lora_cls.status_code == 200
    assert lora_cls.json()["predicted_class"] == "IAM_PRIVILEGE_ESCALATION"

    lora_cve = client.post(
        "/api/v1/ml/classify-text",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"text": "CVE-2025-24813 Tomcat partial PUT deserialization RCE CVSS 9.8"},
    )
    assert lora_cve.status_code == 200
    assert lora_cve.json()["predicted_class"] == "VULNERABILITY_RCE"

    drift_sim = client.post("/api/v1/ml/drift/simulate", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert drift_sim.status_code == 200
    assert drift_sim.json()["overall_status"] == "RETRAIN_REQUIRED"

    chaos_on = client.post("/api/v1/ops/chaos", headers={"Authorization": f"Bearer {admin_tok}"}, json={"mode": "degrade_ml"})
    assert chaos_on.status_code == 200 and chaos_on.json()["degraded_mode"] is True
    fallback_pred = client.post(
        "/api/v1/ml/predict",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"service_name": "iam-sts", "action": "MODIFY_IAM_POLICY", "privilege_delta": 4, "is_off_hours": True},
    )
    assert fallback_pred.status_code == 200 and fallback_pred.json()["degraded_mode"] is True
    chaos_off = client.post("/api/v1/ops/chaos", headers={"Authorization": f"Bearer {admin_tok}"}, json={"mode": "restore_ml"})
    assert chaos_off.status_code == 200 and chaos_off.json()["degraded_mode"] is False

    # 2. Auditor RBAC denial check
    forbidden = client.post("/api/v1/ml/drift/check", headers={"Authorization": f"Bearer {auditor_tok}"})
    assert forbidden.status_code == 403

    # 3. Safe SQL Lab + Index Advisor + Traces + DB Stats
    sql_ok = client.post(
        "/api/v1/sql/execute",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"sql": "SELECT service_name, COUNT(*) AS cnt FROM iam_audit_events GROUP BY service_name"},
    )
    assert sql_ok.status_code == 200
    assert sql_ok.json()["row_count"] >= 1

    advise = client.post(
        "/api/v1/sql/advise",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"sql": "SELECT event_id FROM iam_audit_events WHERE geo_country = 'RU'"},
    )
    assert advise.status_code == 200
    assert "CREATE INDEX" in advise.json()["recommendation"]

    assert client.get("/api/v1/sql/traces").status_code == 200
    assert client.get("/api/v1/sql/db-stats").status_code == 200

    # 4. RPA Ticket Create & SECURITY_ADMIN Execute + Scorecard
    ticket = client.post(
        "/api/v1/automation/tickets",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"ticket_type": "IAM_POLICY_PATCH", "target_service": "iam-sts", "title": "Pytest IAM containment"},
    )
    assert ticket.status_code == 200
    tid = ticket.json()["ticket_id"]

    # Analyst cannot execute HITL ticket
    assert client.post(f"/api/v1/automation/tickets/{tid}/execute", headers={"Authorization": f"Bearer {analyst_tok}"}).status_code == 403
    # Admin executes HITL ticket
    executed = client.post(f"/api/v1/automation/tickets/{tid}/execute", headers={"Authorization": f"Bearer {admin_tok}"})
    assert executed.status_code == 200 and executed.json()["status"] == "EXECUTED"

    scorecard = client.get("/api/v1/governance/compliance-scorecard")
    assert scorecard.status_code == 200 and scorecard.json()["overall_score_pct"] >= 60.0

    ana = client.get("/api/v1/analytics/service-risk")
    assert ana.status_code == 200 and len(ana.json()["daily_trend"]) >= 1
    assert client.get("/api/v1/ml/registry").status_code == 200
    sbom = client.get("/api/v1/security/scan-repo-sbom")
    assert sbom.status_code == 200 and sbom.json()["total_packages"] >= 1
    iac_res = client.get("/api/v1/security/scan-repo-iac")
    assert iac_res.status_code == 200 and iac_res.json()["compliant"] is True
    redact_res = client.post("/api/v1/governance/redact-preview", json={"text": "Email alice@statestreet.com SSN 123-45-6789"})
    assert redact_res.status_code == 200 and redact_res.json()["redactions_applied"] == 2

    # 5. Live Monitoring Batch Ingestion
    batch = client.post(
        "/api/v1/monitoring/ingest-batch",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={
            "events": [
                {
                    "user_id": 42,
                    "service_name": "swift-gateway",
                    "action": "EXPORT_CLIENT_POSITIONS",
                    "geo_country": "RU",
                    "status_code": 200,
                    "latency_ms": 1100.0,
                    "bytes_transferred": 55_000_000,
                    "privilege_delta": 3,
                    "is_off_hours": True,
                }
            ]
        },
    )
    assert batch.status_code == 200 and batch.json()["incidents_created"] >= 1

    # 6. Sliding-Window Rate Limiter enforces HTTP 429
    old_max = rate_limiter.max_requests
    try:
        rate_limiter.reset()
        rate_limiter.max_requests = 2
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/live").status_code == 429
    finally:
        rate_limiter.max_requests = old_max
        rate_limiter.reset()
