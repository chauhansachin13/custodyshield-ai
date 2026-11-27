"""Integration tests for FastAPI endpoints, JWT RBAC enforcement, and Prometheus metrics."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "services/ai-engine"))

from app.main import app  # noqa: E402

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

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["postgres"]["healthy"] is True

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "custodyshield_http_requests_total" in metrics.text


def test_rbac_enforcement_and_ml_predict() -> None:
    analyst_tok = _login("soc_analyst", "Analyst@2026")
    auditor_tok = _login("auditor", "Auditor@2026")
    admin_tok = _login("sec_admin", "Admin@2026")

    # ML inference succeeds for authenticated analyst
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

    # Auditor cannot run MLOps drift trigger (403 Forbidden)
    forbidden = client.post(
        "/api/v1/ml/drift/check",
        headers={"Authorization": f"Bearer {auditor_tok}"},
    )
    assert forbidden.status_code == 403

    # Safe SQL Lab allows SELECT and blocks DDL
    sql_ok = client.post(
        "/api/v1/sql/execute",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"sql": "SELECT service_name, COUNT(*) AS cnt FROM iam_audit_events GROUP BY service_name"},
    )
    assert sql_ok.status_code == 200
    assert sql_ok.json()["row_count"] >= 1

    sql_bad = client.post(
        "/api/v1/sql/execute",
        headers={"Authorization": f"Bearer {analyst_tok}"},
        json={"sql": "DROP TABLE users"},
    )
    assert sql_bad.status_code == 400

    # Incidents list + HITL RBAC gate (only SECURITY_ADMIN can approve)
    inc_list = client.get("/api/v1/incidents")
    assert inc_list.status_code == 200
    if inc_list.json():
        inc_id = inc_list.json()[0]["incident_id"]
        analyst_approve = client.post(
            f"/api/v1/incidents/{inc_id}/decision",
            headers={"Authorization": f"Bearer {analyst_tok}"},
            json={"decision": "APPROVE", "comment": "attempt"},
        )
        assert analyst_approve.status_code == 403

        admin_approve = client.post(
            f"/api/v1/incidents/{inc_id}/decision",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"decision": "APPROVE", "comment": "verified least-privilege diff"},
        )
        assert admin_approve.status_code == 200
        assert admin_approve.json()["status"] == "RESOLVED"
