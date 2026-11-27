"""CustodyShield AI Engine — FastAPI REST Service.

Exposes ML/PyTorch inference, LangGraph Multi-Agent RAG Copilot,
RAG evaluation suite, Safe SQL Lab & Index Benchmarks, Security Scanners,
Prometheus metrics, and RBAC-protected HITL incident governance.
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import pandas as pd
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.agents import run_copilot  # noqa: E402
from app.auth import Principal, authenticate_user, create_access_token, get_current_principal, require_roles  # noqa: E402
from app.config import settings  # noqa: E402
from app.db import UnsafeSQLError, check_db_health, execute_safe_sql, get_conn, log_governance_event  # noqa: E402
from app.ml_inference import ml_service  # noqa: E402
from app.rag_engine import rag_engine  # noqa: E402
from app.rag_evaluator import evaluate_rag_pipeline  # noqa: E402
from app.security_scanner import scan_iac_snippet, scan_iam_policy  # noqa: E402
from ml_pipeline.drift_monitor import evaluate_drift  # noqa: E402

REQUEST_COUNTER = Counter("custodyshield_http_requests_total", "Total HTTP requests", ["method", "path", "status"])
REQUEST_LATENCY = Histogram("custodyshield_http_request_duration_seconds", "HTTP request latency", ["path"])

app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="Enterprise Financial Cybersecurity, ML/MLOps, SQL Tuning & Multi-Agent RAG Engine",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8080"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_observability_middleware(request: Request, call_next):
    req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    t0 = time.perf_counter()
    response: Response = await call_next(request)
    duration = time.perf_counter() - t0

    REQUEST_COUNTER.labels(request.method, request.url.path, str(response.status_code)).inc()
    REQUEST_LATENCY.labels(request.url.path).observe(duration)

    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


# --- Request / Response Schemas ---


class LoginRequest(BaseModel):
    username: str
    password: str


class PredictEventRequest(BaseModel):
    user_id: int = 42
    service_name: str = "custody-ledger"
    action: str = "EXPORT_CLIENT_POSITIONS"
    geo_country: str = "RU"
    status_code: int = 200
    latency_ms: float = 980.0
    bytes_transferred: int = 48_000_000
    privilege_delta: int = 3
    is_off_hours: bool = True


class CopilotRequest(BaseModel):
    question: str = Field(..., min_length=3, max_length=1500)
    incident_id: int | None = None


class SafeSQLRequest(BaseModel):
    sql: str = Field(..., min_length=6, max_length=2000)


class IncidentDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVE|FALSE_POSITIVE)$")
    comment: str = ""


class SecurityScanRequest(BaseModel):
    scan_type: str = Field(..., pattern="^(iam|terraform)$")
    content: str = Field(..., min_length=5)


# --- Health & Observability ---


@app.get("/health/live")
def health_live() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health/ready")
def health_ready() -> dict[str, Any]:
    db_ok, db_msg = check_db_health()
    return {
        "status": "ready" if db_ok else "degraded",
        "postgres": {"healthy": db_ok, "detail": db_msg},
        "ml_models_loaded": ml_service.loaded,
        "degraded_mode": not ml_service.loaded,
        "rag_documents_indexed": len(rag_engine.docs),
    }


@app.get("/metrics")
def prometheus_metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


# --- Auth & RBAC ---


@app.post("/api/v1/auth/login")
def login(payload: LoginRequest) -> dict[str, Any]:
    principal = authenticate_user(payload.username, payload.password)
    if not principal:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    token = create_access_token(principal)
    log_governance_event(principal.username, principal.role, "LOGIN", "auth", "SUCCESS", {})
    return {"access_token": token, "token_type": "bearer", "user": principal.model_dump()}  # nosec B105


@app.get("/api/v1/auth/me")
def me(principal: Principal = Depends(get_current_principal)) -> Principal:
    return principal


# --- ML, PyTorch, LoRA & MLOps Drift ---


@app.post("/api/v1/ml/predict")
def predict_anomaly(
    payload: PredictEventRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN", "AUDITOR")),
) -> dict[str, Any]:
    result = ml_service.predict_event(payload.model_dump())
    log_governance_event(principal.username, principal.role, "ML_PREDICT", payload.service_name, "SUCCESS", {"score": result["anomaly_score"]})
    return result


@app.get("/api/v1/ml/metrics")
def get_ml_metrics() -> dict[str, Any]:
    drift_path = settings.model_artifact_dir / "drift_report.json"
    drift_data = json.loads(drift_path.read_text()) if drift_path.exists() else {}
    return {
        "hybrid_models": ml_service.metrics,
        "transformer_lora": ml_service.lora_metrics,
        "drift_status": drift_data,
        "ml_loaded": ml_service.loaded,
    }


@app.post("/api/v1/ml/drift/check")
def run_live_drift_check(
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN")),
) -> dict[str, Any]:
    baseline_path = settings.model_artifact_dir / "baseline_stats.json"
    parquet_path = settings.data_dir / "clean_governed_events.parquet"
    if not baseline_path.exists() or not parquet_path.exists():
        raise HTTPException(status_code=404, detail="Baseline stats or governed telemetry not found; run bootstrap pipeline first.")
    df = pd.read_parquet(parquet_path).tail(5000)
    report = evaluate_drift(baseline_path, df)
    log_governance_event(principal.username, principal.role, "MLOPS_DRIFT_CHECK", "custodyshield-hybrid", report["overall_status"], {})
    return report


# --- Security Incidents & HITL Governance ---


@app.get("/api/v1/incidents")
def list_incidents(limit: int = 30) -> list[dict[str, Any]]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT i.incident_id, i.created_at, i.service_name, i.title, i.severity,
                   i.status, i.anomaly_score, i.predicted_class, i.model_version,
                   i.recommended_patch, i.approved_by, u.username, u.department
            FROM security_incidents i
            LEFT JOIN users u ON i.user_id = u.user_id
            ORDER BY i.anomaly_score DESC, i.created_at DESC
            LIMIT %s;
            """,
            (min(max(limit, 1), 100),),
        )
        rows = cur.fetchall()
        for r in rows:
            r["created_at"] = str(r["created_at"])
        return rows


@app.post("/api/v1/incidents/{incident_id}/decision")
def decide_incident(
    incident_id: int,
    payload: IncidentDecisionRequest,
    principal: Principal = Depends(require_roles("SECURITY_ADMIN")),
) -> dict[str, Any]:
    new_status = "RESOLVED" if payload.decision == "APPROVE" else "FALSE_POSITIVE"
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            UPDATE security_incidents
            SET status = %s, approved_by = %s, updated_at = NOW()
            WHERE incident_id = %s
            RETURNING incident_id, status, approved_by;
            """,
            (new_status, principal.username, incident_id),
        )
        updated = cur.fetchone()
        if not updated:
            raise HTTPException(status_code=404, detail="Incident not found")
        conn.commit()

    log_governance_event(
        principal.username,
        principal.role,
        f"HITL_{payload.decision}",
        f"incident:{incident_id}",
        "SUCCESS",
        {"comment": payload.comment},
    )
    return updated


# --- Multi-Agent RAG Copilot & Evaluation ---


@app.post("/api/v1/copilot/query")
def query_copilot(
    payload: CopilotRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN", "AUDITOR")),
) -> dict[str, Any]:
    state = run_copilot(
        question=payload.question,
        actor=principal.username,
        actor_role=principal.role,
        incident_id=payload.incident_id,
    )
    return {
        "answer": state.get("final_answer", ""),
        "blocked": state.get("blocked", False),
        "generated_sql": state.get("generated_sql"),
        "sql_result": state.get("sql_result"),
        "citations": state.get("rag_docs", []),
        "recommended_patch": state.get("recommended_patch"),
        "requires_hitl": state.get("requires_hitl", False),
        "llm_provider": state.get("llm_provider_used"),
        "agent_trace": state.get("agent_trace", []),
    }


@app.get("/api/v1/rag/evaluate")
def run_rag_evaluation() -> dict[str, Any]:
    return evaluate_rag_pipeline(top_k=3)


# --- SQL Lab & Performance Benchmarks ---


@app.post("/api/v1/sql/execute")
def run_safe_sql(
    payload: SafeSQLRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN", "AUDITOR")),
) -> dict[str, Any]:
    try:
        return execute_safe_sql(payload.sql, actor=principal.username, actor_role=principal.role)
    except UnsafeSQLError as exc:
        log_governance_event(principal.username, principal.role, "SAFE_SQL_BLOCKED", "postgres", "BLOCKED", {"reason": str(exc)})
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.get("/api/v1/sql/benchmarks")
def get_sql_benchmarks() -> dict[str, Any]:
    bench_path = settings.data_dir / "sql_benchmark.json"
    dq_path = settings.data_dir / "dq_report.json"
    return {
        "benchmark": json.loads(bench_path.read_text()) if bench_path.exists() else {},
        "data_quality": json.loads(dq_path.read_text()) if dq_path.exists() else {},
    }


# --- Cyber Posture & CVE Scanners ---


@app.post("/api/v1/security/scan")
def run_security_scan(
    payload: SecurityScanRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN", "AUDITOR")),
) -> dict[str, Any]:
    result = scan_iam_policy(payload.content) if payload.scan_type == "iam" else scan_iac_snippet(payload.content)
    log_governance_event(principal.username, principal.role, f"SCAN_{payload.scan_type.upper()}", "scanner", "SUCCESS", {"findings": result.get("finding_count", 0)})
    return result


@app.get("/api/v1/cves")
def list_cves() -> list[dict[str, Any]]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM cve_vulnerabilities ORDER BY cvss_score DESC;")
        rows = cur.fetchall()
        for r in rows:
            r["detected_at"] = str(r["detected_at"])
        return rows


@app.get("/api/v1/governance/audit")
def list_governance_audit(limit: int = 30) -> list[dict[str, Any]]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM governance_audit_log ORDER BY occurred_at DESC LIMIT %s;", (min(max(limit, 1), 100),))
        rows = cur.fetchall()
        for r in rows:
            r["occurred_at"] = str(r["occurred_at"])
        return rows
