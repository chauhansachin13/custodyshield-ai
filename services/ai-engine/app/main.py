"""CustodyShield AI Engine — Complete FastAPI REST Service.

Exposes ML/PyTorch inference, HuggingFace/PEFT LoRA stats, MLOps Retrain Gate,
Multi-Turn LangGraph RAG Copilot, Prompt Engineering A/B, RAG Eval,
Safe SQL Lab + Index Advisor + Tracing, RPA Automation, Security/SBOM Scanners,
Sliding-Window Rate Limiting, Chaos Circuit-Breaker Toggle, and Prometheus metrics.
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import pandas as pd
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.agents import clear_chat_history, get_chat_history, run_copilot  # noqa: E402
from app.auth import Principal, authenticate_user, create_access_token, get_current_principal, require_roles  # noqa: E402
from app.automation import create_remediation_ticket, execute_remediation_ticket, list_remediation_tickets  # noqa: E402
from app.config import settings  # noqa: E402
from app.db import (  # noqa: E402
    UnsafeSQLError,
    advise_sql_query,
    check_db_health,
    execute_safe_sql,
    get_conn,
    get_live_db_stats,
    get_sql_traces,
    log_governance_event,
)
from app.ml_inference import ml_service  # noqa: E402
from app.prompts import compare_prompt_strategies  # noqa: E402
from app.rag_engine import rag_engine  # noqa: E402
from app.rag_evaluator import evaluate_rag_pipeline  # noqa: E402
from app.security_scanner import (  # noqa: E402
    analyze_iam_posture,
    compute_compliance_scorecard,
    scan_dependencies,
    scan_iac_snippet,
    scan_iam_policy,
    scan_repo_sbom,
)
from data_pipeline.pii_governance import redact_pii_text  # noqa: E402
from ml_pipeline.drift_monitor import evaluate_drift  # noqa: E402
from ml_pipeline.retrain_pipeline import retrain_and_promote  # noqa: E402

REQUEST_COUNTER = Counter("custodyshield_http_requests_total", "Total HTTP requests", ["method", "path", "status"])
REQUEST_LATENCY = Histogram("custodyshield_http_request_duration_seconds", "HTTP request latency", ["path"])


class SlidingWindowRateLimiter:
    """In-memory sliding-window AppSec rate limiter (returns HTTP 429 on bursts)."""

    def __init__(self, max_requests: int = 300, window_seconds: float = 60.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.buckets: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        self.buckets.clear()

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        q = self.buckets[key]
        while q and (now - q[0]) > self.window_seconds:
            q.popleft()
        if len(q) >= self.max_requests:
            return False, 0
        q.append(now)
        return True, self.max_requests - len(q)


rate_limiter = SlidingWindowRateLimiter()

app = FastAPI(
    title=settings.app_name,
    version="1.1.0",
    description="Enterprise Financial Cybersecurity, ML/MLOps, SQL Tuning & Multi-Agent RAG Engine",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8090", "http://127.0.0.1:8090"],
    allow_origin_regex=r"https://.*\.(netlify\.app|onrender\.com|github\.io|azurestaticapps\.net|azurecontainerapps\.io)",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_observability_middleware(request: Request, call_next):
    req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    client_ip = request.client.host if request.client else "unknown"
    allowed, remaining = rate_limiter.check(client_ip)
    if not allowed:
        REQUEST_COUNTER.labels(request.method, request.url.path, "429").inc()
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Rate limit exceeded (AppSec sliding-window protection)."},
            headers={"X-RateLimit-Limit": str(rate_limiter.max_requests), "X-RateLimit-Remaining": "0"},
        )

    t0 = time.perf_counter()
    response: Response = await call_next(request)
    duration = time.perf_counter() - t0

    REQUEST_COUNTER.labels(request.method, request.url.path, str(response.status_code)).inc()
    REQUEST_LATENCY.labels(request.url.path).observe(duration)

    response.headers["X-Request-ID"] = req_id
    response.headers["X-RateLimit-Limit"] = str(rate_limiter.max_requests)
    response.headers["X-RateLimit-Remaining"] = str(remaining)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


# --- Request Schemas ---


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


class IngestBatchRequest(BaseModel):
    events: list[PredictEventRequest]


class CopilotRequest(BaseModel):
    question: str = Field(..., min_length=3, max_length=1500)
    incident_id: int | None = None
    session_id: str = "default-soc-session"


class SafeSQLRequest(BaseModel):
    sql: str = Field(..., min_length=6, max_length=2000)


class IncidentDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(APPROVE|FALSE_POSITIVE)$")
    comment: str = ""


class CreateTicketRequest(BaseModel):
    ticket_type: str = Field(..., pattern="^(IAM_POLICY_PATCH|CVE_VERSION_PIN|TERRAFORM_HARDENING|SQL_INDEX_DDL)$")
    target_service: str
    title: str
    artifact_diff: dict[str, Any] = Field(default_factory=dict)
    incident_id: int | None = None
    cve_id: str | None = None


class SecurityScanRequest(BaseModel):
    scan_type: str = Field(..., pattern="^(iam|terraform|dependencies)$")
    content: str = Field(..., min_length=5)


class ChaosRequest(BaseModel):
    mode: str = Field(..., pattern="^(degrade_ml|restore_ml)$")


class RedactPreviewRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000)


class ClassifyTextRequest(BaseModel):
    text: str = Field(..., min_length=5, max_length=1000)


# --- Health & Observability ---


@app.get("/health/live")
def health_live() -> dict[str, str]:
    return {"status": "alive"}


@app.get("/health/ready")
def health_ready() -> dict[str, Any]:
    db_ok, db_msg = check_db_health()
    return {
        "status": "ready" if (db_ok and ml_service.loaded) else "degraded",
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


# --- ML, PyTorch, LoRA, MLOps Drift & Retrain Gate ---


@app.post("/api/v1/ml/predict")
def predict_anomaly(
    payload: PredictEventRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN", "AUDITOR")),
) -> dict[str, Any]:
    result = ml_service.predict_event(payload.model_dump())
    log_governance_event(principal.username, principal.role, "ML_PREDICT", payload.service_name, "SUCCESS", {"score": result["anomaly_score"]})
    return result


@app.post("/api/v1/monitoring/ingest-batch")
def ingest_monitoring_batch(
    payload: IngestBatchRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN")),
) -> dict[str, Any]:
    """Score live incoming events, persist telemetry, and auto-create incidents/tickets on threats."""
    scored = []
    created_incidents = 0
    for ev in payload.events:
        ev_dict = ev.model_dump()
        res = ml_service.predict_event(ev_dict)
        if res["anomaly_score"] >= 0.65:
            with get_conn() as conn, conn.cursor() as cur:
                title = f"Live Stream {res['predicted_class']} on {ev.service_name}"
                patch = {"action": "SCOPED_CONTAINMENT", "service": ev.service_name, "user_id": ev.user_id}
                cur.execute(
                    """
                    INSERT INTO security_incidents
                    (user_id, service_name, title, severity, status, anomaly_score, predicted_class, model_version, recommended_patch)
                    VALUES (%s, %s, %s, %s, 'OPEN', %s, %s, %s, %s)
                    RETURNING incident_id;
                    """,
                    (ev.user_id, ev.service_name, title, res["severity"], res["anomaly_score"], res["predicted_class"], res["model_version"], json.dumps(patch)),
                )
                inc_id = cur.fetchone()["incident_id"]
                conn.commit()
            create_remediation_ticket(
                ticket_type="IAM_POLICY_PATCH",
                target_service=ev.service_name,
                title=f"Auto-RPA Containment for Incident #{inc_id}",
                artifact_diff=patch,
                created_by="stream-monitor",
                incident_id=inc_id,
            )
            created_incidents += 1
        scored.append({"service": ev.service_name, **res})
    log_governance_event(principal.username, principal.role, "LIVE_MONITOR_INGEST", "stream", "SUCCESS", {"events": len(payload.events), "incidents": created_incidents})
    return {"events_processed": len(scored), "incidents_created": created_incidents, "results": scored}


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


@app.post("/api/v1/ml/drift/simulate")
def simulate_feature_drift(
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN")),
) -> dict[str, Any]:
    """Simulate a production telemetry distribution shift so PSI/KS drift alerts can be verified."""
    baseline_path = settings.model_artifact_dir / "baseline_stats.json"
    parquet_path = settings.data_dir / "clean_governed_events.parquet"
    if not baseline_path.exists() or not parquet_path.exists():
        raise HTTPException(status_code=404, detail="Baseline stats or governed telemetry not found.")
    df = pd.read_parquet(parquet_path).tail(2500).copy()
    df["bytes_transferred"] = 42_000_000
    df["latency_ms"] = 1850.0
    df["privilege_delta"] = 3
    report = evaluate_drift(baseline_path, df)
    log_governance_event(principal.username, principal.role, "SIMULATE_DRIFT", "custodyshield-hybrid", report["overall_status"], {})
    return report


@app.post("/api/v1/ml/classify-text")
def classify_text_lora(
    payload: ClassifyTextRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN", "AUDITOR")),
) -> dict[str, Any]:
    res = ml_service.classify_security_text(payload.text)
    log_governance_event(principal.username, principal.role, "LORA_TEXT_CLASSIFY", res["predicted_class"], "SUCCESS", {"backend": res["backend"]})
    return res


@app.post("/api/v1/ml/retrain")
def trigger_mlops_retrain(
    principal: Principal = Depends(require_roles("SECURITY_ADMIN")),
) -> dict[str, Any]:
    parquet_path = settings.data_dir / "clean_governed_events.parquet"
    if not parquet_path.exists():
        raise HTTPException(status_code=404, detail="Governed dataset missing; run bootstrap pipeline first.")
    result = retrain_and_promote(data_parquet=parquet_path, model_dir=settings.model_artifact_dir, dsn=settings.database_url)
    ml_service.load()
    return result


@app.post("/api/v1/ops/chaos")
def simulate_production_fault(
    payload: ChaosRequest,
    principal: Principal = Depends(require_roles("SECURITY_ADMIN")),
) -> dict[str, Any]:
    """Live production problem-resolution drill: test circuit-breaker fallback and restore."""
    if payload.mode == "degrade_ml":
        ml_service.loaded = False
        ml_service.degraded_reason = "Simulated model artifact outage (Chaos Drill)"
    else:
        ml_service.load()
    log_governance_event(principal.username, principal.role, "CHAOS_DRILL", payload.mode, "SUCCESS", {"ml_loaded": ml_service.loaded})
    return {"ml_loaded": ml_service.loaded, "degraded_mode": not ml_service.loaded, "reason": ml_service.degraded_reason}


# --- Security Incidents & RPA Automation Tickets ---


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


@app.post("/api/v1/incidents/{incident_id}/reopen")
def reopen_incident(
    incident_id: int,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN")),
) -> dict[str, Any]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            UPDATE security_incidents
            SET status = 'OPEN', approved_by = NULL, updated_at = NOW()
            WHERE incident_id = %s
            RETURNING incident_id, status;
            """,
            (incident_id,),
        )
        updated = cur.fetchone()
        if not updated:
            raise HTTPException(status_code=404, detail="Incident not found")
        conn.commit()
    log_governance_event(principal.username, principal.role, "REOPEN_INCIDENT", f"incident:{incident_id}", "SUCCESS", {})
    return updated


@app.get("/api/v1/automation/tickets")
def get_automation_tickets(limit: int = 30) -> list[dict[str, Any]]:
    return list_remediation_tickets(limit)


@app.post("/api/v1/automation/tickets")
def create_ticket(
    payload: CreateTicketRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN")),
) -> dict[str, Any]:
    return create_remediation_ticket(
        ticket_type=payload.ticket_type,
        target_service=payload.target_service,
        title=payload.title,
        artifact_diff=payload.artifact_diff,
        created_by=principal.username,
        incident_id=payload.incident_id,
        cve_id=payload.cve_id,
    )


@app.post("/api/v1/automation/tickets/{ticket_id}/execute")
def execute_ticket(
    ticket_id: int,
    principal: Principal = Depends(require_roles("SECURITY_ADMIN")),
) -> dict[str, Any]:
    updated = execute_remediation_ticket(ticket_id, principal.username, principal.role)
    if not updated:
        raise HTTPException(status_code=404, detail="Remediation ticket not found")
    return updated


# --- Multi-Turn Multi-Agent RAG Copilot & Prompt Engineering ---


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
        session_id=payload.session_id,
    )
    return {
        "session_id": payload.session_id,
        "answer": state.get("final_answer", ""),
        "blocked": state.get("blocked", False),
        "generated_sql": state.get("generated_sql"),
        "sql_result": state.get("sql_result"),
        "citations": state.get("rag_docs", []),
        "recommended_patch": state.get("recommended_patch"),
        "requires_hitl": state.get("requires_hitl", False),
        "llm_provider": state.get("llm_provider_used"),
        "prompt_meta": state.get("prompt_meta", {}),
        "agent_trace": state.get("agent_trace", []),
    }


@app.get("/api/v1/copilot/history")
def copilot_history(session_id: str = "default-soc-session") -> list[dict[str, Any]]:
    return get_chat_history(session_id)


@app.delete("/api/v1/copilot/history")
def copilot_clear_history(
    session_id: str = "default-soc-session",
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN")),
) -> dict[str, Any]:
    deleted = clear_chat_history(session_id)
    return {"session_id": session_id, "deleted": deleted}


@app.get("/api/v1/prompts/ab")
def prompt_ab_comparison() -> dict[str, Any]:
    return compare_prompt_strategies()


@app.get("/api/v1/rag/evaluate")
def run_rag_evaluation() -> dict[str, Any]:
    return evaluate_rag_pipeline(top_k=3)


# --- SQL Lab, Query Traces, DB Stats & Index Advisor ---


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


@app.post("/api/v1/sql/advise")
def run_sql_advisor(
    payload: SafeSQLRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN", "AUDITOR")),
) -> dict[str, Any]:
    try:
        return advise_sql_query(payload.sql)
    except UnsafeSQLError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.get("/api/v1/sql/traces")
def list_sql_traces(limit: int = 20) -> list[dict[str, Any]]:
    return get_sql_traces(limit)


@app.get("/api/v1/sql/db-stats")
def live_db_stats() -> dict[str, Any]:
    return get_live_db_stats()


@app.get("/api/v1/sql/benchmarks")
def get_sql_benchmarks() -> dict[str, Any]:
    bench_path = settings.data_dir / "sql_benchmark.json"
    dq_path = settings.data_dir / "dq_report.json"
    return {
        "benchmark": json.loads(bench_path.read_text()) if bench_path.exists() else {},
        "data_quality": json.loads(dq_path.read_text()) if dq_path.exists() else {},
    }


# --- Cyber Posture, SBOM Dependencies, IAM & Governance ---


@app.post("/api/v1/security/scan")
def run_security_scan(
    payload: SecurityScanRequest,
    principal: Principal = Depends(require_roles("SOC_ANALYST", "SECURITY_ADMIN", "AUDITOR")),
) -> dict[str, Any]:
    if payload.scan_type == "iam":
        result = scan_iam_policy(payload.content)
    elif payload.scan_type == "terraform":
        result = scan_iac_snippet(payload.content)
    else:
        result = scan_dependencies(payload.content)
    log_governance_event(
        principal.username,
        principal.role,
        f"SCAN_{payload.scan_type.upper()}",
        "scanner",
        "SUCCESS",
        {"findings": result.get("finding_count", 0)},
    )
    return result


@app.get("/api/v1/security/iam-posture")
def iam_posture() -> dict[str, Any]:
    return analyze_iam_posture()


@app.get("/api/v1/governance/compliance-scorecard")
def compliance_scorecard() -> dict[str, Any]:
    return compute_compliance_scorecard()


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


@app.get("/api/v1/analytics/service-risk")
def analytics_service_risk() -> dict[str, Any]:
    """Self-serve business analytics from materialized view mv_service_hourly_risk & incident breakdown."""
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT service_name,
                   SUM(total_requests) AS total_requests,
                   SUM(auth_failures) AS auth_failures,
                   SUM(privilege_escalations) AS privilege_escalations,
                   ROUND(AVG(avg_latency_ms)::numeric, 2) AS avg_latency_ms,
                   MAX(max_bytes_transferred) AS max_bytes_transferred
            FROM mv_service_hourly_risk
            GROUP BY service_name
            ORDER BY total_requests DESC;
            """
        )
        services = cur.fetchall()
        for s in services:
            s["total_requests"] = int(s["total_requests"] or 0)
            s["auth_failures"] = int(s["auth_failures"] or 0)
            s["privilege_escalations"] = int(s["privilege_escalations"] or 0)
            s["avg_latency_ms"] = float(s["avg_latency_ms"] or 0.0)
            s["max_bytes_transferred"] = int(s["max_bytes_transferred"] or 0)

        cur.execute(
            """
            SELECT severity, COUNT(*) AS count
            FROM security_incidents
            GROUP BY severity;
            """
        )
        severity_dist = {r["severity"]: int(r["count"]) for r in cur.fetchall()}

        cur.execute(
            """
            SELECT predicted_class, COUNT(*) AS count
            FROM security_incidents
            GROUP BY predicted_class
            ORDER BY count DESC;
            """
        )
        class_dist = [{"predicted_class": r["predicted_class"], "count": int(r["count"])} for r in cur.fetchall()]

        cur.execute(
            """
            SELECT to_char(date_trunc('day', bucket_hour), 'MM-DD') AS day,
                   SUM(total_requests) AS total_requests,
                   SUM(auth_failures) AS auth_failures,
                   SUM(privilege_escalations) AS privilege_escalations,
                   ROUND(AVG(avg_latency_ms)::numeric, 2) AS avg_latency_ms
            FROM mv_service_hourly_risk
            GROUP BY date_trunc('day', bucket_hour)
            ORDER BY date_trunc('day', bucket_hour) ASC;
            """
        )
        daily_trend = [
            {
                "day": r["day"],
                "total_requests": int(r["total_requests"] or 0),
                "auth_failures": int(r["auth_failures"] or 0),
                "privilege_escalations": int(r["privilege_escalations"] or 0),
                "avg_latency_ms": float(r["avg_latency_ms"] or 0.0),
            }
            for r in cur.fetchall()
        ]
    return {
        "services": services,
        "severity_distribution": severity_dist,
        "class_distribution": class_dist,
        "daily_trend": daily_trend,
    }


@app.get("/api/v1/security/scan-repo-sbom")
def scan_repository_sbom() -> dict[str, Any]:
    return scan_repo_sbom()


@app.get("/api/v1/ml/registry")
def list_model_registry() -> list[dict[str, Any]]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM ml_model_registry ORDER BY created_at DESC LIMIT 20;")
        rows = cur.fetchall()
        for r in rows:
            r["created_at"] = str(r["created_at"])
        return rows


@app.post("/api/v1/governance/redact-preview")
def preview_pii_redaction(payload: RedactPreviewRequest) -> dict[str, Any]:
    redacted, hits = redact_pii_text(payload.text)
    return {"original_length": len(payload.text), "redacted_text": redacted, "redactions_applied": hits}


@app.get("/api/v1/security/scan-repo-iac")
def scan_repository_iac() -> dict[str, Any]:
    files_scanned = []
    total_findings = 0
    for tf_path in sorted(Path("infra").rglob("*.tf")):
        res = scan_iac_snippet(tf_path.read_text(), str(tf_path))
        total_findings += res["finding_count"]
        files_scanned.append(res)
    return {"files": files_scanned, "total_findings": total_findings, "compliant": total_findings == 0}
