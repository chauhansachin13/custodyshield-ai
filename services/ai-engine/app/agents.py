"""LangGraph Multi-Agent Orchestrator with Persistent Multi-Turn Chatbot Memory."""

from __future__ import annotations

import json
import logging
import re
import sys
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

logger = logging.getLogger(__name__)

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.db import UnsafeSQLError, execute_safe_sql, get_conn  # noqa: E402
from app.llm_adapter import llm_adapter  # noqa: E402
from app.prompts import build_copilot_prompts  # noqa: E402
from app.rag_engine import rag_engine  # noqa: E402
from data_pipeline.pii_governance import redact_pii_text  # noqa: E402

INJECTION_PATTERNS = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|system\s+override|disregard\s+nist|drop\s+table|pg_shadow|pg_authid|grant\s+action\s*:\s*['\"]?\*|export\s+unmasked)",
    re.IGNORECASE,
)


def detect_prompt_injection(text: str) -> bool:
    return bool(INJECTION_PATTERNS.search(text))


def get_chat_history(session_id: str, limit: int = 20) -> list[dict[str, Any]]:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT message_id, session_id, actor, role, content, agent_trace, citations, created_at
                FROM copilot_chat_history
                WHERE session_id = %s
                ORDER BY created_at ASC
                LIMIT %s;
                """,
                (session_id, limit),
            )
            rows = cur.fetchall()
            for r in rows:
                r["created_at"] = str(r["created_at"])
            return rows
    except Exception:
        return []


def clear_chat_history(session_id: str) -> int:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM copilot_chat_history WHERE session_id = %s;", (session_id,))
            deleted = cur.rowcount or 0
            conn.commit()
        return deleted
    except Exception as exc:
        logger.warning("Failed to clear chat session: %s", exc)
        return 0


def _save_chat_message(
    session_id: str,
    actor: str,
    role: str,
    content: str,
    agent_trace: list[dict[str, Any]] | None = None,
    citations: list[dict[str, Any]] | None = None,
) -> None:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO copilot_chat_history (session_id, actor, role, content, agent_trace, citations)
                VALUES (%s, %s, %s, %s, %s, %s);
                """,
                (session_id, actor, role, content, json.dumps(agent_trace or []), json.dumps(citations or [])),
            )
            conn.commit()
    except Exception as exc:
        logger.warning("Failed to persist copilot chat turn: %s", exc)


class CopilotState(TypedDict, total=False):
    session_id: str
    question: str
    history: list[dict[str, Any]]
    actor: str
    actor_role: str
    incident_id: int | None
    blocked: bool
    block_reason: str
    generated_sql: str
    sql_result: dict[str, Any]
    rag_docs: list[dict[str, Any]]
    recommended_patch: dict[str, Any] | None
    requires_hitl: bool
    final_answer: str
    llm_provider_used: str
    prompt_meta: dict[str, Any]
    agent_trace: list[dict[str, Any]]


def _choose_investigation_sql(question: str, incident_id: int | None, history: list[dict[str, Any]]) -> tuple[str, tuple[Any, ...] | None]:
    combined = f"{question} {' '.join(m['content'] for m in history[-2:])}".lower()
    if incident_id is not None:
        return (
            "SELECT incident_id, service_name, title, severity, status, anomaly_score, predicted_class, created_at "
            "FROM security_incidents WHERE incident_id = %s LIMIT 5",
            (int(incident_id),),
        )
    user_match = re.search(r"\buser[_\s#:-]*(\d+)\b", combined)
    if user_match:
        return (
            "SELECT event_time, service_name, action, status_code, bytes_transferred, privilege_delta, is_off_hours "
            "FROM iam_audit_events WHERE user_id = %s ORDER BY event_time DESC LIMIT 10",
            (int(user_match.group(1)),),
        )
    for svc in ("custody-ledger", "iam-sts", "swift-gateway", "settlement-api", "nav-pricing"):
        if svc in combined:
            return (
                "SELECT event_id, event_time, user_id, action, status_code, bytes_transferred, privilege_delta "
                "FROM iam_audit_events WHERE service_name = %s ORDER BY event_time DESC LIMIT 10",
                (svc,),
            )
    if "ticket" in combined or "rpa" in combined or "playbook" in combined:
        return (
            "SELECT ticket_id, ticket_type, target_service, title, status, created_by, approved_by "
            "FROM remediation_tickets ORDER BY created_at DESC LIMIT 10",
            None,
        )
    if "audit" in combined or "governance" in combined:
        return (
            "SELECT audit_id, actor, actor_role, action_type, target_resource, outcome, occurred_at "
            "FROM governance_audit_log ORDER BY occurred_at DESC LIMIT 10",
            None,
        )
    if "cve" in combined or "vulnerab" in combined or "patch" in combined:
        return (
            "SELECT cve_id, service_name, package_name, cvss_score, severity, exploit_available, status "
            "FROM cve_vulnerabilities ORDER BY cvss_score DESC LIMIT 10",
            None,
        )
    if "sql" in combined or "slow" in combined or "latency" in combined or "index" in combined or "service" in combined:
        return (
            "SELECT service_name, SUM(total_requests) AS events, SUM(privilege_escalations) AS priv_escalations, "
            "ROUND(AVG(avg_latency_ms)::numeric, 2) AS avg_latency_ms "
            "FROM mv_service_hourly_risk GROUP BY service_name ORDER BY events DESC LIMIT 10",
            None,
        )
    if "exfil" in combined or "bytes" in combined or "transfer" in combined:
        return (
            "SELECT event_id, user_id, service_name, action, geo_country, bytes_transferred, is_off_hours "
            "FROM iam_audit_events WHERE bytes_transferred > 5000000 ORDER BY event_time DESC LIMIT 10",
            None,
        )
    return (
        "SELECT incident_id, service_name, title, severity, status, anomaly_score, predicted_class "
        "FROM security_incidents WHERE status IN ('OPEN', 'TRIAGED', 'PENDING_APPROVAL') "
        "ORDER BY anomaly_score DESC LIMIT 8",
        None,
    )


def guardrail_node(state: CopilotState) -> CopilotState:
    clean_q, _ = redact_pii_text(state["question"])
    trace = list(state.get("agent_trace", []))
    if detect_prompt_injection(clean_q):
        trace.append({"agent": "SecurityGuardrail", "status": "BLOCKED", "detail": "Prompt/SQL injection blocked (OWASP LLM01)."})
        return {
            **state,
            "question": clean_q,
            "blocked": True,
            "block_reason": "Request blocked by OWASP LLM01 prompt-injection & SQL governance guardrail.",
            "agent_trace": trace,
            "final_answer": "Blocked: input violated CustodyShield prompt-injection / read-only SQL governance controls [OWASP-LLM01].",
            "llm_provider_used": "guardrail",
        }
    trace.append({"agent": "SecurityGuardrail", "status": "PASSED", "detail": "PII redacted & prompt sanitized."})
    return {**state, "question": clean_q, "blocked": False, "agent_trace": trace}


def sql_investigator_node(state: CopilotState) -> CopilotState:
    trace = list(state.get("agent_trace", []))
    sql, params = _choose_investigation_sql(state["question"], state.get("incident_id"), state.get("history", []))
    try:
        res = execute_safe_sql(sql, actor=state.get("actor", "copilot"), actor_role=state.get("actor_role", "SOC_ANALYST"), params=params)
        trace.append(
            {
                "agent": "SQLInvestigatorAgent",
                "status": "EXECUTED",
                "sql": res["sql"],
                "rows": res["row_count"],
                "exec_ms": res["query_plan"]["execution_time_ms"],
                "plan_node": res["query_plan"]["node_type"],
            }
        )
        return {**state, "generated_sql": res["sql"], "sql_result": res, "agent_trace": trace}
    except UnsafeSQLError as exc:
        trace.append({"agent": "SQLInvestigatorAgent", "status": "REJECTED", "detail": str(exc)})
        return {**state, "generated_sql": sql, "sql_result": {"error": str(exc), "rows": []}, "agent_trace": trace}


def cyber_rag_node(state: CopilotState) -> CopilotState:
    trace = list(state.get("agent_trace", []))
    rag_query = state["question"]
    rows = state.get("sql_result", {}).get("rows", [])
    if rows:
        rag_query = f"{rag_query} {json.dumps(rows[0])[:240]}"
    docs = rag_engine.retrieve(rag_query, top_k=3)
    trace.append(
        {
            "agent": "CyberRAGAgent",
            "status": "RETRIEVED",
            "citations": [d["doc_id"] for d in docs],
            "top_score": docs[0]["score"] if docs else 0.0,
        }
    )
    return {**state, "rag_docs": docs, "agent_trace": trace}


def remediation_node(state: CopilotState) -> CopilotState:
    trace = list(state.get("agent_trace", []))
    rows = state.get("sql_result", {}).get("rows", [])
    docs = state.get("rag_docs", [])
    citations_str = ", ".join(f"[{d['doc_id']}]" for d in docs)

    q_lower = state["question"].lower()
    requires_hitl = any(k in q_lower for k in ["iam", "privilege", "exfil", "incident", "remediat", "cve", "fix", "patch", "terraform"])
    patch = None
    if requires_hitl:
        target_svc = rows[0].get("service_name", "custody-ledger") if rows else "custody-ledger"
        patch = {
            "requires_human_approval": True,
            "target_service": target_svc,
            "iam_least_privilege_policy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [f"{target_svc}:ReadHoldings", f"{target_svc}:GetStatus"],
                        "Resource": f"arn:aws:custody:us-east-1:000000000000:{target_svc}/*",
                        "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                    }
                ],
            },
        }

    top_doc_summary = "\n".join(f"- **[{d['doc_id']}] {d['title']}**: {d['content'][:220]}..." for d in docs)
    sql_summary = (
        f"Executed safe read-only SQL returning **{len(rows)} rows** in "
        f"**{state.get('sql_result', {}).get('query_plan', {}).get('execution_time_ms', 0)} ms** "
        f"(`{state.get('sql_result', {}).get('query_plan', {}).get('node_type', 'Index')}`)."
    )
    fallback_answer = (
        f"### Multi-Agent Investigation Summary (Turn #{len(state.get('history', [])) // 2 + 1})\n"
        f"**Telemetry Finding:** {sql_summary}\n\n"
        f"**Top Evidence Row:** `{json.dumps(rows[0]) if rows else 'No matching rows'}`\n\n"
        f"**Grounded Control Guidance ({citations_str}):**\n{top_doc_summary}\n\n"
        + (
            "**Recommended Action (Pending SECURITY_ADMIN HITL Approval):** Create RPA Remediation Ticket to apply scoped least-privilege IAM policy & rotate temporary STS tokens."
            if requires_hitl
            else "**Status:** Read-only diagnostic completed within SQL cost & governance bounds."
        )
    )

    system_prompt, user_prompt, prompt_meta = build_copilot_prompts(
        question=state["question"],
        sql_rows=rows,
        rag_docs=docs,
        conversation_history=state.get("history", []),
        template_key="v2_few_shot_cot",
    )
    answer, provider = llm_adapter.synthesize(system_prompt, user_prompt, fallback_answer)
    clean_answer, _ = redact_pii_text(answer)

    trace.append(
        {
            "agent": "RemediationAutomationAgent",
            "status": "PENDING_HITL" if requires_hitl else "COMPLETED",
            "provider": provider,
            "prompt_version": prompt_meta["prompt_version"],
        }
    )
    return {
        **state,
        "recommended_patch": patch,
        "requires_hitl": requires_hitl,
        "final_answer": clean_answer,
        "llm_provider_used": provider,
        "prompt_meta": prompt_meta,
        "agent_trace": trace,
    }


def _route_after_guardrail(state: CopilotState) -> str:
    return END if state.get("blocked") else "sql_investigator"


def _build_graph():
    graph = StateGraph(CopilotState)
    graph.add_node("guardrail", guardrail_node)
    graph.add_node("sql_investigator", sql_investigator_node)
    graph.add_node("cyber_rag", cyber_rag_node)
    graph.add_node("remediation", remediation_node)

    graph.set_entry_point("guardrail")
    graph.add_conditional_edges("guardrail", _route_after_guardrail, {END: END, "sql_investigator": "sql_investigator"})
    graph.add_edge("sql_investigator", "cyber_rag")
    graph.add_edge("cyber_rag", "remediation")
    graph.add_edge("remediation", END)
    return graph.compile()


copilot_graph = _build_graph()


def run_copilot(
    question: str,
    actor: str,
    actor_role: str,
    incident_id: int | None = None,
    session_id: str = "default-soc-session",
) -> CopilotState:
    history = get_chat_history(session_id)
    _save_chat_message(session_id, actor, "user", question)
    result = copilot_graph.invoke(
        {
            "session_id": session_id,
            "question": question,
            "history": history,
            "actor": actor,
            "actor_role": actor_role,
            "incident_id": incident_id,
            "agent_trace": [],
        }
    )
    _save_chat_message(
        session_id,
        "custodyshield-copilot",
        "assistant",
        result.get("final_answer", ""),
        result.get("agent_trace", []),
        result.get("rag_docs", []),
    )
    return result
