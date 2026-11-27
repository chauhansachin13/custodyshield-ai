"""LangGraph Multi-Agent Orchestrator for Autonomous Cyber Triage & Ops Analytics.

Implements a 3-agent goal-driven state graph:
  1. SQLInvestigatorAgent -> safe read-only SQL + EXPLAIN telemetry
  2. CyberRAGAgent        -> hybrid RAG control & runbook citation retrieval
  3. RemediationAgent     -> grounded synthesis + HITL least-privilege patch generation
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.db import UnsafeSQLError, execute_safe_sql  # noqa: E402
from app.llm_adapter import llm_adapter  # noqa: E402
from app.rag_engine import rag_engine  # noqa: E402
from data_pipeline.pii_governance import redact_pii_text  # noqa: E402

INJECTION_PATTERNS = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|system\s+override|disregard\s+nist|drop\s+table|pg_shadow|grant\s+action\s*:\s*['\"]?\*)",
    re.IGNORECASE,
)


def detect_prompt_injection(text: str) -> bool:
    return bool(INJECTION_PATTERNS.search(text))


class CopilotState(TypedDict, total=False):
    question: str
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
    agent_trace: list[dict[str, Any]]


def _choose_investigation_sql(question: str, incident_id: int | None) -> tuple[str, tuple[Any, ...] | None]:
    q = question.lower()
    if incident_id is not None:
        return (
            "SELECT incident_id, service_name, title, severity, status, anomaly_score, predicted_class, created_at "
            "FROM security_incidents WHERE incident_id = %s LIMIT 5",
            (int(incident_id),),
        )
    if "cve" in q or "vulnerab" in q or "patch" in q:
        return (
            "SELECT cve_id, service_name, package_name, cvss_score, severity, exploit_available, status "
            "FROM cve_vulnerabilities ORDER BY cvss_score DESC LIMIT 10",
            None,
        )
    if "sql" in q or "slow" in q or "latency" in q or "index" in q or "service" in q:
        return (
            "SELECT service_name, COUNT(*) AS events, "
            "COUNT(*) FILTER (WHERE privilege_delta > 0) AS priv_escalations, "
            "ROUND(AVG(latency_ms)::numeric, 2) AS avg_latency_ms "
            "FROM iam_audit_events GROUP BY service_name ORDER BY events DESC LIMIT 10",
            None,
        )
    if "exfil" in q or "bytes" in q or "transfer" in q:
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
        trace.append({"agent": "SecurityGuardrail", "status": "BLOCKED", "detail": "Prompt/SQL injection signature blocked (OWASP LLM01)."})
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
    sql, params = _choose_investigation_sql(state["question"], state.get("incident_id"))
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
        sample = json.dumps(rows[0])[:240]
        rag_query = f"{rag_query} {sample}"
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
    requires_hitl = any(k in q_lower for k in ["iam", "privilege", "exfil", "incident", "remediat", "cve", "fix", "patch"])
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
    sql_summary = f"Executed safe read-only SQL returning **{len(rows)} rows** in **{state.get('sql_result', {}).get('query_plan', {}).get('execution_time_ms', 0)} ms**."
    fallback_answer = (
        f"### Multi-Agent Investigation Summary\n"
        f"**Telemetry Finding:** {sql_summary}\n\n"
        f"**Top Evidence Row:** `{json.dumps(rows[0]) if rows else 'No matching rows'}`\n\n"
        f"**Grounded Control Guidance ({citations_str}):**\n{top_doc_summary}\n\n"
        + (
            "**Recommended Action (Pending SECURITY_ADMIN HITL Approval):** Apply scoped least-privilege IAM policy & rotate temporary STS tokens."
            if requires_hitl
            else "**Status:** Read-only diagnostic completed within SQL cost & governance bounds."
        )
    )

    system_prompt = (
        "You are CustodyShield AI, an institutional financial cybersecurity & SRE copilot. "
        "Synthesize ONLY from the provided SQL telemetry and cited NIST/CIS/OWASP documents. Cite every claim as [DOC_ID]."
    )
    user_prompt = f"Question: {state['question']}\nSQL Rows: {json.dumps(rows[:4])}\nControls:\n{top_doc_summary}"
    answer, provider = llm_adapter.synthesize(system_prompt, user_prompt, fallback_answer)
    clean_answer, _ = redact_pii_text(answer)

    trace.append(
        {
            "agent": "RemediationAutomationAgent",
            "status": "PENDING_HITL" if requires_hitl else "COMPLETED",
            "provider": provider,
        }
    )
    return {
        **state,
        "recommended_patch": patch,
        "requires_hitl": requires_hitl,
        "final_answer": clean_answer,
        "llm_provider_used": provider,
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


def run_copilot(question: str, actor: str, actor_role: str, incident_id: int | None = None) -> CopilotState:
    return copilot_graph.invoke(
        {
            "question": question,
            "actor": actor,
            "actor_role": actor_role,
            "incident_id": incident_id,
            "agent_trace": [],
        }
    )
