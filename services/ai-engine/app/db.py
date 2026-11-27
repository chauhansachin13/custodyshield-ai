"""PostgreSQL connection utilities, safe read-only SQL executor, SQL tracing & Index Advisor."""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row

from app.config import settings

logger = logging.getLogger(__name__)

FORBIDDEN_SQL_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|EXECUTE|CALL|VACUUM|PG_SLEEP|PG_READ_FILE)\b",
    re.IGNORECASE,
)
ALLOWED_TABLES = {
    "users",
    "iam_audit_events",
    "security_incidents",
    "cve_vulnerabilities",
    "kb_documents",
    "ml_model_registry",
    "governance_audit_log",
    "remediation_tickets",
    "sql_query_traces",
    "mv_service_hourly_risk",
}
TABLE_REF_RE = re.compile(r"\b(?:FROM|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.IGNORECASE)


class UnsafeSQLError(ValueError):
    """Raised when generated or user SQL violates read-only governance rules."""


@contextmanager
def get_conn() -> Iterator[psycopg.Connection]:
    with psycopg.connect(settings.database_url, row_factory=dict_row) as conn:
        yield conn


def check_db_health() -> tuple[bool, str]:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok;")
            cur.fetchone()
        return True, "ok"
    except Exception as exc:
        return False, str(exc)


def _summarize_plan_nodes(plan: dict[str, Any]) -> str:
    nodes: list[str] = []
    cur = plan
    while cur:
        node = cur.get("Node Type", "Unknown")
        idx = cur.get("Index Name")
        nodes.append(f"{node} ({idx})" if idx else node)
        sub = cur.get("Plans")
        cur = sub[0] if sub else None
    return " -> ".join(nodes[:3])


def _advise_from_plan(plan: dict[str, Any], sql: str) -> str:
    plan_str = json.dumps(plan)
    if "Seq Scan" in plan_str and "iam_audit_events" in sql.lower():
        if "geo_country" in sql.lower():
            return "Seq Scan detected on iam_audit_events. Recommend: CREATE INDEX CONCURRENTLY idx_audit_geo_time ON iam_audit_events (geo_country, event_time DESC);"
        if "action" in sql.lower():
            return "Seq Scan detected on iam_audit_events. Recommend: CREATE INDEX CONCURRENTLY idx_audit_action_time ON iam_audit_events (action, event_time DESC);"
        return "Seq Scan detected on large table. Filter on indexed predicates (service_name, user_id, event_time) or query mv_service_hourly_risk."
    if "Sort" in plan_str and "Index" not in plan_str:
        return "In-memory Sort detected. Consider composite B-Tree matching ORDER BY direction to eliminate sort overhead."
    return "Optimal plan: index-backed scan or small table aggregation."


def validate_read_only_sql(sql: str, max_limit: int = 100) -> str:
    """Validate that SQL is a single read-only SELECT/WITH statement on allowed tables."""
    cleaned = sql.strip().rstrip(";").strip()
    if not cleaned:
        raise UnsafeSQLError("Empty SQL query.")
    if ";" in cleaned or "--" in cleaned or "/*" in cleaned:
        raise UnsafeSQLError("Multi-statement queries and inline SQL comments are prohibited.")
    if not re.match(r"^(SELECT|WITH)\b", cleaned, re.IGNORECASE):
        raise UnsafeSQLError("Only read-only SELECT or WITH queries are permitted.")
    if FORBIDDEN_SQL_RE.search(cleaned):
        raise UnsafeSQLError("Query contains prohibited DDL/DML or privileged function keywords.")

    referenced = {m.lower() for m in TABLE_REF_RE.findall(cleaned)}
    cte_names = {m.lower() for m in re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s*\(", cleaned, re.IGNORECASE)}
    unknown_tables = referenced - ALLOWED_TABLES - cte_names
    if unknown_tables:
        raise UnsafeSQLError(f"Access denied to non-allowlisted tables: {', '.join(sorted(unknown_tables))}")

    if not re.search(r"\bLIMIT\s+\d+\b", cleaned, re.IGNORECASE):
        cleaned = f"{cleaned} LIMIT {max_limit}"
    return cleaned


def execute_safe_sql(
    sql: str,
    actor: str = "system",
    actor_role: str = "SOC_ANALYST",
    max_cost: float = 1_000_000.0,
    params: tuple[Any, ...] | None = None,
) -> dict[str, Any]:
    """Validate SQL, run EXPLAIN (ANALYZE, BUFFERS), execute safely, and persist SQL trace."""
    safe_sql = validate_read_only_sql(sql)
    t0 = time.perf_counter()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL statement_timeout = '3000ms';")
            cur.execute(f"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {safe_sql}", params)  # nosec B608
            plan_row = cur.fetchone()
            plan_root = list(plan_row.values())[0][0]
            plan_info = plan_root.get("Plan", {})
            est_cost = float(plan_info.get("Total Cost", 0.0))
            if est_cost > max_cost:
                raise UnsafeSQLError(f"Query rejected by cost guardrail (estimated cost {est_cost:.1f} > {max_cost:.1f}).")

            cur.execute(safe_sql, params)
            rows = cur.fetchall()

            serialized_rows = [
                {
                    k: (str(v) if not isinstance(v, (str, int, float, bool, type(None), dict, list)) else v)
                    for k, v in r.items()
                }
                for r in rows
            ]

            plan_summary = _summarize_plan_nodes(plan_info)
            exec_ms = round(float(plan_root.get("Execution Time", (time.perf_counter() - t0) * 1000.0)), 3)
            plan_ms = round(float(plan_root.get("Planning Time", 0.0)), 3)
            shared_hit = int(plan_info.get("Shared Hit Blocks", 0))
            shared_read = int(plan_info.get("Shared Read Blocks", 0))
            advice = _advise_from_plan(plan_info, safe_sql)

            cur.execute(
                """
                INSERT INTO sql_query_traces
                (actor, sql_text, plan_node, execution_time_ms, planning_time_ms, total_cost, shared_hit_blocks, shared_read_blocks, rows_returned, index_recommendation)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                """,
                (actor, safe_sql[:800], plan_summary[:160], exec_ms, plan_ms, est_cost, shared_hit, shared_read, len(serialized_rows), advice),
            )
            cur.execute(
                """
                INSERT INTO governance_audit_log (actor, actor_role, action_type, target_resource, outcome, details)
                VALUES (%s, %s, 'SAFE_SQL_QUERY', 'postgres', 'SUCCESS', %s);
                """,
                (actor, actor_role, json.dumps({"sql": safe_sql[:400], "rows": len(serialized_rows)})),
            )
        conn.commit()

    return {
        "sql": safe_sql,
        "row_count": len(serialized_rows),
        "rows": serialized_rows,
        "query_plan": {
            "node_type": plan_summary,
            "execution_time_ms": exec_ms,
            "planning_time_ms": plan_ms,
            "total_cost": round(est_cost, 2),
            "shared_hit_blocks": shared_hit,
            "shared_read_blocks": shared_read,
            "index_recommendation": advice,
        },
    }


def advise_sql_query(sql: str) -> dict[str, Any]:
    """Analyze EXPLAIN plan without executing full result retrieval and advise index tuning."""
    safe_sql = validate_read_only_sql(sql)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(f"EXPLAIN (FORMAT JSON) {safe_sql}")  # nosec B608
        plan_row = cur.fetchone()
        plan_root = list(plan_row.values())[0][0]
        plan_info = plan_root.get("Plan", {})
    return {
        "sql": safe_sql,
        "plan_summary": _summarize_plan_nodes(plan_info),
        "estimated_cost": round(float(plan_info.get("Total Cost", 0.0)), 2),
        "estimated_rows": int(plan_info.get("Plan Rows", 0)),
        "recommendation": _advise_from_plan(plan_info, safe_sql),
    }


def get_sql_traces(limit: int = 20) -> list[dict[str, Any]]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM sql_query_traces ORDER BY traced_at DESC LIMIT %s;", (min(max(limit, 1), 100),))
        rows = cur.fetchall()
        for r in rows:
            r["traced_at"] = str(r["traced_at"])
        return rows


def get_live_db_stats() -> dict[str, Any]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT relname AS table_name, n_live_tup AS live_rows,
                   COALESCE(seq_scan, 0) AS seq_scan,
                   COALESCE(idx_scan, 0) AS idx_scan,
                   pg_size_pretty(pg_total_relation_size(relid)) AS total_size
            FROM pg_stat_user_tables
            WHERE schemaname = 'public'
            ORDER BY n_live_tup DESC;
            """
        )
        tables = cur.fetchall()
        cur.execute(
            """
            SELECT indexrelname AS index_name, relname AS table_name,
                   COALESCE(idx_scan, 0) AS idx_scan,
                   COALESCE(idx_tup_read, 0) AS idx_tup_read,
                   pg_size_pretty(pg_relation_size(indexrelid)) AS index_size
            FROM pg_stat_user_indexes
            WHERE schemaname = 'public'
            ORDER BY pg_relation_size(indexrelid) DESC
            LIMIT 12;
            """
        )
        indexes = cur.fetchall()
        cur.execute(
            """
            SELECT ROUND(100.0 * SUM(heap_blks_hit) / NULLIF(SUM(heap_blks_hit + heap_blks_read), 0), 2) AS buffer_hit_ratio_pct
            FROM pg_statio_user_tables;
            """
        )
        hit_row = cur.fetchone()
    return {
        "buffer_hit_ratio_pct": float(hit_row["buffer_hit_ratio_pct"] or 100.0),
        "tables": tables,
        "indexes": indexes,
    }


def log_governance_event(actor: str, actor_role: str, action_type: str, target: str, outcome: str, details: dict[str, Any]) -> None:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO governance_audit_log (actor, actor_role, action_type, target_resource, outcome, details)
                VALUES (%s, %s, %s, %s, %s, %s);
                """,
                (actor, actor_role, action_type, target, outcome, json.dumps(details)),
            )
            conn.commit()
    except Exception as exc:
        logger.warning("Audit log write skipped due to transient DB error: %s", exc)
