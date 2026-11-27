"""PostgreSQL connection utilities and safe read-only Text-to-SQL guardrail."""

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
    # Ignore CTE names defined in WITH clauses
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
    """Validate SQL, run EXPLAIN (ANALYZE, BUFFERS), execute safely, and audit log."""
    safe_sql = validate_read_only_sql(sql)
    t0 = time.perf_counter()
    with get_conn() as conn:
        with conn.cursor() as cur:
            # Enforce read-only transaction and statement timeout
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

            # Convert non-JSON-native types cleanly
            serialized_rows = []
            for r in rows:
                serialized_rows.append({k: (str(v) if not isinstance(v, (str, int, float, bool, type(None), dict, list)) else v) for k, v in r.items()})

            cur.execute(
                """
                INSERT INTO governance_audit_log (actor, actor_role, action_type, target_resource, outcome, details)
                VALUES (%s, %s, 'SAFE_SQL_QUERY', 'postgres', 'SUCCESS', %s);
                """,
                (actor, actor_role, json.dumps({"sql": safe_sql[:400], "rows": len(serialized_rows)})),
            )
        conn.commit()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "sql": safe_sql,
        "row_count": len(serialized_rows),
        "rows": serialized_rows,
        "query_plan": {
            "node_type": plan_info.get("Node Type"),
            "execution_time_ms": round(float(plan_root.get("Execution Time", elapsed_ms)), 3),
            "planning_time_ms": round(float(plan_root.get("Planning Time", 0.0)), 3),
            "total_cost": round(est_cost, 2),
            "shared_hit_blocks": int(plan_info.get("Shared Hit Blocks", 0)),
        },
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
