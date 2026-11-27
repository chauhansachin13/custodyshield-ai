"""RPA-style Remediation Workflow & Compliance Ticketing Automation Engine."""

from __future__ import annotations

import json
from typing import Any

from app.db import get_conn, log_governance_event


def create_remediation_ticket(
    ticket_type: str,
    target_service: str,
    title: str,
    artifact_diff: dict[str, Any],
    created_by: str,
    incident_id: int | None = None,
    cve_id: str | None = None,
) -> dict[str, Any]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO remediation_tickets
            (incident_id, cve_id, ticket_type, target_service, title, status, artifact_diff, created_by)
            VALUES (%s, %s, %s, %s, %s, 'PENDING_HITL', %s, %s)
            RETURNING ticket_id, incident_id, cve_id, ticket_type, target_service, title, status, artifact_diff, created_by, created_at;
            """,
            (incident_id, cve_id, ticket_type, target_service, title, json.dumps(artifact_diff), created_by),
        )
        row = cur.fetchone()
        conn.commit()
    row["created_at"] = str(row["created_at"])
    log_governance_event(created_by, "AUTOMATION", "CREATE_REMEDIATION_TICKET", f"ticket:{row['ticket_id']}", "SUCCESS", {"type": ticket_type})
    return row


def list_remediation_tickets(limit: int = 30) -> list[dict[str, Any]]:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT ticket_id, incident_id, cve_id, ticket_type, target_service, title, status,
                   artifact_diff, created_by, approved_by, created_at, executed_at
            FROM remediation_tickets
            ORDER BY created_at DESC
            LIMIT %s;
            """,
            (min(max(limit, 1), 100),),
        )
        rows = cur.fetchall()
        for r in rows:
            r["created_at"] = str(r["created_at"])
            r["executed_at"] = str(r["executed_at"]) if r["executed_at"] else None
        return rows


def execute_remediation_ticket(ticket_id: int, actor: str, actor_role: str) -> dict[str, Any] | None:
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            UPDATE remediation_tickets
            SET status = 'EXECUTED', approved_by = %s, executed_at = NOW()
            WHERE ticket_id = %s
            RETURNING ticket_id, incident_id, cve_id, ticket_type, target_service, title, status, artifact_diff, approved_by, executed_at;
            """,
            (actor, ticket_id),
        )
        row = cur.fetchone()
        if not row:
            return None

        if row["incident_id"] is not None:
            cur.execute(
                "UPDATE security_incidents SET status = 'RESOLVED', approved_by = %s, updated_at = NOW() WHERE incident_id = %s;",
                (actor, row["incident_id"]),
            )
        if row["cve_id"] is not None:
            cur.execute(
                "UPDATE cve_vulnerabilities SET status = 'RESOLVED' WHERE cve_id = %s;",
                (row["cve_id"],),
            )
        conn.commit()

    row["executed_at"] = str(row["executed_at"])
    log_governance_event(actor, actor_role, "EXECUTE_AUTOMATION_PLAYBOOK", f"ticket:{ticket_id}", "SUCCESS", {"type": row["ticket_type"]})
    return row
