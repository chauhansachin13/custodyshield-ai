"""Cybersecurity Posture Scanner for IAM Policies, Terraform IaC, and Dependencies."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from infra.verify_iac import scan_terraform_content  # noqa: E402


def scan_iam_policy(policy_json: str) -> dict[str, Any]:
    """Analyze IAM JSON policy against CIS 1.16 & NIST AC-6 and generate remediated diff."""
    try:
        doc = json.loads(policy_json)
    except json.JSONDecodeError as exc:
        return {"valid_json": False, "error": str(exc), "findings": []}

    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    findings: list[dict[str, Any]] = []
    remediated_statements: list[dict[str, Any]] = []

    for idx, stmt in enumerate(statements):
        effect = stmt.get("Effect", "")
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]
        principal = stmt.get("Principal")
        condition = stmt.get("Condition")

        fixed_stmt = dict(stmt)
        if effect == "Allow" and any(a in {"*", "*:*"} for a in actions):
            findings.append(
                {
                    "statement_index": idx,
                    "severity": "CRITICAL",
                    "control": "CIS-AWS-1.16 / NIST-AC-6",
                    "issue": "Wildcard administrative action ('*' or '*:*') violates least privilege.",
                    "remediation": "Restrict Action to explicit read/operation verbs.",
                }
            )
            fixed_stmt["Action"] = ["s3:GetObject", "kms:Decrypt"]

        if effect == "Allow" and "*" in resources:
            findings.append(
                {
                    "statement_index": idx,
                    "severity": "HIGH",
                    "control": "NIST-AC-6(1)",
                    "issue": "Wildcard Resource ('*') grants cross-bucket/cross-resource blast radius.",
                    "remediation": "Bind Resource to explicit custody bucket/resource ARN.",
                }
            )
            fixed_stmt["Resource"] = ["arn:aws:s3:::custodyshield-governance-lake-prod/*"]

        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
            findings.append(
                {
                    "statement_index": idx,
                    "severity": "CRITICAL",
                    "control": "CIS-AWS-1.16",
                    "issue": "Public Principal ('*') exposes resource to unauthenticated internet access.",
                    "remediation": "Scope Principal to organization AWS account ARN.",
                }
            )
            fixed_stmt["Principal"] = {"AWS": "arn:aws:iam::123456789012:root"}

        if effect == "Allow" and not condition:
            findings.append(
                {
                    "statement_index": idx,
                    "severity": "MEDIUM",
                    "control": "NIST-IA-2(1)",
                    "issue": "No MFA or OrgID condition attached to privileged statement.",
                    "remediation": "Require aws:MultiFactorAuthPresent = true.",
                }
            )
            fixed_stmt["Condition"] = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}

        remediated_statements.append(fixed_stmt)

    remediated_policy = {"Version": doc.get("Version", "2012-10-17"), "Statement": remediated_statements}
    return {
        "valid_json": True,
        "finding_count": len(findings),
        "risk_level": "CRITICAL" if any(f["severity"] == "CRITICAL" for f in findings) else ("HIGH" if findings else "COMPLIANT"),
        "findings": findings,
        "remediated_policy": remediated_policy,
    }


def scan_iac_snippet(terraform_hcl: str, filename: str = "submitted.tf") -> dict[str, Any]:
    findings = scan_terraform_content(terraform_hcl, filename)
    return {
        "file": filename,
        "finding_count": len(findings),
        "compliant": len(findings) == 0,
        "findings": findings,
    }
