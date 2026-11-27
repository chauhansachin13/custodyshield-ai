"""Static Cloud Infrastructure-as-Code (IaC) security posture validator.

Enforces CIS AWS / Azure security controls across Terraform definitions
(no public DBs, encryption enabled, no wildcard IAM actions, no 0.0.0.0/0 SSH/DB ingress).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any


def scan_terraform_content(content: str, filename: str = "main.tf") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    checks = [
        (
            r"publicly_accessible\s*=\s*true",
            "CRITICAL",
            "CIS-AWS-RDS-1",
            "Database instance exposes public IP (publicly_accessible = true).",
            "Set publicly_accessible = false and place DB in private subnets.",
        ),
        (
            r"public_network_access_enabled\s*=\s*true",
            "CRITICAL",
            "CIS-AZURE-5.1",
            "Azure PostgreSQL enables public network access.",
            "Set public_network_access_enabled = false and enforce private VNet delegation.",
        ),
        (
            r"storage_encrypted\s*=\s*false",
            "HIGH",
            "NIST-SC-28",
            "Database storage encryption is explicitly disabled.",
            "Set storage_encrypted = true with a customer-managed KMS key.",
        ),
        (
            r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]',
            "HIGH",
            "CIS-NET-01",
            "Security group opens unrestricted 0.0.0.0/0 CIDR ingress/egress.",
            "Scope cidr_blocks to internal VPC/VNet subnets or explicit egress ranges.",
        ),
        (
            r'Action\s*=\s*"\*"|Action\s*=\s*\[\s*"\*"\s*\]|Action\s*=\s*\[\s*"\*:\*"\s*\]',
            "CRITICAL",
            "CIS-AWS-1.16",
            "IAM policy grants wildcard administrative Action ('*' or '*:*').",
            "Replace wildcard actions with explicit least-privilege service verbs.",
        ),
        (
            r"map_public_ip_on_launch\s*=\s*true",
            "MEDIUM",
            "CIS-VPC-02",
            "Private subnet maps public IPs automatically.",
            "Set map_public_ip_on_launch = false.",
        ),
    ]

    for pattern, severity, control_id, message, remediation in checks:
        for match in re.finditer(pattern, content):
            line_no = content[: match.start()].count("\n") + 1
            findings.append(
                {
                    "file": filename,
                    "line": line_no,
                    "severity": severity,
                    "control_id": control_id,
                    "message": message,
                    "remediation": remediation,
                }
            )
    return findings


def main() -> int:
    tf_files = sorted(Path("infra").rglob("*.tf"))
    if not tf_files:
        print("No Terraform files found under infra/", file=sys.stderr)
        return 1

    all_findings: list[dict[str, Any]] = []
    for tf_path in tf_files:
        findings = scan_terraform_content(tf_path.read_text(), str(tf_path))
        all_findings.extend(findings)

    print(f"Scanned {len(tf_files)} Terraform files -> {len(all_findings)} security findings.")
    for item in all_findings:
        print(f"[{item['severity']}] {item['file']}:{item['line']} ({item['control_id']}) {item['message']}")

    critical_or_high = [f for f in all_findings if f["severity"] in {"CRITICAL", "HIGH"}]
    return 1 if critical_or_high else 0


if __name__ == "__main__":
    raise SystemExit(main())
