"""Deterministic PII/Secret redaction and Data Quality (DQ) governance helpers.

Used across PySpark batch ETL, FastAPI request logging, and RAG prompt sanitization
to enforce NIST SP 800-53 AU-6 data governance principles.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
ACCOUNT_RE = re.compile(r"\b(ACCT[-_ ]?\d{4,12}|\d{10,16})\b", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
AWS_KEY_RE = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")


def mask_email(email: str) -> str:
    """Mask email local-part while preserving domain for institutional triage."""
    return EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", email)


def redact_pii_text(text: str) -> tuple[str, int]:
    """Redact emails, SSNs, account IDs, JWTs, and AWS keys from free text.

    Returns (redacted_text, redaction_count).
    """
    if not text:
        return text, 0

    count = 0
    for pattern, replacement in (
        (JWT_RE, "[REDACTED_JWT]"),
        (AWS_KEY_RE, "[REDACTED_AWS_KEY]"),
        (SSN_RE, "[REDACTED_SSN]"),
        (ACCOUNT_RE, "[REDACTED_ACCT]"),
    ):
        text, n = pattern.subn(replacement, text)
        count += n

    email_matches = len(EMAIL_RE.findall(text))
    if email_matches:
        text = mask_email(text)
        count += email_matches
    return text, count


def redact_payload(payload: dict[str, Any] | str) -> tuple[dict[str, Any], int]:
    """Recursively redact sensitive strings inside a JSON/dict payload."""
    if isinstance(payload, str):
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            clean, hits = redact_pii_text(payload)
            return {"message": clean}, hits
    else:
        parsed = payload

    total_hits = 0

    def _walk(node: Any) -> Any:
        nonlocal total_hits
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(v) for v in node]
        if isinstance(node, str):
            clean, hits = redact_pii_text(node)
            total_hits += hits
            return clean
        return node

    return _walk(parsed), total_hits


@dataclass(frozen=True)
class DataQualityReport:
    total_rows: int
    valid_rows: int
    quarantined_rows: int
    pii_redactions_applied: int
    pass_rate: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_rows": self.total_rows,
            "valid_rows": self.valid_rows,
            "quarantined_rows": self.quarantined_rows,
            "pii_redactions_applied": self.pii_redactions_applied,
            "pass_rate": round(self.pass_rate, 6),
        }
