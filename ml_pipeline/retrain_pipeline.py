"""Automated MLOps Retraining & Promotion Gate Pipeline."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import psycopg

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml_pipeline.train_models import DEFAULT_DSN, run_training  # noqa: E402


def retrain_and_promote(
    data_parquet: Path = Path("data/generated/clean_governed_events.parquet"),
    model_dir: Path = Path("artifacts/models"),
    dsn: str | None = DEFAULT_DSN,
    candidate_version: str = "v1.1.0",
) -> dict[str, Any]:
    """Train candidate hybrid ensemble and enforce quality gate before registry promotion."""
    active_f1 = 0.0
    if dsn:
        with psycopg.connect(dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT metrics FROM ml_model_registry WHERE model_name = 'custodyshield-hybrid' AND is_active = TRUE ORDER BY created_at DESC LIMIT 1;"
            )
            row = cur.fetchone()
            if row and isinstance(row[0], dict):
                active_f1 = float(row[0].get("supervised_macro_f1", 0.0))

    candidate_metrics = run_training(data_parquet, model_dir, dsn=None, model_version=candidate_version)
    cand_f1 = float(candidate_metrics["supervised_macro_f1"])
    cand_pr = float(candidate_metrics["hybrid_anomaly_pr_auc"])
    gate_passed = cand_f1 >= max(0.85, active_f1 - 0.01) and cand_pr >= 0.80

    if gate_passed and dsn:
        with psycopg.connect(dsn) as conn, conn.cursor() as cur:
            cur.execute("UPDATE ml_model_registry SET is_active = FALSE WHERE model_name = 'custodyshield-hybrid';")
            cur.execute(
                """
                INSERT INTO ml_model_registry (model_name, version, framework, metrics, is_active)
                VALUES ('custodyshield-hybrid', %s, 'PyTorch+ScikitLearn', %s, TRUE)
                ON CONFLICT (model_name, version) DO UPDATE SET metrics = EXCLUDED.metrics, is_active = TRUE;
                """,
                (candidate_version, json.dumps(candidate_metrics)),
            )
            cur.execute(
                """
                INSERT INTO governance_audit_log (actor, actor_role, action_type, target_resource, outcome, details)
                VALUES ('mlops-retrain-gate', 'SYSTEM', 'MODEL_PROMOTION', %s, 'SUCCESS', %s);
                """,
                (candidate_version, json.dumps({"active_f1": active_f1, "candidate_f1": cand_f1, "pr_auc": cand_pr})),
            )
            conn.commit()

    return {
        "candidate_version": candidate_version,
        "previous_active_f1": active_f1,
        "candidate_macro_f1": cand_f1,
        "candidate_pr_auc": cand_pr,
        "promotion_gate_passed": gate_passed,
        "metrics": candidate_metrics,
    }
