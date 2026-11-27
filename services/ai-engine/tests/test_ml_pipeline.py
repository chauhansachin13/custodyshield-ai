"""Unit tests for feature engineering parity, ML/PyTorch inference, LoRA, and drift detection."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "services/ai-engine"))

from app.ml_inference import HybridMLInference  # noqa: E402

from ml_pipeline.drift_monitor import evaluate_drift  # noqa: E402
from ml_pipeline.features import FEATURE_COLUMNS, extract_features  # noqa: E402


def test_feature_shape_and_parity() -> None:
    df = pd.DataFrame(
        [
            {
                "service_name": "custody-ledger",
                "action": "EXPORT_CLIENT_POSITIONS",
                "geo_country": "RU",
                "status_code": 200,
                "latency_ms": 950.0,
                "bytes_transferred": 45_000_000,
                "privilege_delta": 3,
                "is_off_hours": True,
            }
        ]
    )
    mat = extract_features(df)
    assert mat.shape == (1, len(FEATURE_COLUMNS))
    assert mat[0, FEATURE_COLUMNS.index("is_untrusted_geo")] == 1.0
    assert mat[0, FEATURE_COLUMNS.index("priv_x_offhours")] == 6.0


def test_circuit_breaker_fallback_when_models_missing(tmp_path: Path) -> None:
    svc = HybridMLInference(model_dir=tmp_path)
    assert svc.loaded is False
    res = svc.predict_event(
        {
            "service_name": "iam-sts",
            "action": "MODIFY_IAM_POLICY",
            "geo_country": "US",
            "status_code": 200,
            "latency_ms": 300.0,
            "bytes_transferred": 2048,
            "privilege_delta": 4,
            "is_off_hours": True,
        }
    )
    assert res["degraded_mode"] is True
    assert res["predicted_class"] == "PRIVILEGE_ESCALATION"
    assert res["anomaly_score"] >= 0.85


def test_drift_detection_flags_shifted_distribution(tmp_path: Path) -> None:
    baseline_df = pd.DataFrame(
        [
            {
                "service_name": "nav-pricing",
                "action": "QUERY_NAV",
                "geo_country": "US",
                "status_code": 200,
                "latency_ms": 20.0 + i % 15,
                "bytes_transferred": 2048 + (i % 500),
                "privilege_delta": 0,
                "is_off_hours": False,
            }
            for i in range(500)
        ]
    )
    X_base = extract_features(baseline_df)
    import numpy as np

    stats = {
        col: {
            "mean": float(np.mean(X_base[:, i])),
            "std": float(np.std(X_base[:, i]) + 1e-6),
            "quantiles": [float(q) for q in np.quantile(X_base[:, i], np.linspace(0, 1, 11))],
            "sample": [float(v) for v in X_base[:, i]],
        }
        for i, col in enumerate(FEATURE_COLUMNS)
    }
    stats_path = tmp_path / "baseline.json"
    stats_path.write_text(json.dumps(stats))

    shifted_df = baseline_df.copy()
    shifted_df["bytes_transferred"] = 50_000_000
    shifted_df["latency_ms"] = 2500.0
    shifted_df["privilege_delta"] = 4

    report = evaluate_drift(stats_path, shifted_df)
    assert report["overall_status"] == "RETRAIN_REQUIRED"
    assert "log_bytes" in report["drifted_features"]
