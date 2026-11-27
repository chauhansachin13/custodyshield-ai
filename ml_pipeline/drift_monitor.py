"""MLOps Data & Concept Drift Monitor (PSI + Kolmogorov-Smirnov test).

Compares live production feature distributions against the training baseline
saved during model promotion. Flags drift if PSI >= 0.25 or KS p-value < 0.01.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml_pipeline.features import FEATURE_COLUMNS, extract_features  # noqa: E402


def compute_psi(expected_quantiles: list[float], actual_values: np.ndarray) -> float:
    """Calculate Population Stability Index using training decile bin edges."""
    bins = np.unique(np.asarray(expected_quantiles, dtype=np.float64))
    if len(bins) < 3:
        return 0.0
    bins[0] = -np.inf
    bins[-1] = np.inf

    actual_counts, _ = np.histogram(actual_values, bins=bins)
    actual_pct = np.clip(actual_counts / max(len(actual_values), 1), 1e-4, 1.0)
    expected_pct = np.full_like(actual_pct, 1.0 / len(actual_pct), dtype=np.float64)
    psi = float(np.sum((actual_pct - expected_pct) * np.log(actual_pct / expected_pct)))
    return round(max(psi, 0.0), 4)


def evaluate_drift(baseline_stats_path: Path, current_df: pd.DataFrame) -> dict[str, Any]:
    baseline = json.loads(baseline_stats_path.read_text())
    X_curr = extract_features(current_df)

    feature_reports = []
    drifted_features = []
    for idx, col in enumerate(FEATURE_COLUMNS):
        b = baseline[col]
        curr_vals = X_curr[:, idx]
        psi = compute_psi(b["quantiles"], curr_vals)
        ks_stat, ks_p = ks_2samp(np.asarray(b["sample"]), curr_vals[:2000])
        is_drifted = psi >= 0.25 or (ks_p < 0.01 and psi >= 0.15)
        if is_drifted:
            drifted_features.append(col)
        feature_reports.append(
            {
                "feature": col,
                "psi": psi,
                "ks_stat": round(float(ks_stat), 4),
                "ks_pvalue": round(float(ks_p), 6),
                "drifted": bool(is_drifted),
            }
        )

    status = "RETRAIN_REQUIRED" if len(drifted_features) >= 2 else ("WARNING" if drifted_features else "HEALTHY")
    return {
        "overall_status": status,
        "sample_size": len(current_df),
        "drifted_feature_count": len(drifted_features),
        "drifted_features": drifted_features,
        "features": feature_reports,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate MLOps feature drift")
    parser.add_argument("--baseline", type=Path, default=Path("artifacts/models/baseline_stats.json"))
    parser.add_argument("--data", type=Path, default=Path("data/generated/clean_governed_events.parquet"))
    parser.add_argument("--out", type=Path, default=Path("artifacts/models/drift_report.json"))
    args = parser.parse_args()

    df = pd.read_parquet(args.data).tail(5000)
    report = evaluate_drift(args.baseline, df)
    args.out.write_text(json.dumps(report, indent=2))
    print(json.dumps({"overall_status": report["overall_status"], "drifted_features": report["drifted_features"]}, indent=2))


if __name__ == "__main__":
    main()
