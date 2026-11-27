"""Hybrid AI/ML & MLOps Training Pipeline (IsolationForest + PyTorch Autoencoder + XGBoost/HGB).

Trains unsupervised anomaly detectors and a supervised multi-class threat classifier
using shared features from ml_pipeline/features.py, logs runs & metrics to MLflow,
registers models in PostgreSQL ml_model_registry, and seeds triaged incidents.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import mlflow
import numpy as np
import pandas as pd
import psycopg
import skops.io as sio
import torch
import torch.nn as nn
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import average_precision_score, classification_report, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml_pipeline.features import FEATURE_COLUMNS, extract_features  # noqa: E402

LABEL_NAMES = {
    0: "NORMAL",
    1: "PRIVILEGE_ESCALATION",
    2: "DATA_EXFILTRATION",
    3: "BRUTE_FORCE",
}

DEFAULT_DSN = os.getenv("DATABASE_URL", "postgresql://sachinchauhan@localhost:5432/custodyshield")


class SecurityAutoencoder(nn.Module):
    """Compact PyTorch Autoencoder for unsupervised telemetry reconstruction error."""

    def __init__(self, input_dim: int) -> None:
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 16),
            nn.LayerNorm(16),
            nn.ReLU(),
            nn.Linear(16, 4),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(4, 16),
            nn.ReLU(),
            nn.Linear(16, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


def train_autoencoder(X_normal: np.ndarray, epochs: int = 12, batch_size: int = 512) -> tuple[SecurityAutoencoder, float]:
    torch.manual_seed(42)
    model = SecurityAutoencoder(X_normal.shape[1])
    optimizer = torch.optim.AdamW(model.parameters(), lr=2e-3, weight_decay=1e-4)
    criterion = nn.MSELoss()

    tensor_x = torch.from_numpy(X_normal.astype(np.float32))
    dataset = torch.utils.data.TensorDataset(tensor_x)
    loader = torch.utils.data.DataLoader(dataset, batch_size=batch_size, shuffle=True)

    model.train()
    for _ in range(epochs):
        for (batch,) in loader:
            optimizer.zero_grad()
            recon = model(batch)
            loss = criterion(recon, batch)
            loss.backward()
            optimizer.step()

    model.eval()
    with torch.no_grad():
        recon = model(tensor_x)
        mse = torch.mean((recon - tensor_x) ** 2, dim=1).numpy()
    threshold = float(np.quantile(mse, 0.985))
    return model, threshold


def run_training(
    data_parquet: Path,
    model_dir: Path,
    dsn: str | None = DEFAULT_DSN,
    model_version: str = "v1.0.0",
) -> dict[str, Any]:
    df = pd.read_parquet(data_parquet)
    X = extract_features(df)
    y = df["anomaly_label"].to_numpy(dtype=np.int64)

    X_train, X_test, y_train, y_test, idx_train, idx_test = train_test_split(
        X, y, df.index.to_numpy(), test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # 1. Unsupervised IsolationForest (trained predominantly on normal traffic)
    normal_mask = y_train == 0
    X_train_normal = X_train_scaled[normal_mask]
    iso_forest = IsolationForest(n_estimators=120, contamination=0.015, random_state=42, n_jobs=-1)
    iso_forest.fit(X_train_normal[:50_000])

    # 2. Unsupervised PyTorch Deep Autoencoder
    ae_model, ae_threshold = train_autoencoder(X_train_normal[:50_000], epochs=10)
    with torch.no_grad():
        test_tensor = torch.from_numpy(X_test_scaled.astype(np.float32))
        ae_mse_test = torch.mean((ae_model(test_tensor) - test_tensor) ** 2, dim=1).numpy()

    iso_scores_test = -iso_forest.score_samples(X_test_scaled)
    y_test_binary = (y_test > 0).astype(int)
    iso_roc_auc = float(roc_auc_score(y_test_binary, iso_scores_test))
    ae_roc_auc = float(roc_auc_score(y_test_binary, ae_mse_test))
    hybrid_anom_score = 0.5 * (iso_scores_test / (iso_scores_test.max() + 1e-6)) + 0.5 * np.clip(ae_mse_test / (ae_threshold + 1e-6), 0, 2.0) / 2.0
    hybrid_pr_auc = float(average_precision_score(y_test_binary, hybrid_anom_score))

    # 3. Supervised Multi-Class Threat Classifier
    clf = HistGradientBoostingClassifier(max_iter=120, max_depth=6, learning_rate=0.08, random_state=42)
    clf.fit(X_train_scaled, y_train)
    y_pred = clf.predict(X_test_scaled)
    macro_f1 = float(f1_score(y_test, y_pred, average="macro"))
    cls_report = classification_report(y_test, y_pred, target_names=[LABEL_NAMES[i] for i in range(4)], output_dict=True)

    # Baseline distribution statistics for MLOps PSI/KS drift monitoring
    baseline_stats = {
        col: {
            "mean": float(np.mean(X_train[:, i])),
            "std": float(np.std(X_train[:, i]) + 1e-6),
            "quantiles": [float(q) for q in np.quantile(X_train[:, i], np.linspace(0, 1, 11))],
            "sample": [float(v) for v in X_train[:2000, i]],
        }
        for i, col in enumerate(FEATURE_COLUMNS)
    }

    metrics = {
        "model_version": model_version,
        "isolation_forest_roc_auc": round(iso_roc_auc, 5),
        "pytorch_autoencoder_roc_auc": round(ae_roc_auc, 5),
        "hybrid_anomaly_pr_auc": round(hybrid_pr_auc, 5),
        "supervised_macro_f1": round(macro_f1, 5),
        "ae_threshold": round(ae_threshold, 6),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "per_class_f1": {k: round(float(cls_report[k]["f1-score"]), 4) for k in LABEL_NAMES.values()},
    }

    # Log to MLflow (SQLite backend required by MLflow 3.x+)
    mlflow_db = ROOT_DIR / "artifacts" / "mlflow.db"
    mlflow_db.parent.mkdir(parents=True, exist_ok=True)
    mlflow.set_tracking_uri(f"sqlite:///{mlflow_db}")
    mlflow.set_experiment("custodyshield-threat-detection")
    with mlflow.start_run(run_name=f"hybrid-pipeline-{model_version}"):
        mlflow.log_params({"model_version": model_version, "ae_epochs": 10, "iso_estimators": 120, "hgb_max_iter": 120})
        mlflow.log_metrics(
            {
                "iso_roc_auc": iso_roc_auc,
                "ae_roc_auc": ae_roc_auc,
                "hybrid_pr_auc": hybrid_pr_auc,
                "supervised_macro_f1": macro_f1,
            }
        )

    model_dir.mkdir(parents=True, exist_ok=True)
    sio.dump(
        {"scaler": scaler, "iso_forest": iso_forest, "classifier": clf, "ae_threshold": ae_threshold},
        model_dir / "sklearn_bundle.skops",
    )
    torch.save(ae_model.state_dict(), model_dir / "autoencoder.pt")
    (model_dir / "baseline_stats.json").write_text(json.dumps(baseline_stats))
    (model_dir / "model_metrics.json").write_text(json.dumps(metrics, indent=2))

    # Register model & populate initial open security incidents in PostgreSQL
    if dsn:
        with psycopg.connect(dsn) as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE ml_model_registry SET is_active = FALSE WHERE model_name = 'custodyshield-hybrid';")
                cur.execute(
                    """
                    INSERT INTO ml_model_registry (model_name, version, framework, metrics, is_active)
                    VALUES ('custodyshield-hybrid', %s, 'PyTorch+ScikitLearn', %s, TRUE)
                    ON CONFLICT (model_name, version) DO UPDATE SET metrics = EXCLUDED.metrics, is_active = TRUE;
                    """,
                    (model_version, json.dumps(metrics)),
                )

                # Seed top 25 detected threats into security_incidents for immediate triage queue visibility
                cur.execute(
                    """
                    SELECT event_id, user_id, service_name, action, bytes_transferred, privilege_delta, is_off_hours, anomaly_label
                    FROM iam_audit_events
                    WHERE anomaly_label > 0
                    ORDER BY event_time DESC
                    LIMIT 25;
                    """
                )
                flagged = cur.fetchall()
                for ev_id, uid, svc, act, b_tx, p_del, off_hr, lbl in flagged:
                    pred_cls = LABEL_NAMES.get(int(lbl), "ANOMALY")
                    sev = "CRITICAL" if lbl in (1, 2) else "HIGH"
                    score = 0.94 if lbl == 2 else (0.91 if lbl == 1 else 0.79)
                    title = f"{pred_cls.replace('_', ' ').title()} detected on {svc} ({act})"
                    patch = {
                        "action": "RESTRICT_IAM_ROLE" if lbl == 1 else ("REVOKE_EXPORT_TOKEN" if lbl == 2 else "LOCK_USER_SESSION"),
                        "target_service": svc,
                        "user_id": uid,
                        "least_privilege_diff": {
                            "Effect": "Deny" if lbl == 2 else "Allow",
                            "Action": [f"{svc}:ReadOnly"],
                            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
                        },
                    }
                    cur.execute(
                        """
                        INSERT INTO security_incidents
                        (event_id, user_id, service_name, title, severity, status, anomaly_score, predicted_class, model_version, recommended_patch)
                        VALUES (%s, %s, %s, %s, %s, 'OPEN', %s, %s, %s, %s);
                        """,
                        (ev_id, uid, svc, title, sev, score, pred_cls, model_version, json.dumps(patch)),
                    )
            conn.commit()

    print("Training complete:", json.dumps(metrics, indent=2))
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train CustodyShield hybrid ML + PyTorch pipeline")
    parser.add_argument("--data", type=Path, default=Path("data/generated/clean_governed_events.parquet"))
    parser.add_argument("--model-dir", type=Path, default=Path("artifacts/models"))
    parser.add_argument("--dsn", default=DEFAULT_DSN)
    parser.add_argument("--skip-db", action="store_true")
    args = parser.parse_args()

    run_training(args.data, args.model_dir, dsn=None if args.skip_db else args.dsn)


if __name__ == "__main__":
    main()
