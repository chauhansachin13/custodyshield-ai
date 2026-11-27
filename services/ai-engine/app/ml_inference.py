"""Hybrid ML + PyTorch Inference Service with Circuit-Breaker Deterministic Fallback."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import skops.io as sio
import torch

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import settings  # noqa: E402
from ml_pipeline.features import extract_feature_dict, extract_features  # noqa: E402
from ml_pipeline.train_models import LABEL_NAMES, SecurityAutoencoder  # noqa: E402

TRUSTED_SKOPS_TYPES = [
    "sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor",
    "sklearn.tree._tree.Tree",
]


class HybridMLInference:
    """Loads Scikit-Learn + PyTorch models and degrades cleanly if artifacts are unavailable."""

    def __init__(self, model_dir: Path | None = None) -> None:
        self.model_dir = model_dir or settings.model_artifact_dir
        self.loaded = False
        self.degraded_reason: str | None = None
        self.bundle: dict[str, Any] = {}
        self.autoencoder: SecurityAutoencoder | None = None
        self.metrics: dict[str, Any] = {}
        self.lora_metrics: dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        try:
            bundle_path = self.model_dir / "sklearn_bundle.skops"
            ae_path = self.model_dir / "autoencoder.pt"
            metrics_path = self.model_dir / "model_metrics.json"
            lora_path = self.model_dir / "lora_adapter" / "lora_metrics.json"

            self.bundle = sio.load(bundle_path, trusted=TRUSTED_SKOPS_TYPES)

            X_dim = len(self.bundle["scaler"].mean_)
            ae = SecurityAutoencoder(X_dim)
            ae.load_state_dict(torch.load(ae_path, map_location="cpu", weights_only=True))
            ae.eval()
            self.autoencoder = ae

            if metrics_path.exists():
                self.metrics = json.loads(metrics_path.read_text())
            if lora_path.exists():
                self.lora_metrics = json.loads(lora_path.read_text())

            self.loaded = True
            self.degraded_reason = None
        except Exception as exc:
            self.loaded = False
            self.degraded_reason = str(exc)

    def predict_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Score a single IAM/API event returning anomaly score, class, and feature explanations."""
        feature_dict = extract_feature_dict(event)

        if not self.loaded or self.autoencoder is None:
            return self._deterministic_fallback(event, feature_dict)

        df = pd.DataFrame([event])
        X = extract_features(df)
        X_scaled = self.bundle["scaler"].transform(X)

        iso_raw = float(-self.bundle["iso_forest"].score_samples(X_scaled)[0])
        with torch.no_grad():
            t_x = torch.from_numpy(X_scaled.astype(np.float32))
            ae_mse = float(torch.mean((self.autoencoder(t_x) - t_x) ** 2).item())

        ae_thresh = float(self.bundle.get("ae_threshold", 1.0))
        probs = self.bundle["classifier"].predict_proba(X_scaled)[0]
        pred_idx = int(np.argmax(probs))
        pred_class = LABEL_NAMES.get(pred_idx, "ANOMALY")

        # Blend unsupervised anomaly intensity and supervised threat probability into [0, 1]
        unsup_norm = min(1.0, 0.5 * min(iso_raw / 0.85, 1.0) + 0.5 * min(ae_mse / (ae_thresh * 2.0 + 1e-6), 1.0))
        sup_threat_prob = float(1.0 - probs[0])
        anomaly_score = round(float(0.4 * unsup_norm + 0.6 * sup_threat_prob), 4)

        severity = (
            "CRITICAL"
            if anomaly_score >= 0.80 or (event.get("privilege_delta", 0) >= 2 and event.get("is_off_hours"))
            else ("HIGH" if anomaly_score >= 0.55 else ("MEDIUM" if anomaly_score >= 0.30 else "LOW"))
        )

        return {
            "anomaly_score": anomaly_score,
            "is_anomaly": bool(anomaly_score >= 0.50 or pred_idx > 0),
            "predicted_class": pred_class,
            "severity": severity,
            "model_version": self.metrics.get("model_version", "v1.0.0"),
            "degraded_mode": False,
            "signals": {
                "isolation_forest_score": round(iso_raw, 4),
                "pytorch_autoencoder_mse": round(ae_mse, 5),
                "ae_threshold": round(ae_thresh, 5),
                "class_probabilities": {LABEL_NAMES[i]: round(float(p), 4) for i, p in enumerate(probs)},
            },
            "features": feature_dict,
        }

    def _deterministic_fallback(self, event: dict[str, Any], feature_dict: dict[str, float]) -> dict[str, Any]:
        """Production circuit-breaker fallback when ML artifacts are unavailable."""
        priv = int(event.get("privilege_delta", 0))
        b_tx = int(event.get("bytes_transferred", 0))
        status = int(event.get("status_code", 200))
        off_hours = bool(event.get("is_off_hours", False))

        if priv >= 2:
            cls, score = "PRIVILEGE_ESCALATION", 0.90
        elif b_tx > 5_000_000:
            cls, score = "DATA_EXFILTRATION", 0.88
        elif status in (401, 403) and off_hours:
            cls, score = "BRUTE_FORCE", 0.72
        else:
            cls, score = "NORMAL", 0.08

        return {
            "anomaly_score": score,
            "is_anomaly": score >= 0.50,
            "predicted_class": cls,
            "severity": "CRITICAL" if score >= 0.85 else ("HIGH" if score >= 0.65 else "LOW"),
            "model_version": "rule-fallback-cb",
            "degraded_mode": True,
            "fallback_reason": self.degraded_reason,
            "signals": {"circuit_breaker": "active"},
            "features": feature_dict,
        }


ml_service = HybridMLInference()
