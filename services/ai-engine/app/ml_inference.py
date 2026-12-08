"""Hybrid ML + PyTorch + PEFT LoRA Inference Service with Circuit-Breaker Fallback."""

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
from ml_pipeline.features import FEATURE_COLUMNS, extract_feature_dict, extract_features  # noqa: E402
from ml_pipeline.train_models import LABEL_NAMES, SecurityAutoencoder  # noqa: E402
from ml_pipeline.train_transformer_lora import CLASSES as LORA_CLASSES  # noqa: E402

TRUSTED_SKOPS_TYPES = [
    "sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor",
    "sklearn.tree._tree.Tree",
]
HF_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
HF_MODEL_REV = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"


class HybridMLInference:
    """Loads Scikit-Learn + PyTorch + PEFT LoRA models and degrades cleanly if artifacts are unavailable."""

    def __init__(self, model_dir: Path | None = None) -> None:
        self.model_dir = model_dir or settings.model_artifact_dir
        self.loaded = False
        self.degraded_reason: str | None = None
        self.bundle: dict[str, Any] = {}
        self.autoencoder: SecurityAutoencoder | None = None
        self.metrics: dict[str, Any] = {}
        self.lora_metrics: dict[str, Any] = {}
        self._lora_tokenizer: Any = None
        self._lora_model: Any = None
        self.load()

    def load(self) -> None:
        try:
            bundle_path = self.model_dir / "sklearn_bundle.skops"
            ae_path = self.model_dir / "autoencoder.pt"
            metrics_path = self.model_dir / "model_metrics.json"
            lora_path = self.model_dir / "lora_adapter" / "lora_metrics.json"

            self.bundle = sio.load(bundle_path, trusted=TRUSTED_SKOPS_TYPES)

            x_dim = len(self.bundle["scaler"].mean_)
            ae = SecurityAutoencoder(x_dim)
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

    def _ensure_lora_loaded(self) -> bool:
        if self._lora_model is not None and self._lora_tokenizer is not None:
            return True
        peft_dir = self.model_dir / "lora_adapter" / "peft_weights"
        if not peft_dir.exists():
            return False
        try:
            from peft import PeftModel
            from transformers import AutoModelForSequenceClassification, AutoTokenizer

            self._lora_tokenizer = AutoTokenizer.from_pretrained(HF_MODEL_NAME, revision=HF_MODEL_REV, local_files_only=True)
            base = AutoModelForSequenceClassification.from_pretrained(
                HF_MODEL_NAME, revision=HF_MODEL_REV, num_labels=len(LORA_CLASSES), local_files_only=True
            )
            self._lora_model = PeftModel.from_pretrained(base, str(peft_dir))
            self._lora_model.eval()
            return True
        except Exception:
            return False

    def classify_security_text(self, text: str) -> dict[str, Any]:
        """Classify security alert / CVE / SQL text using fine-tuned HuggingFace PEFT LoRA."""
        if self._ensure_lora_loaded():
            enc = self._lora_tokenizer([text], padding=True, truncation=True, max_length=48, return_tensors="pt")
            with torch.no_grad():
                logits = self._lora_model(**enc).logits[0]
                probs = torch.softmax(logits, dim=0).numpy()
            pred_idx = int(np.argmax(probs))
            return {
                "predicted_class": LORA_CLASSES[pred_idx],
                "confidence": round(float(probs[pred_idx]), 4),
                "backend": "huggingface_peft_lora",
                "probabilities": {LORA_CLASSES[i]: round(float(p), 4) for i, p in enumerate(probs)},
            }

        # Deterministic semantic keyword fallback if local HF cache unavailable
        t = text.lower()
        scores = {
            "IAM_PRIVILEGE_ESCALATION": 0.1 + (0.75 if any(k in t for k in ("iam", "role", "privilege", "mfa", "sts")) else 0.0),
            "DATA_EXFILTRATION": 0.1 + (0.75 if any(k in t for k in ("export", "exfil", "mb", "swift", "bola", "dump")) else 0.0),
            "VULNERABILITY_RCE": 0.1 + (0.75 if any(k in t for k in ("cve", "cvss", "rce", "tomcat", "spring", "sbom")) else 0.0),
            "SQL_PERFORMANCE_ISSUE": 0.1 + (0.75 if any(k in t for k in ("sql", "seq scan", "index", "latency", "brin", "postgres")) else 0.0),
        }
        tot = sum(scores.values())
        probs_map = {k: round(v / tot, 4) for k, v in scores.items()}
        best = max(probs_map, key=lambda k: probs_map[k])
        return {
            "predicted_class": best,
            "confidence": probs_map[best],
            "backend": "semantic_rule_fallback",
            "probabilities": probs_map,
        }

    def predict_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Score a single IAM/API event returning anomaly score, class, and feature attributions."""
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

        unsup_norm = min(1.0, 0.5 * min(iso_raw / 0.85, 1.0) + 0.5 * min(ae_mse / (ae_thresh * 2.0 + 1e-6), 1.0))
        sup_threat_prob = float(1.0 - probs[0])
        anomaly_score = round(float(0.4 * unsup_norm + 0.6 * sup_threat_prob), 4)

        severity = (
            "CRITICAL"
            if anomaly_score >= 0.80 or (event.get("privilege_delta", 0) >= 2 and event.get("is_off_hours"))
            else ("HIGH" if anomaly_score >= 0.55 else ("MEDIUM" if anomaly_score >= 0.30 else "LOW"))
        )

        # Standardized deviation feature attributions sorted by impact magnitude
        attributions = sorted(
            [
                {"feature": col, "z_score": round(float(z), 2), "value": feature_dict[col]}
                for col, z in zip(FEATURE_COLUMNS, X_scaled[0])
            ],
            key=lambda item: abs(item["z_score"]),
            reverse=True,
        )[:6]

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
            "feature_attributions": attributions,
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
            "feature_attributions": [],
            "features": feature_dict,
        }


ml_service = HybridMLInference()
