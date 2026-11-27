# CustodyShield AI — Model Card

## 1. Hybrid Threat Detection Ensemble (`custodyshield-hybrid v1.0.0`)

| Component | Type | Purpose | Verified Holdout Metric (50,000 rows) |
| :--- | :--- | :--- | :--- |
| `IsolationForest` | Unsupervised (`Scikit-learn`) | Outliers in high-dimensional IAM/API features | ROC-AUC: **0.99531** |
| `SecurityAutoencoder` | Unsupervised (`PyTorch` 11->16->4->16->11) | Non-linear reconstruction MSE anomaly scoring | ROC-AUC: **0.99901** |
| Hybrid Anomaly Blend | Weighted Unsupervised + Supervised | Alert prioritization score | PR-AUC: **0.89715** |
| `HistGradientBoostingClassifier` | Supervised 4-Class (`NORMAL`, `PRIVILEGE_ESCALATION`, `DATA_EXFILTRATION`, `BRUTE_FORCE`) | Incident classification & triage routing | Macro-F1: **0.91323** |

### Shared Feature Engineering (`ml_pipeline/features.py`)
`log_bytes`, `log_latency`, `privilege_delta`, `is_off_hours_num`, `is_auth_failure`, `is_server_error`, `is_high_risk_service`, `is_high_risk_action`, `is_untrusted_geo`, `bytes_per_ms`, `priv_x_offhours`.
Training and online FastAPI inference share the exact same transformation module to eliminate training-serving skew.

---

## 2. Parameter-Efficient Transformer Fine-Tuning (`train_transformer_lora.py`)

* **Architecture:** 2-Layer `nn.TransformerEncoder` (4 attention heads, `d_model=64`) adapted via custom `LoRALinear` (`rank=4`, `alpha=8.0`).
* **Parameter Efficiency:** **772** trainable LoRA/head parameters out of **106,180** total (**0.73%**).
* **Validation Comparison:**
  * Untrained / Zero-Shot Baseline: Accuracy `0.25`, Macro-F1 `0.10`
  * LoRA Fine-Tuned (`4` classes: `IAM_PRIVILEGE_ESCALATION`, `DATA_EXFILTRATION`, `VULNERABILITY_RCE`, `SQL_PERFORMANCE_ISSUE`): Accuracy **`1.00`**, Macro-F1 **`1.00`**

---

## 3. Governance, Drift & Circuit-Breaker Policy
* **MLflow Tracking:** Logged to `artifacts/mlflow.db` under experiment `custodyshield-threat-detection`.
* **Drift Gate (`ml_pipeline/drift_monitor.py`):** Evaluates PSI (`>= 0.25`) and two-sample KS p-value (`< 0.01`). Two or more drifted features flag `RETRAIN_REQUIRED`.
* **Resilience:** If model weights are unavailable at runtime, `HybridMLInference` triggers a circuit breaker and falls back to deterministic cyber-risk rules (`degraded_mode: true`).
