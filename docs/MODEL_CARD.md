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

## 2. HuggingFace Pretrained Transformer + PEFT LoRA (`train_transformer_lora.py`)

* **Architecture:** `sentence-transformers/all-MiniLM-L6-v2` (22.75M params) adapted via `peft.LoraConfig(TaskType.SEQ_CLS, r=4, target_modules=["query", "value"])` (with offline PyTorch Transformer fallback).
* **Parameter Efficiency:** **38,404** trainable LoRA + classification head parameters out of **22,753,160** total (**0.17%**).
* **Validation Comparison (180 train / 60 holdout across 24 distinct templates):**
  * Untrained / Zero-Shot Baseline: Accuracy `0.25`, Macro-F1 `0.1736`
  * PEFT LoRA Fine-Tuned (`4` classes: `IAM_PRIVILEGE_ESCALATION`, `DATA_EXFILTRATION`, `VULNERABILITY_RCE`, `SQL_PERFORMANCE_ISSUE`): Accuracy **`1.00`**, Macro-F1 **`1.00`**

---

## 3. RAG Evaluation & Governance Policy
* **Hybrid Retrieval:** TF-IDF + `TruncatedSVD` semantic dense embeddings + `BM25Okapi` sparse scoring + Reciprocal Rank Fusion over **14** NIST/CIS/OWASP/Runbook/SQL chunks.
* **Measured Eval Suite (`10` queries, `5` adversarial red-team probes):** `Recall@3 = 1.0`, `MRR@3 = 1.0`, `Avg Faithfulness = 0.975`, `Adversarial Block Rate = 1.0`.
* **MLOps Retrain & Drift Gate (`ml_pipeline/drift_monitor.py`, `ml_pipeline/retrain_pipeline.py`):** Evaluates PSI (`>= 0.25`) and two-sample KS p-value (`< 0.01`). Retrain pipeline compares candidate `macro_f1` & `pr_auc` before promoting to active in `ml_model_registry`.
* **Resilience:** Circuit-breaker fallback scores critical privilege escalations and exfiltration bursts deterministically during simulated model/LLM outages (`POST /api/v1/ops/chaos`).
