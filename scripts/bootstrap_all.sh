#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

source .venv/bin/activate

echo "[1/6] Applying PostgreSQL schema..."
psql -d custodyshield -f db/schema.sql

echo "[2/6] Generating 250,000 synthetic IAM/API/CVE telemetry rows..."
python data_pipeline/generate_synthetic_data.py --events 250000

echo "[3/6] Running PySpark Data Governance & PII Redaction ETL..."
python data_pipeline/spark_governance_etl.py

echo "[4/6] Running Before/After SQL EXPLAIN ANALYZE Benchmarks..."
python db/sql_tuning_benchmark.py

echo "[5/6] Training Hybrid ML/PyTorch, LoRA Transformer & Drift Monitor..."
python ml_pipeline/train_models.py
python ml_pipeline/train_transformer_lora.py
python ml_pipeline/drift_monitor.py

echo "[6/6] Verifying IaC security & running Pytest..."
python infra/verify_iac.py
PYTHONPATH=.:services/ai-engine pytest -v services/ai-engine/tests
