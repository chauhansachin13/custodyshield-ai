#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

trap 'kill 0' EXIT

echo "Starting FastAPI AI Engine on :8000..."
(source .venv/bin/activate && PYTHONPATH="$ROOT_DIR:$ROOT_DIR/services/ai-engine" uvicorn app.main:app --host 127.0.0.1 --port 8000) &

echo "Starting Java Spring Boot Middle-Tier Gateway on :8080..."
(cd services/java-gateway && mvn -q spring-boot:run) &

echo "Starting React Vite Dashboard on :5173..."
(cd apps/web-dashboard && npm run dev) &

wait
