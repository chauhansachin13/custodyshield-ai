FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl libpq5 && rm -rf /var/lib/apt/lists/*

COPY services/ai-engine/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY data_pipeline ./data_pipeline
COPY ml_pipeline ./ml_pipeline
COPY infra/verify_iac.py ./infra/verify_iac.py
COPY services/ai-engine/app ./services/ai-engine/app

ENV PYTHONPATH=/app:/app/services/ai-engine
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD curl -fsS http://localhost:8000/health/live || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
