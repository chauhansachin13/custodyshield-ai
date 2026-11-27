# GitHub Copilot & Engineering Guidelines — CustodyShield AI

## Architecture Context
- `services/ai-engine`: Python 3.11 FastAPI service owning ML inference, PyTorch/LoRA models, LangGraph multi-agent orchestration, RAG evaluation, and security scanners.
- `services/java-gateway`: Java Spring Boot 3 middle tier owning RBAC gateway, incident workflow persistence, PostgreSQL JPA repositories, and AI engine circuit-breaker integration.
- `apps/web-dashboard`: React + TypeScript self-serve SOC, SQL tuning, and compliance console.
- `data_pipeline` & `ml_pipeline`: PySpark data governance/PII redaction ETL, feature engineering, MLflow training, and PSI/KS drift checks.
- `db`: PostgreSQL 16 schema, composite/partial/BRIN index migrations, and `EXPLAIN (ANALYZE, BUFFERS)` benchmarks.

## Coding & Security Standards
1. **Never bypass SQL safety:** All agent-generated or dynamic SQL must pass through the read-only AST/keyword guard (`SELECT`/`WITH` only, `EXPLAIN` cost gate, forced `LIMIT`, parameterized values).
2. **PII & Secret Hygiene:** Sensitive fields (emails, JWTs, account numbers, SSNs) must pass `redact_pii()` before storage in `raw_payload` or inclusion in LLM prompts. Never commit real keys or tokens.
3. **Feature Parity:** Feature calculations for training and online inference must import `ml_pipeline/features.py`—never duplicate feature math.
4. **Resilience First:** AI/LLM calls must wrap external providers with timeouts and deterministic fallback logic so core triage remains operational during LLM outages.
5. **Testing & Checks:** Every PR must pass `pytest`, `ruff check`, `bandit -r services/ai-engine/app`, `mvn test`, and `npm run build`.
