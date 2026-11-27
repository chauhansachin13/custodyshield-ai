# CustodyShield AI

**Institutional Financial Cybersecurity, MLOps, Multi-Agent RAG & SQL Performance Intelligence Platform**

CustodyShield AI is an end-to-end, production-styled enterprise platform built for **institutional asset servicing & custody engineering**. It solves real-world SOC alert fatigue, slow operational SQL analytics, PII leakage risks, and manual IAM/CVE remediation by unifying **PySpark data governance**, **PostgreSQL SQL performance tuning**, **hybrid PyTorch + Scikit-learn + MLflow MLOps**, **LoRA Transformer fine-tuning**, **LangGraph multi-agent RAG with automated evaluation**, a **Java Spring Boot middle-tier gateway**, a **React self-serve dashboard**, and **AWS/Azure Terraform IaC + CI/CD**.

---

## Real-World Problem & High-Impact Solution

In global custodian banking platforms, security and SRE teams process hundreds of thousands of IAM, API, and settlement logs daily alongside continuous CVE advisories. Manual investigation creates multi-hour triage bottlenecks, slow unindexed diagnostic queries, and high false-positive rates.

**CustodyShield AI** automates the entire workflow end-to-end:
1. **Governed Ingestion (`PySpark` + `PostgreSQL 16`):** Validates 250k+ IAM/API audit events, quarantines malformed records, and deterministically masks PII/JWTs/account IDs (`10,000` redactions applied, `99.992%` pass rate).
2. **SQL Performance Engineering (`EXPLAIN ANALYZE`):** Optimizes 250k-row operational security queries using composite B-Tree, covering `INCLUDE` (Index-Only Scan), partial, BRIN, and GIN trigram indexes + materialized views (**up to 396.94x speedup**).
3. **Hybrid AI/ML & MLOps (`PyTorch` + `Scikit-learn` + `MLflow`):** Combines unsupervised anomaly detection (`IsolationForest` ROC-AUC `0.99531` + `PyTorch` Autoencoder ROC-AUC `0.99901`) with supervised threat classification (`HistGradientBoosting` macro-F1 `0.91323`), MLflow experiment tracking, and PSI/KS drift checks.
4. **Transformer + LoRA Fine-Tuning:** Parameter-efficient LoRA (`rank=4`, `0.73%` trainable parameters: `772 / 106,180`) adapting a 2-layer PyTorch Transformer for incident/CVE classification (`0.25 -> 1.00` validation accuracy).
5. **Multi-Agent RAG Copilot & Evaluation (`LangGraph`):** Orchestrates `SecurityGuardrail` -> `SQLInvestigatorAgent` (read-only `EXPLAIN`-checked SQL) -> `CyberRAGAgent` (hybrid BM25 + dense vector retrieval over NIST SP 800-53, CIS, OWASP, and runbooks) -> `RemediationAutomationAgent` with **Human-in-the-Loop (HITL)** RBAC approval.
6. **End-to-End Enterprise Stack:** **React + TypeScript GUI** -> **Java 21/25 Spring Boot Middle-Tier Gateway** -> **Python FastAPI AI Engine** -> **PostgreSQL 16**, packaged with Docker, **AWS & Azure Terraform**, static IaC scanner, and **GitHub Actions CI/CD**.

---

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full component and sequence diagrams.

```text
React Dashboard (:5173)
   ├──► Java Spring Boot Gateway (:8080) ──► PostgreSQL 16 (:5432)
   │         └─ JPA Incidents, Audit Trail & Circuit-Breaker Proxy
   └──► Python FastAPI AI Engine (:8000)
             ├─ PyTorch + Scikit-learn + MLflow Inference & PSI/KS Drift
             ├─ LangGraph Multi-Agent RAG Copilot + RAG Evaluator
             ├─ Safe Read-Only SQL Lab (EXPLAIN cost gate + AST checks)
             └─ IAM Policy & Terraform IaC Security Scanners
```

---

## Verified Local Benchmarks

### SQL Tuning (`EXPLAIN (ANALYZE, BUFFERS)` on 250,000 PostgreSQL 16 Rows)
Full report: [docs/SQL_TUNING_REPORT.md](docs/SQL_TUNING_REPORT.md)

| Benchmark Query | Before (ms) | After (ms) | Speedup | Index Technique |
| :--- | ---: | ---: | ---: | :--- |
| `Q1_SERVICE_TIMELINE` | 6.45 | 0.02 | **339.47x** | Composite B-Tree `(service_name, event_time DESC)` |
| `Q2_USER_BEHAVIOR_LOOKBACK` | 5.62 | 0.03 | **208.15x** | Covering Index `INCLUDE (...)` (`Index Only Scan`) |
| `Q3_SUSPICIOUS_PARTIAL` | 7.14 | 0.02 | **396.94x** | Partial Index (`432 kB`) targeting high-risk events |
| `Q4_TIMERANGE_BRIN` | 5.81 | 1.04 | **5.59x** | BRIN Index (`24 kB`) on `event_time` |

---

## Quickstart (Local End-to-End)

### Prerequisites
- Python 3.11+, PostgreSQL 16+, Java 21+, Maven 3.9+, Node.js 20+

### 1. Bootstrap Data, SQL Benchmarks & Models
```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r services/ai-engine/requirements.txt
createdb custodyshield
./scripts/bootstrap_all.sh
```

### 2. Start All Services (FastAPI + Java Spring Boot + React UI)
```bash
./scripts/run_local.sh
```
Open `http://127.0.0.1:5173` in your browser. Pre-seeded RBAC demo accounts:
* `sec_admin` / `Admin@2026` (`SECURITY_ADMIN` — full HITL patch approval)
* `soc_analyst` / `Analyst@2026` (`SOC_ANALYST` — triage, SQL lab, copilot)
* `auditor` / `Auditor@2026` (`AUDITOR` — read-only governance inspection)

### 3. Run All Quality & Security Checks
```bash
PYTHONPATH=.:services/ai-engine pytest -v services/ai-engine/tests
ruff check data_pipeline ml_pipeline services/ai-engine infra/verify_iac.py db/sql_tuning_benchmark.py
bandit -q -r services/ai-engine/app ml_pipeline data_pipeline infra/verify_iac.py
python infra/verify_iac.py
(cd services/java-gateway && mvn test)
(cd apps/web-dashboard && npm run build)
```

---

## Documentation
* [System Architecture & SDLC Design](docs/ARCHITECTURE.md)
* [ML & LoRA Transformer Model Card](docs/MODEL_CARD.md)
* [SQL Performance Tuning Report](docs/SQL_TUNING_REPORT.md)
* [Live Production Incident Runbook](docs/PRODUCTION_RUNBOOK.md)
* [GitHub Copilot Engineering Conventions](.github/copilot-instructions.md)
