# CustodyShield AI

[![CustodyShield CI/CD & DevSecOps](https://github.com/chauhansachin13/custodyshield-ai/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/chauhansachin13/custodyshield-ai/actions/workflows/ci-cd.yml)

**Institutional Financial Cybersecurity, MLOps, Multi-Agent RAG, RPA Automation & SQL Performance Platform**

CustodyShield AI is an end-to-end enterprise platform modeled on **institutional asset servicing and custody engineering**. It unifies **PySpark data governance & PII redaction**, **PostgreSQL SQL tuning + tracing + index advisory**, **hybrid PyTorch + Scikit-learn + MLflow MLOps with automated retraining gate**, **HuggingFace MiniLM + PEFT LoRA fine-tuning**, **multi-turn LangGraph RAG chatbot with Prompt A/B & adversarial evaluation**, **RPA remediation workflows**, **IAM/Terraform/SBOM security scanners**, a **Java Spring Boot 3.4 middle tier**, a **React TypeScript dashboard**, and **AWS/Azure Terraform + CI/CD**.

---

## End-to-End Architecture

```text
React TypeScript GUI (:5173)
   └──► Java Spring Boot 3.4 Middle-Tier Gateway (:8080)
             ├──► PostgreSQL 16 (:5432) [JPA: Incidents, CVEs, RPA Tickets, SQL Traces, Audit]
             └──► Python FastAPI AI Engine (:8000) [Rate Limited + JWT RBAC + Prometheus]
                       ├─ PyTorch Autoencoder + IsolationForest + HGB + MLOps Retrain Gate
                       ├─ HuggingFace MiniLM + PEFT LoRA Classifier (0.17% trainable params)
                       ├─ Multi-Turn LangGraph Chatbot (SQL Investigator + Hybrid RAG + RPA)
                       ├─ SQL Index Advisor, EXPLAIN Benchmarks & DB Stats Profiler
                       └─ IAM Policy, Terraform IaC & SBOM Dependency Scanners
```

---

## Verified Local & CI Benchmarks

| Subsystem | Observed Result |
| :--- | :--- |
| **PySpark Governance ETL** | `250,020` staging rows -> `250,000` valid, `20` quarantined (`99.992%` pass), `10,000` PII redactions |
| **PostgreSQL 16 `EXPLAIN ANALYZE`** | `Q1`: `6.45ms -> 0.02ms` (**339.47x**) · `Q2`: `5.62ms -> 0.03ms` (**208.15x**, `Index Only Scan`) · `Q3`: `7.14ms -> 0.02ms` (**396.94x**) · `Q4`: `5.81ms -> 1.04ms` (**5.59x**, BRIN) |
| **Hybrid ML (`200k` train / `50k` test)** | `PyTorch` Autoencoder ROC-AUC `0.99901` · `IsolationForest` ROC-AUC `0.99531` · PR-AUC `0.89715` · `HistGradientBoosting` Macro-F1 `0.91323` |
| **HuggingFace PEFT LoRA** | `all-MiniLM-L6-v2` (`22.75M` params, `0.17%` trainable): `0.25 -> 1.00` holdout accuracy |
| **Hybrid RAG & Guardrail Eval** | `Recall@3 = 1.00` · `MRR@3 = 1.00` · `Faithfulness = 0.975` · `Adversarial Block Rate = 1.00` (`10` eval queries, `5` red-team probes) |

---

## Quickstart

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r services/ai-engine/requirements.txt
createdb custodyshield
./scripts/bootstrap_all.sh
./scripts/run_local.sh
```

Open `http://127.0.0.1:5173`. Demo RBAC personas:
* `sec_admin` / `Admin@2026` (`SECURITY_ADMIN` — HITL approvals, RPA playbook execution, MLOps retrain & chaos drills)
* `soc_analyst` / `Analyst@2026` (`SOC_ANALYST` — triage, SQL lab & advisor, chatbot, scanners)
* `auditor` / `Auditor@2026` (`AUDITOR` — read-only inspection)

## Documentation
* [Architecture & SDLC Design](docs/ARCHITECTURE.md)
* [ML, PEFT LoRA & RAG Model Card](docs/MODEL_CARD.md)
* [SQL Performance Tuning Report](docs/SQL_TUNING_REPORT.md)
* [Live Production Incident Runbook](docs/PRODUCTION_RUNBOOK.md)
* [GitHub Copilot Engineering Conventions](.github/copilot-instructions.md)
