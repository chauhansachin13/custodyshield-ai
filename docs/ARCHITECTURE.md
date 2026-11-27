# System Architecture & SDLC Design

## High-Level Component Flow

```mermaid
flowchart LR
    User["SOC Analyst / Admin / Auditor"] --> UI["React TypeScript GUI (:5173)"]
    UI --> GW["Java Spring Boot Middle-Tier (:8080)"]
    UI --> AI["Python FastAPI AI Engine (:8000)"]
    GW --> PG[("PostgreSQL 16 DB")]
    GW --> AI
    AI --> PG
    AI --> ML["PyTorch + Scikit-learn + MLflow"]
    AI --> LG["LangGraph Multi-Agent RAG"]
    ETL["PySpark Data Governance & PII Redaction"] --> PG
    IaC["AWS & Azure Terraform + Static Scanner"] -.-> Cloud["ECS / Azure Container Apps + Managed Postgres"]
```

## LangGraph Multi-Agent State Machine

```mermaid
flowchart TD
    Q["Analyst Question / Incident ID"] --> G["SecurityGuardrail (PII Redact + OWASP LLM01 Check)"]
    G -->|Injection Blocked| END1["Audit Log & Safe Refusal"]
    G -->|Safe| S["SQLInvestigatorAgent (Read-Only AST + EXPLAIN Cost Gate)"]
    S --> R["CyberRAGAgent (BM25 + Dense Vector + Reranker)"]
    R --> A["RemediationAutomationAgent (Grounded Synthesis + Least-Privilege Diff)"]
    A --> H["HITL Approval Gate (SECURITY_ADMIN RBAC)"]
```

## Security & Governance Controls
1. **Least-Privilege RBAC:** JWT claims separate `AUDITOR` (read-only), `SOC_ANALYST` (triage & investigation), and `SECURITY_ADMIN` (HITL remediation approvals).
2. **Data Governance:** `data_pipeline/pii_governance.py` masks emails, SSNs, JWTs, AWS access keys, and custody account numbers in both batch PySpark ETL and real-time LLM prompts.
3. **Read-Only Text-to-SQL:** Rejects multi-statement queries, comments, DDL/DML keywords, and non-allowlisted system catalogs; checks query cost via `EXPLAIN (FORMAT JSON)` prior to execution.
4. **Cloud IaC Controls:** Both `infra/aws/main.tf` and `infra/azure/main.tf` enforce private database subnets, KMS/encryption at rest, and zero wildcard IAM actions, verified automatically by `infra/verify_iac.py`.
