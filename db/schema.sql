-- CustodyShield AI PostgreSQL 16 Schema
-- Covers IAM/API audit telemetry, security incident triage, CVE vulnerability management,
-- RAG knowledge base chunks, ML model registry, and immutable governance audit trail.

CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS btree_gin;

CREATE TABLE IF NOT EXISTS users (
    user_id         SERIAL PRIMARY KEY,
    username        VARCHAR(64) NOT NULL UNIQUE,
    email_masked    VARCHAR(128) NOT NULL,
    department      VARCHAR(64) NOT NULL,
    role            VARCHAR(32) NOT NULL CHECK (role IN ('SOC_ANALYST', 'SECURITY_ADMIN', 'AUDITOR', 'TRADING_ENGINEER', 'CUSTODY_OPS')),
    privilege_tier  SMALLINT NOT NULL CHECK (privilege_tier BETWEEN 1 AND 5),
    mfa_enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS iam_audit_events (
    event_id          BIGSERIAL PRIMARY KEY,
    event_time        TIMESTAMPTZ NOT NULL,
    user_id           INT NOT NULL REFERENCES users(user_id),
    service_name      VARCHAR(64) NOT NULL,
    action            VARCHAR(64) NOT NULL,
    resource_uri      TEXT NOT NULL,
    source_ip         INET NOT NULL,
    geo_country       CHAR(2) NOT NULL,
    status_code       SMALLINT NOT NULL,
    latency_ms        REAL NOT NULL,
    bytes_transferred BIGINT NOT NULL,
    privilege_delta   SMALLINT NOT NULL DEFAULT 0,
    is_off_hours      BOOLEAN NOT NULL DEFAULT FALSE,
    pii_redacted      BOOLEAN NOT NULL DEFAULT TRUE,
    raw_payload       JSONB NOT NULL DEFAULT '{}'::jsonb,
    anomaly_label     SMALLINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS security_incidents (
    incident_id       BIGSERIAL PRIMARY KEY,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_id          BIGINT REFERENCES iam_audit_events(event_id),
    user_id           INT REFERENCES users(user_id),
    service_name      VARCHAR(64) NOT NULL,
    title             VARCHAR(200) NOT NULL,
    severity          VARCHAR(16) NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    status            VARCHAR(24) NOT NULL CHECK (status IN ('OPEN', 'TRIAGED', 'PENDING_APPROVAL', 'RESOLVED', 'FALSE_POSITIVE')),
    anomaly_score     REAL NOT NULL,
    predicted_class   VARCHAR(48) NOT NULL,
    model_version     VARCHAR(48) NOT NULL,
    rag_summary       TEXT,
    recommended_patch JSONB,
    approved_by       VARCHAR(64),
    citations         JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS cve_vulnerabilities (
    cve_id            VARCHAR(32) PRIMARY KEY,
    service_name      VARCHAR(64) NOT NULL,
    package_name      VARCHAR(128) NOT NULL,
    installed_version VARCHAR(48) NOT NULL,
    fixed_version     VARCHAR(48),
    cvss_score        REAL NOT NULL CHECK (cvss_score BETWEEN 0.0 AND 10.0),
    severity          VARCHAR(16) NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    exploit_available BOOLEAN NOT NULL DEFAULT FALSE,
    status            VARCHAR(24) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'PATCH_IN_PROGRESS', 'RESOLVED', 'ACCEPTED_RISK')),
    description       TEXT NOT NULL,
    remediation_steps TEXT NOT NULL,
    detected_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS kb_documents (
    doc_id      VARCHAR(64) PRIMARY KEY,
    title       VARCHAR(200) NOT NULL,
    category    VARCHAR(48) NOT NULL,
    chunk_index INT NOT NULL DEFAULT 0,
    content     TEXT NOT NULL,
    embedding   DOUBLE PRECISION[],
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS ml_model_registry (
    model_id    SERIAL PRIMARY KEY,
    model_name  VARCHAR(64) NOT NULL,
    version     VARCHAR(32) NOT NULL,
    framework   VARCHAR(32) NOT NULL,
    metrics     JSONB NOT NULL,
    is_active   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (model_name, version)
);

CREATE TABLE IF NOT EXISTS governance_audit_log (
    audit_id        BIGSERIAL PRIMARY KEY,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor           VARCHAR(64) NOT NULL,
    actor_role      VARCHAR(32) NOT NULL,
    action_type     VARCHAR(64) NOT NULL,
    target_resource VARCHAR(128) NOT NULL,
    outcome         VARCHAR(24) NOT NULL,
    details         JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS remediation_tickets (
    ticket_id       BIGSERIAL PRIMARY KEY,
    incident_id     BIGINT REFERENCES security_incidents(incident_id),
    cve_id          VARCHAR(32) REFERENCES cve_vulnerabilities(cve_id),
    ticket_type     VARCHAR(48) NOT NULL CHECK (ticket_type IN ('IAM_POLICY_PATCH', 'CVE_VERSION_PIN', 'TERRAFORM_HARDENING', 'SQL_INDEX_DDL')),
    target_service  VARCHAR(64) NOT NULL,
    title           VARCHAR(200) NOT NULL,
    status          VARCHAR(24) NOT NULL DEFAULT 'PENDING_HITL' CHECK (status IN ('PENDING_HITL', 'EXECUTED', 'REJECTED')),
    artifact_diff   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by      VARCHAR(64) NOT NULL,
    approved_by     VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    executed_at     TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS sql_query_traces (
    trace_id             BIGSERIAL PRIMARY KEY,
    traced_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor                VARCHAR(64) NOT NULL,
    sql_text             TEXT NOT NULL,
    plan_node            VARCHAR(160) NOT NULL,
    execution_time_ms    REAL NOT NULL,
    planning_time_ms     REAL NOT NULL,
    total_cost           REAL NOT NULL,
    shared_hit_blocks    INT NOT NULL DEFAULT 0,
    shared_read_blocks   INT NOT NULL DEFAULT 0,
    rows_returned        INT NOT NULL DEFAULT 0,
    index_recommendation TEXT
);

CREATE TABLE IF NOT EXISTS copilot_chat_history (
    message_id   BIGSERIAL PRIMARY KEY,
    session_id   VARCHAR(64) NOT NULL,
    actor        VARCHAR(64) NOT NULL,
    role         VARCHAR(16) NOT NULL CHECK (role IN ('user', 'assistant')),
    content      TEXT NOT NULL,
    agent_trace  JSONB NOT NULL DEFAULT '[]'::jsonb,
    citations    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_chat_session_time
    ON copilot_chat_history (session_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_sql_traces_time
    ON sql_query_traces (traced_at DESC);
