"""PySpark Data Governance, Quality Gate & PostgreSQL Loader Pipeline.

Reads raw staging telemetry, enforces schema/range Data Quality (DQ) checks,
applies deterministic PII/token redaction, generates Spark SQL aggregates,
and loads clean governed records into PostgreSQL using streaming COPY.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
from pathlib import Path

import pandas as pd
import psycopg

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from data_pipeline.pii_governance import DataQualityReport, redact_payload  # noqa: E402

DEFAULT_DSN = os.getenv("DATABASE_URL", "postgresql://sachinchauhan@localhost:5432/custodyshield")


def _run_pyspark_governance(input_parquet: Path, clean_parquet: Path, quarantine_parquet: Path) -> DataQualityReport:
    from pyspark.sql import SparkSession
    from pyspark.sql import functions as F
    from pyspark.sql.types import IntegerType, StringType, StructField, StructType

    spark = (
        SparkSession.builder.appName("CustodyShield-Governance-ETL")
        .master("local[*]")
        .config("spark.driver.memory", "2g")
        .config("spark.sql.execution.arrow.pyspark.enabled", "true")
        .config("spark.ui.enabled", "false")
        .getOrCreate()
    )
    spark.sparkContext.setLogLevel("ERROR")

    try:
        df = spark.read.parquet(str(input_parquet))
        total_rows = df.count()

        # Data Quality Gate: valid status_code, non-negative bytes/latency, valid 2-char country
        dq_condition = (
            F.col("user_id").isNotNull()
            & F.col("service_name").isNotNull()
            & (F.col("status_code").between(100, 599))
            & (F.col("bytes_transferred") >= 0)
            & (F.col("latency_ms") >= 0)
            & (F.length(F.col("geo_country")) == 2)
        )

        quarantined_df = df.filter(~dq_condition)
        valid_df = df.filter(dq_condition)
        quarantined_count = quarantined_df.count()
        valid_count = valid_df.count()

        quarantined_df.write.mode("overwrite").parquet(str(quarantine_parquet))

        redact_schema = StructType(
            [
                StructField("clean_json", StringType(), False),
                StructField("hits", IntegerType(), False),
            ]
        )

        @F.udf(redact_schema)
        def redact_udf(raw_json: str):
            clean, hits = redact_payload(raw_json or "{}")
            return (json.dumps(clean), int(hits))

        governed_df = (
            valid_df.withColumn("_redacted", redact_udf(F.col("raw_payload")))
            .withColumn("raw_payload", F.col("_redacted.clean_json"))
            .withColumn("pii_hits", F.col("_redacted.hits"))
            .withColumn("pii_redacted", F.lit(True))
            .drop("_redacted")
        )

        pii_redactions = int(governed_df.agg(F.coalesce(F.sum("pii_hits"), F.lit(0))).collect()[0][0])

        # Spark SQL governance summary per service
        governed_df.createOrReplaceTempView("governed_events")
        summary_df = spark.sql(
            """
            SELECT service_name,
                   COUNT(*) AS events,
                   SUM(CASE WHEN privilege_delta > 0 THEN 1 ELSE 0 END) AS priv_escalations,
                   ROUND(AVG(latency_ms), 2) AS avg_latency_ms
            FROM governed_events
            GROUP BY service_name
            ORDER BY events DESC
            """
        )
        summary_df.show(truncate=False)

        governed_df.drop("pii_hits").write.mode("overwrite").parquet(str(clean_parquet))

        return DataQualityReport(
            total_rows=total_rows,
            valid_rows=valid_count,
            quarantined_rows=quarantined_count,
            pii_redactions_applied=pii_redactions,
            pass_rate=valid_count / max(total_rows, 1),
        )
    finally:
        spark.stop()


def _run_pandas_fallback(input_parquet: Path, clean_parquet: Path, quarantine_parquet: Path) -> DataQualityReport:
    df = pd.read_parquet(input_parquet)
    total_rows = len(df)
    valid_mask = (
        df["user_id"].notna()
        & df["service_name"].notna()
        & df["status_code"].between(100, 599)
        & (df["bytes_transferred"] >= 0)
        & (df["latency_ms"] >= 0)
        & (df["geo_country"].astype(str).str.len() == 2)
    )
    quarantined = df[~valid_mask].copy()
    valid = df[valid_mask].copy()
    quarantined.to_parquet(quarantine_parquet, index=False)

    total_hits = 0
    cleaned_payloads = []
    for raw in valid["raw_payload"]:
        clean, hits = redact_payload(raw)
        total_hits += hits
        cleaned_payloads.append(json.dumps(clean))
    valid["raw_payload"] = cleaned_payloads
    valid["pii_redacted"] = True
    valid.to_parquet(clean_parquet, index=False)

    return DataQualityReport(
        total_rows=total_rows,
        valid_rows=len(valid),
        quarantined_rows=len(quarantined),
        pii_redactions_applied=total_hits,
        pass_rate=len(valid) / max(total_rows, 1),
    )


def load_to_postgres(
    dsn: str,
    users_csv: Path,
    cves_json: Path,
    clean_parquet: Path,
    kb_json: Path,
) -> None:
    users_df = pd.read_csv(users_csv)
    cves = json.loads(cves_json.read_text())
    kb_docs = json.loads(kb_json.read_text())
    events_df = pd.read_parquet(clean_parquet)

    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE governance_audit_log, security_incidents, iam_audit_events, cve_vulnerabilities, kb_documents, users RESTART IDENTITY CASCADE;")

            with cur.copy(
                "COPY users (user_id, username, email_masked, department, role, privilege_tier, mfa_enabled) FROM STDIN"
            ) as copy:
                for row in users_df.itertuples(index=False):
                    copy.write_row(tuple(row))
            cur.execute("SELECT setval(pg_get_serial_sequence('users', 'user_id'), COALESCE(MAX(user_id), 1)) FROM users;")

            for c in cves:
                cur.execute(
                    """
                    INSERT INTO cve_vulnerabilities
                    (cve_id, service_name, package_name, installed_version, fixed_version, cvss_score, severity, exploit_available, status, description, remediation_steps)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (cve_id) DO UPDATE SET status = EXCLUDED.status;
                    """,
                    (
                        c["cve_id"],
                        c["service_name"],
                        c["package_name"],
                        c["installed_version"],
                        c["fixed_version"],
                        c["cvss_score"],
                        c["severity"],
                        c["exploit_available"],
                        c["status"],
                        c["description"],
                        c["remediation_steps"],
                    ),
                )

            # Copy clean governed audit events via CSV stream for fast 250k+ ingestion
            cols = [
                "event_time",
                "user_id",
                "service_name",
                "action",
                "resource_uri",
                "source_ip",
                "geo_country",
                "status_code",
                "latency_ms",
                "bytes_transferred",
                "privilege_delta",
                "is_off_hours",
                "pii_redacted",
                "raw_payload",
                "anomaly_label",
            ]
            buf = io.StringIO()
            events_df[cols].to_csv(buf, index=False, header=False)
            buf.seek(0)
            with cur.copy(f"COPY iam_audit_events ({', '.join(cols)}) FROM STDIN WITH (FORMAT csv)") as copy:
                while chunk := buf.read(1024 * 512):
                    copy.write(chunk)

            for doc in kb_docs:
                cur.execute(
                    """
                    INSERT INTO kb_documents (doc_id, title, category, chunk_index, content, metadata)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (doc_id) DO UPDATE SET content = EXCLUDED.content, metadata = EXCLUDED.metadata;
                    """,
                    (
                        doc["doc_id"],
                        doc["title"],
                        doc["category"],
                        doc["chunk_index"],
                        doc["content"],
                        json.dumps(doc.get("metadata", {})),
                    ),
                )

            cur.execute(
                """
                INSERT INTO governance_audit_log (actor, actor_role, action_type, target_resource, outcome, details)
                VALUES ('spark-governance-etl', 'SYSTEM', 'BATCH_INGEST_AND_REDACT', 'iam_audit_events', 'SUCCESS', %s)
                """,
                (json.dumps({"rows_loaded": len(events_df)}),),
            )
        conn.commit()
    print(f"Loaded {len(users_df)} users, {len(cves)} CVEs, {len(kb_docs)} KB docs, and {len(events_df)} governed events into PostgreSQL.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run PySpark Governance ETL and load PostgreSQL")
    parser.add_argument("--data-dir", type=Path, default=Path("data/generated"))
    parser.add_argument("--kb-file", type=Path, default=Path("data_pipeline/knowledge_base/security_controls.json"))
    parser.add_argument("--dsn", default=DEFAULT_DSN)
    parser.add_argument("--skip-db", action="store_true")
    parser.add_argument("--engine", choices=["auto", "pyspark", "pandas"], default="auto")
    args = parser.parse_args()

    raw_parquet = args.data_dir / "raw_staging_events.parquet"
    clean_parquet = args.data_dir / "clean_governed_events.parquet"
    quarantine_parquet = args.data_dir / "quarantined_events.parquet"

    if args.engine == "pandas":
        report = _run_pandas_fallback(raw_parquet, clean_parquet, quarantine_parquet)
    else:
        try:
            report = _run_pyspark_governance(raw_parquet, clean_parquet, quarantine_parquet)
            engine_used = "pyspark"
        except Exception as exc:
            if args.engine == "pyspark":
                raise
            print(f"PySpark JVM runtime fallback triggered ({exc}); executing governed Pandas ETL.")
            report = _run_pandas_fallback(raw_parquet, clean_parquet, quarantine_parquet)
            engine_used = "pandas_fallback"
        else:
            engine_used = "pyspark"
        print(f"ETL engine={engine_used} report={json.dumps(report.to_dict())}")

    (args.data_dir / "dq_report.json").write_text(json.dumps(report.to_dict(), indent=2))

    if not args.skip_db:
        load_to_postgres(
            args.dsn,
            args.data_dir / "users.csv",
            args.data_dir / "cves.json",
            clean_parquet,
            args.kb_file,
        )


if __name__ == "__main__":
    main()
