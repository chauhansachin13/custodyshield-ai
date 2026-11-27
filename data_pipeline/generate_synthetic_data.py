"""Deterministic synthetic institutional custody telemetry generator.

Produces realistic IAM/API audit events (with intentional anomalies and unmasked
staging PII so the PySpark governance ETL exercises PII redaction and DQ gates),
institutional user profiles, and NVD-style CVE exposures.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

SERVICES = ["custody-ledger", "settlement-api", "iam-sts", "nav-pricing", "swift-gateway"]
ACTIONS = [
    "READ_HOLDINGS",
    "QUERY_NAV",
    "EXPORT_CLIENT_POSITIONS",
    "ASSUME_ROLE",
    "MODIFY_IAM_POLICY",
    "EXEC_RAW_SQL",
    "TRANSFER_SETTLEMENT",
]
DEPARTMENTS = ["Custody Ops", "Global Markets", "Platform Security", "NAV Accounting", "SRE"]
ROLES = ["CUSTODY_OPS", "TRADING_ENGINEER", "SOC_ANALYST", "AUDITOR", "SECURITY_ADMIN"]
COUNTRIES = ["US", "GB", "IN", "SG", "DE", "LU"]


def generate_users(n_users: int = 120, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []
    for uid in range(1, n_users + 1):
        role = ROLES[int(rng.choice(len(ROLES), p=[0.35, 0.30, 0.15, 0.12, 0.08]))]
        dept = DEPARTMENTS[ROLES.index(role) if role in ROLES else 0]
        priv = {"AUDITOR": 1, "CUSTODY_OPS": 2, "TRADING_ENGINEER": 3, "SOC_ANALYST": 4, "SECURITY_ADMIN": 5}[role]
        rows.append(
            {
                "user_id": uid,
                "username": f"emp_{uid:04d}_{role.lower()[:4]}",
                "email_masked": "e***@statestreet-sim.com",
                "department": dept,
                "role": role,
                "privilege_tier": priv,
                "mfa_enabled": bool(rng.random() > 0.04),
            }
        )
    return pd.DataFrame(rows)


def generate_cves() -> list[dict]:
    return [
        {
            "cve_id": "CVE-2024-38816",
            "service_name": "java-gateway",
            "package_name": "org.springframework:spring-webmvc",
            "installed_version": "6.1.11",
            "fixed_version": "6.1.14",
            "cvss_score": 7.5,
            "severity": "HIGH",
            "exploit_available": False,
            "status": "OPEN",
            "description": "Path traversal vulnerability in Spring WebMvc static resource handling allowing unauthorized file read under specific router configurations.",
            "remediation_steps": "Upgrade spring-boot-starter-parent to >= 3.3.5 / spring-webmvc >= 6.1.14 and validate static resource path normalization.",
        },
        {
            "cve_id": "CVE-2024-45337",
            "service_name": "swift-gateway",
            "package_name": "golang.org/x/crypto",
            "installed_version": "0.28.0",
            "fixed_version": "0.31.0",
            "cvss_score": 9.1,
            "severity": "CRITICAL",
            "exploit_available": True,
            "status": "OPEN",
            "description": "Misuse of ServerConfig.PublicKeyCallback in SSH server authentication enabling authorization bypass on custody SFTP/SWIFT bridge.",
            "remediation_steps": "Upgrade golang.org/x/crypto to >= 0.31.0 immediately, enforce strict key-type allowlists, and audit gateway auth logs.",
        },
        {
            "cve_id": "CVE-2024-21626",
            "service_name": "custody-ledger",
            "package_name": "runc",
            "installed_version": "1.1.11",
            "fixed_version": "1.1.12",
            "cvss_score": 8.6,
            "severity": "HIGH",
            "exploit_available": True,
            "status": "PATCH_IN_PROGRESS",
            "description": "Container breakout via leaked internal file descriptor in working directory setup inside ECS/Kubernetes worker nodes.",
            "remediation_steps": "Patch container runtime to runc >= 1.1.12 across ECS/AKS node pools and enable non-root read-only rootfs securityContext.",
        },
        {
            "cve_id": "CVE-2025-24813",
            "service_name": "settlement-api",
            "package_name": "org.apache.tomcat.embed:tomcat-embed-core",
            "installed_version": "10.1.33",
            "fixed_version": "10.1.35",
            "cvss_score": 9.8,
            "severity": "CRITICAL",
            "exploit_available": True,
            "status": "OPEN",
            "description": "Partial PUT equivalence + deserialization remote code execution when default servlet write is enabled.",
            "remediation_steps": "Upgrade tomcat-embed-core >= 10.1.35, verify readonly=true on DefaultServlet, and enforce WAF PUT blocking.",
        },
        {
            "cve_id": "CVE-2024-56374",
            "service_name": "ai-engine",
            "package_name": "django",
            "installed_version": "5.0.8",
            "fixed_version": "5.0.11",
            "cvss_score": 5.9,
            "severity": "MEDIUM",
            "exploit_available": False,
            "status": "RESOLVED",
            "description": "Potential denial-of-service vulnerability in IPv6 validation logic on secondary reporting admin endpoints.",
            "remediation_steps": "Keep FastAPI/Pydantic strict IPv4/IPv6 network types patched and enforce edge rate limiting.",
        },
        {
            "cve_id": "CVE-2024-47554",
            "service_name": "nav-pricing",
            "package_name": "commons-io:commons-io",
            "installed_version": "2.13.0",
            "fixed_version": "2.14.0",
            "cvss_score": 5.3,
            "severity": "MEDIUM",
            "exploit_available": False,
            "status": "OPEN",
            "description": "Uncontrolled resource consumption in XmlStreamReader when parsing malformed external NAV price feed XML.",
            "remediation_steps": "Upgrade commons-io to >= 2.14.0 and enforce max payload size limits in API gateway.",
        },
        {
            "cve_id": "CVE-2024-3094",
            "service_name": "iam-sts",
            "package_name": "xz-utils",
            "installed_version": "5.4.6",
            "fixed_version": "5.6.2",
            "cvss_score": 10.0,
            "severity": "CRITICAL",
            "exploit_available": True,
            "status": "RESOLVED",
            "description": "Supply-chain backdoor in upstream compression library affecting SSH authentication hooks in legacy Linux bastion images.",
            "remediation_steps": "Use hardened minimal distroless/chainguard base images and verify SBOM checksums in GitHub Actions.",
        },
        {
            "cve_id": "CVE-2025-27817",
            "service_name": "custody-ledger",
            "package_name": "org.apache.kafka:kafka-clients",
            "installed_version": "3.7.0",
            "fixed_version": "3.9.1",
            "cvss_score": 7.4,
            "severity": "HIGH",
            "exploit_available": False,
            "status": "OPEN",
            "description": "Arbitrary file read/SSRF risk via untrusted SASL JAAS configuration overrides in Kafka client properties.",
            "remediation_steps": "Upgrade kafka-clients >= 3.9.1 and block client-supplied sasl.jaas.config properties.",
        },
    ]


def generate_audit_events(
    users_df: pd.DataFrame,
    n_events: int = 250_000,
    seed: int = 42,
) -> pd.DataFrame:
    """Vectorized generation of 250k+ realistic IAM/API events with 4 anomaly modes."""
    rng = np.random.default_rng(seed)
    base_time = datetime(2026, 10, 29, 0, 0, 0, tzinfo=UTC)

    # Monotonically trending timestamps with realistic jitter over 30 days
    seconds_offsets = np.sort(rng.integers(0, 30 * 86400, size=n_events))
    event_times = [base_time + timedelta(seconds=int(s)) for s in seconds_offsets]
    hours = np.array([dt.hour for dt in event_times])
    is_off_hours = (hours < 6) | (hours >= 21)

    user_ids = rng.integers(1, len(users_df) + 1, size=n_events)
    service_idx = rng.choice(len(SERVICES), size=n_events, p=[0.28, 0.24, 0.16, 0.20, 0.12])
    service_names = np.array(SERVICES)[service_idx]

    action_idx = rng.choice(len(ACTIONS), size=n_events, p=[0.42, 0.25, 0.10, 0.10, 0.03, 0.04, 0.06])
    actions = np.array(ACTIONS)[action_idx]

    geo_idx = rng.choice(len(COUNTRIES), size=n_events, p=[0.48, 0.18, 0.16, 0.08, 0.06, 0.04])
    geos = np.array(COUNTRIES)[geo_idx]

    status_codes = rng.choice([200, 200, 200, 201, 204, 400, 401, 403, 500], size=n_events, p=[0.74, 0.10, 0.05, 0.04, 0.02, 0.02, 0.015, 0.01, 0.005])
    latency_ms = np.clip(rng.lognormal(mean=3.0, sigma=0.55, size=n_events), 2.0, 2500.0).astype(np.float32)
    bytes_transferred = np.clip(rng.lognormal(mean=8.2, sigma=1.1, size=n_events), 256, 450_000).astype(np.int64)
    privilege_delta = np.zeros(n_events, dtype=np.int16)
    anomaly_label = np.zeros(n_events, dtype=np.int16)

    # Inject 1.5% realistic multi-pattern security anomalies (3,750 events across 3 threat classes)
    n_anom = int(n_events * 0.015)
    anom_indices = rng.choice(n_events, size=n_anom, replace=False)
    split = n_anom // 3

    # Label 1: IAM Privilege Escalation
    idx1 = anom_indices[:split]
    service_names[idx1] = "iam-sts"
    actions[idx1] = rng.choice(["ASSUME_ROLE", "MODIFY_IAM_POLICY"], size=len(idx1))
    privilege_delta[idx1] = rng.integers(2, 5, size=len(idx1))
    is_off_hours[idx1] = rng.random(len(idx1)) > 0.25
    status_codes[idx1] = rng.choice([200, 403], size=len(idx1), p=[0.65, 0.35])
    latency_ms[idx1] = rng.uniform(180, 950, size=len(idx1)).astype(np.float32)
    anomaly_label[idx1] = 1

    # Label 2: High-Volume Custody Data Exfiltration
    idx2 = anom_indices[split : 2 * split]
    service_names[idx2] = rng.choice(["custody-ledger", "swift-gateway"], size=len(idx2))
    actions[idx2] = rng.choice(["EXPORT_CLIENT_POSITIONS", "EXEC_RAW_SQL"], size=len(idx2))
    bytes_transferred[idx2] = rng.integers(8_000_000, 95_000_000, size=len(idx2))
    is_off_hours[idx2] = rng.random(len(idx2)) > 0.20
    geos[idx2] = rng.choice(["RU", "KP", "NL", "BR"], size=len(idx2))
    latency_ms[idx2] = rng.uniform(450, 3200, size=len(idx2)).astype(np.float32)
    anomaly_label[idx2] = 2

    # Label 3: Credential Stuffing / Auth Brute Force
    idx3 = anom_indices[2 * split :]
    actions[idx3] = "ASSUME_ROLE"
    status_codes[idx3] = rng.choice([401, 403], size=len(idx3), p=[0.7, 0.3])
    geos[idx3] = rng.choice(["CN", "VN", "RO", "SG"], size=len(idx3))
    latency_ms[idx3] = rng.uniform(12, 85, size=len(idx3)).astype(np.float32)
    anomaly_label[idx3] = 3

    # Build source IPs & URIs vectorized
    oct3 = rng.integers(1, 250, size=n_events)
    oct4 = rng.integers(2, 254, size=n_events)
    source_ips = [f"10.42.{a}.{b}" if lbl == 0 else f"185.220.{a}.{b}" for a, b, lbl in zip(oct3, oct4, anomaly_label)]
    resource_uris = [f"/api/v1/{svc}/{act.lower()}" for svc, act in zip(service_names, actions)]

    # Inject synthetic raw PII into ~2% of staging payloads so PySpark governance ETL demonstrates real masking
    raw_payloads = []
    for i in range(n_events):
        if i % 50 == 0:
            raw_payloads.append(
                json.dumps(
                    {
                        "trace_id": f"tr-{i:07d}",
                        "operator_email": f"analyst{user_ids[i]}@statestreet-sim.com",
                        "client_account": f"ACCT-99881{i % 10000:04d}",
                        "note": "batch export verification",
                    }
                )
            )
        else:
            raw_payloads.append(json.dumps({"trace_id": f"tr-{i:07d}", "client_region": str(geos[i])}))

    df = pd.DataFrame(
        {
            "event_time": [dt.isoformat() for dt in event_times],
            "user_id": user_ids,
            "service_name": service_names,
            "action": actions,
            "resource_uri": resource_uris,
            "source_ip": source_ips,
            "geo_country": geos,
            "status_code": status_codes,
            "latency_ms": np.round(latency_ms, 2),
            "bytes_transferred": bytes_transferred,
            "privilege_delta": privilege_delta,
            "is_off_hours": is_off_hours,
            "raw_payload": raw_payloads,
            "anomaly_label": anomaly_label,
        }
    )

    # Inject 20 intentionally invalid rows (negative bytes / bad status) for Data Quality quarantine demo
    bad_rows = df.iloc[:20].copy()
    bad_rows.loc[bad_rows.index[:10], "bytes_transferred"] = -999
    bad_rows.loc[bad_rows.index[10:], "status_code"] = 999
    return pd.concat([df, bad_rows], ignore_index=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic CustodyShield staging datasets")
    parser.add_argument("--events", type=int, default=250_000, help="Number of IAM/API audit events")
    parser.add_argument("--out-dir", type=Path, default=Path("data/generated"))
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    users_df = generate_users()
    users_df.to_csv(args.out_dir / "users.csv", index=False)

    cves = generate_cves()
    (args.out_dir / "cves.json").write_text(json.dumps(cves, indent=2))

    events_df = generate_audit_events(users_df, n_events=args.events)
    events_df.to_parquet(args.out_dir / "raw_staging_events.parquet", index=False)
    print(f"Generated {len(users_df)} users, {len(cves)} CVEs, and {len(events_df)} staging events in {args.out_dir}")


if __name__ == "__main__":
    main()
