"""Shared NumPy/Pandas feature engineering for training and online inference parity."""

from __future__ import annotations

import numpy as np
import pandas as pd

HIGH_RISK_SERVICES = {"iam-sts", "custody-ledger", "swift-gateway"}
HIGH_RISK_ACTIONS = {"ASSUME_ROLE", "MODIFY_IAM_POLICY", "EXPORT_CLIENT_POSITIONS", "EXEC_RAW_SQL"}
TRUSTED_COUNTRIES = {"US", "GB", "IN", "SG", "DE", "LU"}

FEATURE_COLUMNS = [
    "log_bytes",
    "log_latency",
    "privilege_delta",
    "is_off_hours_num",
    "is_auth_failure",
    "is_server_error",
    "is_high_risk_service",
    "is_high_risk_action",
    "is_untrusted_geo",
    "bytes_per_ms",
    "priv_x_offhours",
]


def extract_features(df: pd.DataFrame) -> np.ndarray:
    """Transform audit event records into standardized float32 feature matrix.

    Used identically during offline model training, drift monitoring, and
    real-time FastAPI threat inference.
    """
    bytes_val = np.maximum(df["bytes_transferred"].to_numpy(dtype=np.float64), 1.0)
    latency_val = np.maximum(df["latency_ms"].to_numpy(dtype=np.float64), 0.5)
    priv = df["privilege_delta"].to_numpy(dtype=np.float64)
    off_hours = df["is_off_hours"].astype(np.float64).to_numpy()
    status = df["status_code"].to_numpy(dtype=np.int32)

    is_auth_fail = np.isin(status, [401, 403]).astype(np.float64)
    is_srv_err = (status >= 500).astype(np.float64)
    is_hr_svc = df["service_name"].isin(HIGH_RISK_SERVICES).astype(np.float64).to_numpy()
    is_hr_act = df["action"].isin(HIGH_RISK_ACTIONS).astype(np.float64).to_numpy()
    is_bad_geo = (~df["geo_country"].isin(TRUSTED_COUNTRIES)).astype(np.float64).to_numpy()

    matrix = np.column_stack(
        [
            np.log1p(bytes_val),
            np.log1p(latency_val),
            priv,
            off_hours,
            is_auth_fail,
            is_srv_err,
            is_hr_svc,
            is_hr_act,
            is_bad_geo,
            np.log1p(bytes_val / latency_val),
            priv * (1.0 + off_hours),
        ]
    )
    return matrix.astype(np.float32)


def extract_feature_dict(event: dict) -> dict[str, float]:
    """Convenience single-event feature dict for explainability responses."""
    df = pd.DataFrame([event])
    vec = extract_features(df)[0]
    return {name: round(float(val), 4) for name, val in zip(FEATURE_COLUMNS, vec)}
