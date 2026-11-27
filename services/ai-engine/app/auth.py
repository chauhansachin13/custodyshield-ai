"""JWT Authentication and Role-Based Access Control (RBAC).

Enforces least-privilege separation across SOC_ANALYST, SECURITY_ADMIN, and AUDITOR.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel

from app.config import settings

bearer_scheme = HTTPBearer(auto_error=False)


def _hash_password(password: str, salt: str = "custodyshield-salt-2026") -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()


# Pre-seeded RBAC identities for local evaluation & automated tests
DEMO_USERS = {
    "soc_analyst": {
        "username": "soc_analyst",
        "role": "SOC_ANALYST",
        "department": "Platform Security",
        "password_hash": _hash_password("Analyst@2026"),
    },
    "sec_admin": {
        "username": "sec_admin",
        "role": "SECURITY_ADMIN",
        "department": "Custody IAM Governance",
        "password_hash": _hash_password("Admin@2026"),
    },
    "auditor": {
        "username": "auditor",
        "role": "AUDITOR",
        "department": "Internal Audit & Risk",
        "password_hash": _hash_password("Auditor@2026"),
    },
}


class Principal(BaseModel):
    username: str
    role: str
    department: str


def authenticate_user(username: str, password: str) -> Principal | None:
    record = DEMO_USERS.get(username)
    if not record:
        return None
    candidate = _hash_password(password)
    if not hmac.compare_digest(candidate, record["password_hash"]):
        return None
    return Principal(username=record["username"], role=record["role"], department=record["department"])


def create_access_token(principal: Principal) -> str:
    expire = datetime.now(UTC) + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {
        "sub": principal.username,
        "role": principal.role,
        "dept": principal.department,
        "exp": expire,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> Principal:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    try:
        payload = jwt.decode(credentials.credentials, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
        return Principal(
            username=str(payload["sub"]),
            role=str(payload["role"]),
            department=str(payload.get("dept", "Security")),
        )
    except (JWTError, KeyError) as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Invalid token: {exc}") from exc


def require_roles(*allowed_roles: str):
    allowed_set = set(allowed_roles)

    def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role}' lacks required permission ({', '.join(sorted(allowed_set))})",
            )
        return principal

    return _dependency


def verify_roles_list(role: str, allowed: Iterable[str]) -> bool:
    return role in set(allowed)
