"""Application settings loaded from environment variables."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "CustodyShield AI Engine"
    database_url: str = "postgresql://sachinchauhan@localhost:5432/custodyshield"
    jwt_secret: str = "custodyshield-local-dev-secret-change-in-prod-32bytes"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 120

    model_artifact_dir: Path = Path("artifacts/models")
    data_dir: Path = Path("data/generated")

    llm_provider: str = "local"
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-5-20250929"
    openai_api_key: str = ""
    azure_openai_api_key: str = ""
    azure_openai_endpoint: str = ""
    gemini_api_key: str = ""


settings = Settings()
