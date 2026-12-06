"""Application settings with startup validation.

Settings are read from environment variables (and the project-root .env file).
Validation fails fast with a clear message and never prints secret values.
"""
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PLACEHOLDERS = {"", "changeme", "change_me", "change-me"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env", extra="ignore", hide_input_in_errors=True, case_sensitive=False
    )

    app_env: Literal["development", "test"] = "development"
    database_url: str
    test_database_url: str | None = None
    secret_key: str
    demo_password: str
    demo_agent_api_key: str
    access_token_ttl_minutes: int = 480
    approval_ttl_seconds: int = 900
    task_ttl_minutes: int = 480
    cors_origins: str = "http://localhost:5173"
    allow_non_local_db: bool = False

    @field_validator("secret_key")
    @classmethod
    def _secret(cls, v: str) -> str:
        if v.strip().lower() in PLACEHOLDERS or len(v) < 32:
            raise ValueError("SECRET_KEY must be set to a random value of at least 32 characters "
                             "(see .env.example for the generator command)")
        return v

    @field_validator("demo_password")
    @classmethod
    def _pw(cls, v: str) -> str:
        if len(v) < 8 or v.strip().lower() in PLACEHOLDERS:
            raise ValueError("DEMO_PASSWORD must be set (minimum 8 characters)")
        return v

    @field_validator("demo_agent_api_key")
    @classmethod
    def _key(cls, v: str) -> str:
        if len(v) < 16 or v.strip().lower() in PLACEHOLDERS:
            raise ValueError("DEMO_AGENT_API_KEY must be set (minimum 16 characters)")
        return v

    @model_validator(mode="after")
    def _db(self) -> "Settings":
        url = make_url(self.database_url)
        if not url.drivername.startswith("postgresql"):
            raise ValueError("DATABASE_URL must be a PostgreSQL URL (postgresql+psycopg://...)")
        if (url.password or "").lower() in PLACEHOLDERS:
            raise ValueError("DATABASE_URL still contains the CHANGE_ME placeholder password")
        if url.host not in LOCAL_HOSTS and not self.allow_non_local_db:
            raise ValueError("DATABASE_URL points to a non-local host. This prototype is for local demo "
                             "databases only. Set ALLOW_NON_LOCAL_DB=true only if you are sure.")
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
