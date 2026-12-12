"""
Application Configuration using Pydantic Settings.
"""

from pathlib import Path
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # Application settings
    APP_ENV: str = Field(default="development")
    DEBUG: bool = Field(default=True)
    HOST: str = Field(default="0.0.0.0")
    PORT: int = Field(default=8000)

    # Database (PostgreSQL 16)
    DATABASE_URL: str = Field(
        default="postgresql+asyncpg://marea_admin:marea_secure_password_change_in_production@postgres:5432/marea"
    )
    DB_POOL_SIZE: int = Field(default=10)
    DB_MAX_OVERFLOW: int = Field(default=20)
    DB_POOL_PRE_PING: bool = Field(default=True)

    # Quarantine Storage
    QUARANTINE_DIR: Path = Field(
        default=Path("/app/quarantine")
    )
    MAX_UPLOAD_SIZE_MB: int = Field(default=250)

    # Static Analysis Rules
    RULES_DIR: Path = Field(
        default=Path("/app/rules")
    )

    # LiteLLM Proxy
    LITELLM_URL: str = Field(default="http://litellm:4000")
    LITELLM_MASTER_KEY: str = Field(default="sk-marea-master-key-change-in-production")
    LITELLM_TIMEOUT_SECONDS: int = Field(default=300)

    # External LLM Keys (optional directly on backend; typically handled by LiteLLM)
    ANTHROPIC_API_KEY: Optional[str] = None
    GEMINI_API_KEY: Optional[str] = None
    OLLAMA_BASE_URL: str = "http://host.docker.internal:11434"

    @property
    def max_upload_size_bytes(self) -> int:
        return self.MAX_UPLOAD_SIZE_MB * 1024 * 1024


settings = Settings()
