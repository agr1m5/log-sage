"""Central configuration for LogSage.

All environment-driven settings live here. Nothing else in the
application should read `os.environ` directly — import `settings`
from this module instead.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings, loaded from environment variables / .env file.

    Nothing here is required for the app to boot — every field has a
    safe default so LogSage runs fully offline with zero configuration.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="LOGSAGE_",
        extra="ignore",
    )

    # --- General ---
    app_name: str = "LogSage"
    log_level: str = "INFO"

    # --- Correlation engine defaults (used starting Phase 8) ---
    correlation_window_seconds: int = 300  # 5 minutes

    # --- Storage (used starting Phase 14) ---
    database_path: Path = Path("logsage.db")

    # --- AI provider (used starting Phase 15) ---
    # No provider is required. If unset, LogSage falls back to
    # deterministic template-based explanations.
    ai_provider: str | None = Field(default=None)  # "openai" | "anthropic" | "ollama"
    openai_api_key: str | None = Field(default=None)
    anthropic_api_key: str | None = Field(default=None)
    ollama_host: str = "http://localhost:11434"


settings = Settings()
