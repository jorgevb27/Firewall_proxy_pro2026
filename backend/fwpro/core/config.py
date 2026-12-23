"""Process-level settings for the control plane, read from the environment (.env.example).

Only bootstrap values live here (database URL, secrets, agent address). Everything an operator
tunes - firewall behaviour, WANs, policies - is stored in the database and edited from the
dashboard (spec §2).
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FWPRO_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://fwpro:fwpro@localhost:5432/fwpro"
    jwt_secret: SecretStr = Field(default=SecretStr(""))
    jwt_secret_previous: SecretStr = Field(default=SecretStr(""))  # accepted for verification during a rotation
    jwt_ttl_minutes: int = Field(default=30, ge=5, le=720)
    login_max_failures: int = Field(default=5, ge=1)
    login_lock_minutes: int = Field(default=15, ge=1)

    agent_url: str = "unix:///run/fwpro/agent.sock"
    agent_token: SecretStr = Field(default=SecretStr(""))
    agent_token_file: Path | None = None
    agent_timeout_s: float = 60.0
    agent_event_poll_s: float = 5.0  # 0 disables the background event pull
    monitor_poll_s: float = 5.0  # live metrics pull + websocket snapshot; 0 disables
    metrics_token: SecretStr = Field(default=SecretStr(""))  # bearer for GET /metrics; empty disables it
    metrics_token_file: Path | None = None

    # phase 7: notification credentials at rest, history sources for reports
    secrets_key: SecretStr = Field(default=SecretStr(""))
    secrets_key_file: Path | None = None
    feed_tick_s: float = 120.0  # how often to look for domain lists due for their daily update; 0 disables
    notify_tick_s: float = 15.0  # anti-spam summaries, digests and scheduled reports; 0 disables the threads
    prometheus_url: str = ""  # e.g. http://prometheus:9090 - traffic and WAN availability in reports
    loki_url: str = ""  # e.g. http://loki:3100 - navigation history in reports
    history_timeout_s: float = 20.0

    # phase 8: per-client-IP rate limiting (requests per minute; 0 disables)
    rate_limit_per_minute: int = 600
    auth_rate_limit_per_minute: int = 20

    # phase 8: HA peer (the other node's agent over the sync link). Empty = no HA config sync.
    peer_agent_url: str = ""  # e.g. https://10.255.255.2:8711
    peer_agent_token_file: Path | None = None
    peer_agent_ca_file: Path | None = None  # the peer's self-signed certificate (pinned)
    ha_sync_s: float = 20.0

    cors_origins: list[str] = Field(default_factory=list)
    log_level: str = "INFO"

    @model_validator(mode="after")
    def _secrets(self) -> Settings:
        if len(self.jwt_secret.get_secret_value()) < 32:
            raise ValueError("FWPRO_JWT_SECRET must be set to at least 32 random characters")
        if self.agent_token_file and not self.agent_token.get_secret_value():
            self.agent_token = SecretStr(self.agent_token_file.read_text(encoding="utf-8").strip())
        if self.metrics_token_file and not self.metrics_token.get_secret_value():
            self.metrics_token = SecretStr(self.metrics_token_file.read_text(encoding="utf-8").strip())
        if self.secrets_key_file and not self.secrets_key.get_secret_value():
            self.secrets_key = SecretStr(self.secrets_key_file.read_text(encoding="utf-8").strip())
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
