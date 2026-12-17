import os
from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_", env_file=os.environ.get("SENTINEL_ENV_FILE", "../.env"), extra="ignore"
    )
    environment: str = "development"
    database_url: str = "sqlite:///./sentinel.db"
    redis_url: str = ""
    audit_key: str = Field(min_length=32)
    secret_key: str = Field(min_length=32)
    admin_username: str = "admin"
    admin_password: str = Field(default="", repr=False)
    local_auth: bool = True
    secure_cookies: bool = False
    remote_sensor_gateway: bool = False
    desktop_mode: bool = False
    desktop_origin: str = ""
    desktop_frontend_dir: str = ""
    desktop_control_token: str = Field(default="", repr=False)
    desktop_sensor_service_config: str = ""
    desktop_sensor_service_status: str = ""
    allowed_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8080"]
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = ""
    oidc_role_claim: str = "sentinel_roles"
    llm_provider: Literal["offline", "openai-compatible", "ollama"] = "offline"
    llm_base_url: str = "http://localhost:11434/v1"
    llm_model: str = "llama3.2"
    llm_api_key: str = Field(default="", repr=False)
    llm_external_data_allowed: bool = False
    llm_timeout_seconds: int = Field(default=25, ge=1, le=60)
    llm_max_tokens: int = Field(default=1800, ge=200, le=4000)
    llm_daily_requests: int = Field(default=100, ge=1, le=10000)
    session_hours: int = 8
    worker_batch: int = 100
    simulation_enabled: bool = True

    @model_validator(mode="after")
    def secure_deployment(self):
        if self.remote_sensor_gateway:
            origins = [urlparse(origin) for origin in self.allowed_origins]
            if not self.secure_cookies:
                raise ValueError("Remote sensor gateway requires secure cookies")
            if not origins or any(
                origin.scheme != "https"
                or not origin.hostname
                or origin.username
                or origin.password
                or origin.path not in {"", "/"}
                or origin.query
                or origin.fragment
                for origin in origins
            ):
                raise ValueError("Remote sensor gateway requires HTTPS origins without paths or credentials")
        if self.desktop_origin and not self.desktop_mode:
            raise ValueError("Desktop origin is valid only in desktop mode")
        if self.desktop_mode:
            desktop_origin = urlparse(self.desktop_origin)
            if not self.local_auth:
                raise ValueError("The local desktop runtime requires local authentication")
            if (
                desktop_origin.scheme != "http"
                or desktop_origin.hostname != "127.0.0.1"
                or desktop_origin.port is None
                or desktop_origin.path not in {"", "/"}
                or desktop_origin.query
                or desktop_origin.fragment
            ):
                raise ValueError("Desktop origin must be an exact loopback HTTP origin")
            if len(self.desktop_control_token) < 32:
                raise ValueError("Desktop runtime requires a private shutdown control token")
        if self.environment == "production":
            if self.local_auth or not self.secure_cookies:
                raise ValueError("Production requires OIDC and secure cookies")
            if not all((self.oidc_issuer, self.oidc_audience, self.oidc_jwks_url)):
                raise ValueError("Production requires explicit OIDC issuer, audience and JWKS URL")
            if not self.database_url.startswith("postgresql"):
                raise ValueError("Production requires PostgreSQL")
            if any(not x.startswith("https://") for x in self.allowed_origins):
                raise ValueError("Production origins require HTTPS")
        return self


@lru_cache
def settings() -> Settings:
    return Settings()
