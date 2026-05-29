import json
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

PLACEHOLDER_SECRETS = {
    "change-me-in-production",
    "change-me-to-a-long-random-secret",
    "changeme",
    "change-me",
    "secret",
    "password",
}


class Settings(BaseSettings):
    app_name: str = "AccessHub"
    database_url: str = "postgresql+psycopg://accesshub:accesshub@localhost:5432/accesshub"
    jwt_secret: str = Field(min_length=32)
    access_token_expire_minutes: int = 720
    vault_master_key: str = Field(min_length=32)
    auto_migrate: bool = True
    seed_demo_data: bool = True
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    auth_mode: Literal["demo_password", "oidc_mock", "oidc"] = "demo_password"
    auth_demo_password_enabled: bool = True
    auth_mock_oidc_enabled: bool = True
    auth_mock_oidc_allowed_domains: Annotated[list[str], NoDecode] = ["accesshub.local"]
    auth_mfa_required: bool = False

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @field_validator("jwt_secret", "vault_master_key")
    @classmethod
    def reject_placeholder_secret(cls, value: str) -> str:
        if value.strip().lower() in PLACEHOLDER_SECRETS:
            raise ValueError("must be set to a non-placeholder secret")
        return value

    @field_validator("auth_mode", mode="before")
    @classmethod
    def normalize_auth_mode(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("auth_mock_oidc_allowed_domains", mode="before")
    @classmethod
    def parse_allowed_domains(cls, value: list[str] | str) -> list[str] | str:
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                return parsed if isinstance(parsed, list) else []
            return [item.strip() for item in stripped.split(",") if item.strip()]
        return value

    @field_validator("auth_mock_oidc_allowed_domains")
    @classmethod
    def normalize_allowed_domains(cls, value: list[str]) -> list[str]:
        normalized = []
        for domain in value:
            item = domain.strip().lower().removeprefix("@")
            if item and item not in normalized:
                normalized.append(item)
        return normalized


@lru_cache
def get_settings() -> Settings:
    return Settings()
