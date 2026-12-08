from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_DIR = BACKEND_DIR.parent


def load_env_file(path: Path) -> None:
    """Load a simple KEY=VALUE file without overriding existing variables."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    admin_username: str = Field(min_length=1, max_length=128)
    admin_password: str = Field(min_length=8, max_length=256)
    data_dir: Path = PROJECT_DIR / "data"
    database_url: str = ""
    seed_demo: bool = True
    demo_mode: bool = True
    cookie_secure: bool = False
    cookie_name: str = "meridian_session"
    session_hours: int = 12
    static_dir: str = ""

    gvm_host: str = ""
    gvm_port: int = 9390
    gvm_username: str = ""
    gvm_password: str = ""
    gvm_tls_verify: bool = True
    gvm_port_list_id: str = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
    gvm_config_id: str = "daba56c8-73ec-11df-a475-002264764cea"

    nessus_url: str = ""
    nessus_access_key: str = ""
    nessus_secret_key: str = ""
    nessus_verify_tls: bool = True

    nvd_api_key: str = ""
    oscap_benchmark_dir: str = ""

    @field_validator("session_hours")
    @classmethod
    def _hours(cls, value: int) -> int:
        if value < 1 or value > 72:
            raise ValueError("SESSION_HOURS must be between 1 and 72")
        return value

    @field_validator("gvm_port")
    @classmethod
    def _port(cls, value: int) -> int:
        if value < 1 or value > 65535:
            raise ValueError("GVM_PORT is invalid")
        return value


@lru_cache
def get_settings() -> Settings:
    load_env_file(PROJECT_DIR / ".env")
    try:
        return Settings()
    except ValidationError as exc:
        raise SystemExit(
            "Meridian cannot start. Set ADMIN_USERNAME and ADMIN_PASSWORD "
            "(at least 8 characters) in the environment or in .env. See .env.example."
        ) from exc


def database_url() -> str:
    settings = get_settings()
    configured = settings.database_url.strip()
    if configured:
        return configured
    path = (settings.data_dir / "netsec.db").resolve()
    return "sqlite:///" + path.as_posix()


def static_root() -> Path | None:
    settings = get_settings()
    if settings.static_dir.strip():
        candidate = Path(settings.static_dir).expanduser()
    else:
        candidate = PROJECT_DIR / "frontend" / "dist"
    if (candidate / "index.html").is_file():
        return candidate.resolve()
    return None
