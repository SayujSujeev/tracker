"""Runtime configuration. Secrets come from the environment, never from code."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[1]
WEAK_SECRETS = {"", "change-me", "change-me-now", "change-me-to-a-long-random-string"}


class Settings(BaseSettings):
    env: str = "development"
    secret_key: str = "change-me"
    admin_email: str = "admin@alshaya.com"
    admin_name: str = "Platform Administrator"
    admin_password: str = ""
    seed_demo: bool = True
    database_url: str = ""
    redis_url: str = ""
    cors_origins: str = "http://localhost:8501,http://127.0.0.1:8501"
    access_token_expire_minutes: int = 480
    timezone: str = "Asia/Kuwait"
    teams_summary_hour: int = 8
    teams_summary_minute: int = 0
    data_dir: str = str(ROOT / "data")
    log_dir: str = str(ROOT / "logs")
    http_timeout: float = 30.0
    enrichment_ttl_hours: int = 24
    darkweb_scope: str = "focused"
    brand_page_urls: str = "https://www.alshaya.com/en/brands/,https://locations.alshaya.com/"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    azure_openai_endpoint: str = ""
    azure_openai_key: str = ""
    azure_openai_deployment: str = ""
    azure_openai_api_version: str = "2024-10-21"
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    otx_api_key: str = ""
    greynoise_api_key: str = ""
    shodan_api_key: str = ""
    nvd_api_key: str = ""
    teams_webhook_url: str = ""
    collect_interval_hours: int = 4
    inventory_monitor_top_n: int = 500
    inventory_cpe_lookup_limit: int = 40
    dashboard_refresh_minutes: int = 5
    article_fetch_max_bytes: int = 1_500_000
    lookalike_live_checks: bool = False
    tor_enabled: bool = False
    tor_proxy_url: str = ""

    model_config = SettingsConfigDict(
        env_file=str(ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def is_production(self) -> bool:
        return self.env.lower() == "production"

    @property
    def demo_enabled(self) -> bool:
        return not self.is_production and self.seed_demo

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            url = self.database_url
            if url.startswith("postgresql://"):
                return "postgresql+psycopg://" + url[len("postgresql://") :]
            return url
        path = Path(self.data_dir) / "tip.db"
        return "sqlite:///" + path.as_posix()

    def problems(self) -> list[str]:
        found: list[str] = []
        if self.is_production and (self.secret_key in WEAK_SECRETS or len(self.secret_key) < 24):
            found.append("SECRET_KEY must be a unique value of at least 24 characters")
        if self.is_production and self.seed_demo:
            found.append("SEED_DEMO must be false when ENV is production")
        if self.darkweb_scope not in {"focused", "all"}:
            found.append("DARKWEB_SCOPE must be focused or all")
        if self.collect_interval_hours < 1 or self.collect_interval_hours > 24:
            found.append("COLLECT_INTERVAL_HOURS must be between 1 and 24")
        if self.inventory_monitor_top_n < 1:
            found.append("INVENTORY_MONITOR_TOP_N must be at least 1")
        return found


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
