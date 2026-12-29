from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "CloudChainPay API"
    environment: str = "development"
    api_prefix: str = "/api/v1"
    database_url: str = "postgresql+psycopg://cloudchainpay:cloudchainpay@localhost:5432/cloudchainpay"
    request_id_header: str = "X-Request-ID"
    ethereum_rpc_urls: str = ""
    tron_rpc_urls: str = ""
    rate_limit_per_minute: int = Field(default=120, ge=1, le=10000)

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()
