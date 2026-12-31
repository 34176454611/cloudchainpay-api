from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "CloudChainPay API"
    environment: str = "development"
    api_prefix: str = "/api/v1"
    database_url: str = Field(min_length=1)
    request_id_header: str = "X-Request-ID"
    public_website_origins: str = "https://cloudchainpay.com"
    ethereum_rpc_urls: str = ""
    tron_rpc_urls: str = ""
    rate_limit_per_minute: int = Field(default=120, ge=1, le=10000)
    receipt_issuer_id: str = ""
    receipt_issuer_key_id: str = ""
    receipt_issuer_private_key_hex: str = ""
    admin_api_key: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()
