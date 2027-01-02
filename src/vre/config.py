"""Application configuration."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APTT_", env_file=".env", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 8765
    log_level: str = "INFO"
    database_url: str = ""
    api_token: str = ""
    allow_non_loopback_api: bool = False
    nvd_api_key: str = ""
    github_token: str = ""
    github_advisory_cache_ttl_seconds: int = 21600
    github_advisory_query_limit: int = 20
    github_unauthenticated_cve_query_limit: int = 5
    github_request_min_interval_seconds: float = 1.0
    exploitdb_request_min_interval_seconds: float = 5.0
    http_timeout_seconds: float = 20.0
    http_user_agent: str = "AutomatedPenetrationTestingToolkit/0.1"
    nvd_cache_ttl_seconds: int = 21600
    osv_cache_ttl_seconds: int = 21600
    osv_component_query_limit: int = 100
    kev_cache_ttl_seconds: int = 86400
    source_retry_attempts: int = 3
    source_retry_backoff_seconds: float = 1.0
    nvd_min_interval_seconds: float = 6.0
    nvd_api_key_min_interval_seconds: float = 0.6


settings = Settings()
