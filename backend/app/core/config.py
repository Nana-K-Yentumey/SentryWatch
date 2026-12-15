"""
Configuration module for the IDS backend.

This module manages all application settings using Pydantic BaseSettings,
allowing configuration via environment variables or .env file.
"""

from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict

# Published in this repository, so never safe to use; the API refuses to
# start with it unless DEBUG is on (see app/core/startup_checks.py).
DEFAULT_SECRET_KEY = "change-me-to-a-secure-random-secret-key"


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.

    Attributes:
        APP_NAME: Name of the application
        DEBUG: Debug mode flag
        DATABASE_URL: SQLite database connection string
        NETWORK_INTERFACE: Network interface to capture packets from
        CAPTURE_FILTER: BPF filter for packet capture
        SIGNATURES_DIR: Directory containing signature JSON files
        LOG_LEVEL: Logging level (DEBUG, INFO, WARNING, ERROR)
        LOG_FILE: Path to log file
        ALERT_RETENTION_DAYS: Number of days to retain alerts
        MAX_PACKET_BUFFER: Maximum packets to buffer before processing
        CAPTURE_TIMEOUT: Timeout in seconds for packet capture batches
    """

    # Application settings
    APP_NAME: str = "IDS Backend"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False

    # Database settings
    DATABASE_URL: str = "sqlite:///./data/ids.db"

    # Network capture settings
    NETWORK_INTERFACE: str = "eth0"
    # BPF filter: IP traffic, plus ARP so local host sweeps can be seen
    CAPTURE_FILTER: str = "ip or arp"
    CAPTURE_TIMEOUT: int = 10  # seconds
    MAX_PACKET_BUFFER: int = 1000

    # Signature settings
    SIGNATURES_DIR: Path = Path("app/signatures")

    # Logging settings
    LOG_LEVEL: str = "INFO"
    LOG_FILE: Path = Path("data/ids.log")

    # Alert settings
    ALERT_RETENTION_DAYS: int = 30
    # Each new alert is also appended here as one JSON line; empty disables
    ALERT_LOG_FILE: str = "data/alerts.jsonl"

    # Firewall (UFW) settings
    UFW_ENABLED: bool = True
    # Automatic blocking: off by default. When on, a detection blocks its
    # source only under the rules in docs/RESPONSE.md (established
    # connections only, protected addresses, a per-minute limit, expiry).
    AUTO_BLOCK_ENABLED: bool = False
    AUTO_BLOCK_MIN_SEVERITY: str = "high"
    AUTO_BLOCK_ALLOWLIST: list[str] = ["127.0.0.0/8", "::1/128"]
    AUTO_BLOCK_MAX_PER_MINUTE: int = 10
    AUTO_BLOCK_TTL_SECONDS: int = 3600
    # Replaced by AUTO_BLOCK_ENABLED; still accepted so existing .env files
    # keep working. True means AUTO_BLOCK_ENABLED with a minimum severity of
    # critical.
    AUTO_BLOCK_CRITICAL: bool = False

    # JWT settings
    SECRET_KEY: str = DEFAULT_SECRET_KEY
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440  # 24 hours
    # Password for the admin account created in a new database, at least 12
    # characters. Empty means a random one, printed once at first start.
    ADMIN_PASSWORD: str = ""

    # API settings
    API_PREFIX: str = "/api/v1"
    # Web pages allowed to call the API from a browser: the dashboard's own
    # address. The defaults are the Vite dev server's.
    CORS_ORIGINS: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    # Replaced by CORS_ORIGINS; still accepted, with a warning, so existing
    # .env files keep working.
    ALLOWED_HOSTS: Optional[list[str]] = None

    model_config = SettingsConfigDict(
        env_file=".env.local",
        env_file_encoding="utf-8",
        case_sensitive=True,
    )


@lru_cache
def get_settings() -> Settings:
    """
    Returns cached settings instance.

    Using lru_cache ensures settings are loaded only once
    and reused across the application.

    Returns:
        Settings: Application settings instance
    """
    return Settings()


# Global settings instance for easy access
settings = get_settings()
