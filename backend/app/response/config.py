"""Building response settings from the application settings."""

from app.core.config import Settings
from app.core.logging import ids_logger
from app.response.policy import ResponseSettings


def response_settings_from(app_settings: Settings) -> ResponseSettings:
    """
    Translate the AUTO_BLOCK_* settings into ResponseSettings.

    The replaced AUTO_BLOCK_CRITICAL=true is honoured as blocking switched on
    with a minimum severity of critical, with a warning.
    """
    enabled = app_settings.AUTO_BLOCK_ENABLED
    min_severity = app_settings.AUTO_BLOCK_MIN_SEVERITY
    if app_settings.AUTO_BLOCK_CRITICAL and not enabled:
        ids_logger.warning(
            "AUTO_BLOCK_CRITICAL is replaced by AUTO_BLOCK_ENABLED and "
            "AUTO_BLOCK_MIN_SEVERITY; treating it as AUTO_BLOCK_ENABLED=true "
            "with AUTO_BLOCK_MIN_SEVERITY=critical"
        )
        enabled, min_severity = True, "critical"
    return ResponseSettings(
        enabled=enabled,
        min_severity=min_severity,
        allowlist=tuple(app_settings.AUTO_BLOCK_ALLOWLIST),
        max_per_minute=app_settings.AUTO_BLOCK_MAX_PER_MINUTE,
        ttl_seconds=float(app_settings.AUTO_BLOCK_TTL_SECONDS),
    )
