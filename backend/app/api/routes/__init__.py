"""
API routes package initialization.
"""

from app.api.routes import alerts, firewall, signatures, system

__all__ = ["alerts", "signatures", "system", "firewall"]
