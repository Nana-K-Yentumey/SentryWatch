"""
API package initialization.
"""

from app.api.auth_deps import get_current_user
from app.api.deps import Pagination, get_alerts_manager, get_database, get_detector
from app.api.router import api_router

__all__ = [
    "api_router",
    "get_database",
    "get_detector",
    "get_alerts_manager",
    "Pagination",
    "get_current_user",
]
