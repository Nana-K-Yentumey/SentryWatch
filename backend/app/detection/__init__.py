"""
Detection core: turns parsed packets into detections.

Nothing in this package touches the database, threads, the network or
the firewall. Live capture and offline replay both feed it packets, and
the caller decides what to do with the detections it returns.
"""

from app.detection.content import ContentRuleDetector
from app.detection.models import Detection
from app.detection.rules import load_enabled_signatures

__all__ = ["ContentRuleDetector", "Detection", "load_enabled_signatures"]
