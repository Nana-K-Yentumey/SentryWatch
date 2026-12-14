"""
Permissions and security utilities module.

Handles permission checks required for packet capture operations
and provides security-related helper functions.
"""

import os
import sys
from pathlib import Path
from typing import Tuple

from app.core.logging import ids_logger

# Bit number of CAP_NET_RAW in Linux capability sets (linux/capability.h).
CAP_NET_RAW = 13
_PROC_STATUS = Path("/proc/self/status")


def has_effective_capability(capability: int, status_file: Path = _PROC_STATUS) -> bool:
    """
    Whether this process holds a Linux capability right now.

    Reads the kernel's own answer (CapEff in /proc/self/status), so it is
    right however the capability was granted: running as root, file
    capabilities on the Python binary, or a container's added capabilities.
    Checking the binary's file capabilities instead says nothing when a
    container doesn't allow the capability or sets no-new-privileges.

    Args:
        capability: Capability bit number, e.g. CAP_NET_RAW
        status_file: Where to read the status (default: this process's)

    Returns:
        bool: True if the capability is in the effective set
    """
    try:
        for line in status_file.read_text(encoding="ascii").splitlines():
            if line.startswith("CapEff:"):
                return bool(int(line.split()[1], 16) & (1 << capability))
    except (OSError, ValueError, IndexError) as e:
        ids_logger.warning(f"Could not read capabilities from {status_file}: {e}")
    return False


def check_root_privileges() -> bool:
    """
    Check if the application has root/administrator privileges.

    Root privileges are required for raw packet capture using Scapy.

    Returns:
        bool: True if running with elevated privileges, False otherwise
    """
    # On Unix-like systems, check for root (UID 0)
    if sys.platform != "win32":
        return os.geteuid() == 0
    else:
        # On Windows, check for administrator privileges
        try:
            import ctypes

            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False


def verify_capture_permissions() -> Tuple[bool, str]:
    """
    Verify that the application has necessary permissions for packet capture.

    Returns:
        Tuple[bool, str]: (success, message) indicating if capture is possible
    """
    if sys.platform.startswith("linux"):
        # Root normally holds CAP_NET_RAW, but not in a container that drops
        # it, so the effective set is the whole answer on Linux.
        if has_effective_capability(CAP_NET_RAW):
            ids_logger.info("CAP_NET_RAW capability available - packet capture enabled")
            return True, "CAP_NET_RAW capability available"
    elif check_root_privileges():
        ids_logger.info("Administrator privileges verified - packet capture enabled")
        return True, "Packet capture permissions verified"

    warning_msg = (
        "Insufficient privileges for packet capture. Run with sudo or set CAP_NET_RAW capability."
    )
    ids_logger.warning(warning_msg)
    return False, warning_msg


def get_available_interfaces() -> list:
    """
    Get list of available network interfaces.

    Returns:
        list: List of interface names available for capture
    """
    try:
        from scapy.all import get_if_list

        interfaces = get_if_list()
        ids_logger.debug(f"Available interfaces: {interfaces}")
        return interfaces
    except Exception as e:
        ids_logger.error(f"Failed to get network interfaces: {e}")
        return []


def validate_interface(interface: str) -> bool:
    """
    Validate that a network interface exists and is available.

    Args:
        interface: Name of the network interface to validate

    Returns:
        bool: True if interface is valid and available
    """
    available = get_available_interfaces()
    is_valid = interface in available

    if not is_valid:
        ids_logger.warning(f"Interface '{interface}' not found. Available: {available}")

    return is_valid
