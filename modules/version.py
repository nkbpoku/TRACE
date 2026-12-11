"""TRACE centralised release information."""

import platform
import sqlite3


TOOL_NAME = "TRACE"
VERSION = "0.4.0-dev"
RELEASE_TYPE = "Research Prototype"


def get_environment():
    """Return the current forensic analysis environment."""
    return {
        "operating_system": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "sqlite_version": sqlite3.sqlite_version
    }