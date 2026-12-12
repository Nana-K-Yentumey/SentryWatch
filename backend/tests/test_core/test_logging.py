"""Tests for the application's logging setup."""

import os
import subprocess
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]


def test_importing_the_app_writes_nothing_to_stdout(tmp_path: Path):
    # A fresh interpreter, because logging is configured once at import time.
    result = subprocess.run(
        [sys.executable, "-c", "import app.core.logging"],
        cwd=BACKEND_DIR,
        env={**os.environ, "LOG_FILE": str(tmp_path / "ids.log"), "LOG_LEVEL": "INFO"},
        capture_output=True,
        text=True,
        check=True,
    )

    assert result.stdout == ""
    assert "Logging initialized" in result.stderr
