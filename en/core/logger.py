"""
core/logger.py

Simple, thread-safe logger. Since scans now run from the web dashboard in a
background thread, we need to collect the output in one place (a file) so
that it can be seen in the console and also polled by the web dashboard.
"""

from __future__ import annotations
import threading
from datetime import datetime
from pathlib import Path

_lock = threading.Lock()
# Absolute path based on the project root, like the other modules. It used
# to be relative, so when run from the dashboard (CWD = dashboard/) the log
# file was created under dashboard/logs/, separate from the file that
# tail_log() reads.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_FILE = _PROJECT_ROOT / "logs" / "scan.log"


def log(message: str):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    line = f"[{datetime.now().strftime('%H:%M:%S')}] {message}"
    with _lock:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    print(line)


def tail_log(n: int = 200) -> list[str]:
    if not LOG_FILE.exists():
        return []
    with _lock:
        lines = LOG_FILE.read_text(encoding="utf-8").splitlines()
    return lines[-n:]


def clear_log():
    with _lock:
        if LOG_FILE.exists():
            LOG_FILE.unlink()
