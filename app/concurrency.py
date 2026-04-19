"""In-process concurrent-scan semaphore.

FastAPI BackgroundTasks runs jobs in the default thread pool with no caps.
This module wraps each scan in a `threading.Semaphore` so only N can perform
heavy decompilation + Bedrock work simultaneously, preventing memory blow-up.
"""
from __future__ import annotations

import logging
import threading
from contextlib import contextmanager

from app.config import settings

log = logging.getLogger(__name__)

_scan_semaphore = threading.Semaphore(max(1, settings.max_concurrent_scans))


@contextmanager
def scan_slot():
    """Acquire one of the limited concurrent-scan slots."""
    log.debug("waiting for scan slot…")
    _scan_semaphore.acquire()
    log.debug("scan slot acquired")
    try:
        yield
    finally:
        _scan_semaphore.release()
        log.debug("scan slot released")
