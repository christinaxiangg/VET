"""Logging setup for vet.

Logs go to a rotating file (never the console, so that JSON reports on stdout
stay clean). API keys and file contents are never logged.
"""

from __future__ import annotations

import contextlib
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

_LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def setup_logging(level: str = "INFO", log_file: Path | None = None) -> logging.Logger:
    """Configure the 'vet' logger. Safe to call repeatedly (for example in tests)."""
    logger = logging.getLogger("vet")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        with contextlib.suppress(Exception):  # pragma: no cover - defensive cleanup
            handler.close()

    if log_file is not None:
        try:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
            )
            handler.setFormatter(logging.Formatter(_LOG_FORMAT))
            logger.addHandler(handler)
        except OSError:
            # Logging must never prevent the CLI from running.
            logger.addHandler(logging.NullHandler())
    else:
        logger.addHandler(logging.NullHandler())

    # Third-party HTTP logs can include full URLs; keep them quiet.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    return logger
