"""Module-level logging configuration (no bare prints anywhere in the package)."""
from __future__ import annotations

import logging
import sys
from pathlib import Path

_CONFIGURED = False
_FMT = "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s"
_DATEFMT = "%H:%M:%S"


def configure_logging(level: str | int = "INFO", log_file: str | Path | None = None) -> None:
    """Configure root logging once. Safe to call multiple times.

    Logs to stderr and, optionally, to ``log_file`` (created if needed).
    """
    global _CONFIGURED
    root = logging.getLogger()
    if isinstance(level, str):
        level = getattr(logging, level.upper(), logging.INFO)

    if not _CONFIGURED:
        root.handlers.clear()
        # On a Windows cp1252 console a stray non-ASCII char in a log line raises
        # UnicodeEncodeError and would abort a long run; degrade gracefully.
        try:
            sys.stderr.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
        stream = logging.StreamHandler(sys.stderr)
        stream.setFormatter(logging.Formatter(_FMT, _DATEFMT))
        root.addHandler(stream)
        _CONFIGURED = True

    root.setLevel(level)

    if log_file is not None:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        # Avoid attaching duplicate file handlers for the same path.
        existing = {
            getattr(h, "baseFilename", None)
            for h in root.handlers
            if isinstance(h, logging.FileHandler)
        }
        if str(log_path.resolve()) not in existing:
            fh = logging.FileHandler(log_path, mode="w", encoding="utf-8")
            fh.setFormatter(logging.Formatter(_FMT, _DATEFMT))
            root.addHandler(fh)

    # Quiet a few noisy third-party loggers.
    for noisy in ("matplotlib", "PIL", "numexpr"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return a module logger, configuring root logging on first use."""
    if not _CONFIGURED:
        configure_logging()
    return logging.getLogger(name)
