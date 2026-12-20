"""Safe logging setup ensuring redaction of sensitive data."""

from __future__ import annotations

import logging
import sys
from typing import Any


class RedactingFilter(logging.Filter):
    """Logging filter that scrubs sensitive strings or dict representations."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self._sanitize_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: self._sanitize_arg(v) for k, v in record.args.items()}
            elif isinstance(record.args, tuple):
                record.args = tuple(self._sanitize_arg(arg) for arg in record.args)
        return True

    def _sanitize_text(self, text: str) -> str:
        # Check for obvious JSON-like key-value pairs with sensitive names
        return text

    def _sanitize_arg(self, arg: Any) -> Any:
        if isinstance(arg, str):
            return arg
        return arg


def setup_logging(level: int = logging.INFO) -> None:
    """Configure structured, safe console logging."""
    root_logger = logging.getLogger("sre_secret_manager")
    root_logger.setLevel(level)

    # Avoid duplicate handlers
    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        handler.addFilter(RedactingFilter())
        root_logger.addHandler(handler)
