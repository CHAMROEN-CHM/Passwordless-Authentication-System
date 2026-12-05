"""Log redaction: every log record, from any logger, is scrubbed of token-like values."""

from __future__ import annotations

import logging

from app.core.redaction import redact_text

_installed = False


def install_log_redaction() -> None:
    """Wrap the global LogRecord factory once, so redaction applies to ALL loggers and handlers."""
    global _installed
    if _installed:
        return
    previous = logging.getLogRecordFactory()

    def factory(*args, **kwargs) -> logging.LogRecord:
        record = previous(*args, **kwargs)
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a malformed log call must never crash the request
            return record
        redacted = redact_text(message)
        if redacted != message:
            record.msg, record.args = redacted, None
        return record

    logging.setLogRecordFactory(factory)
    _installed = True
