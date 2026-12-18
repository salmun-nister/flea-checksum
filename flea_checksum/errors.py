"""Shared error types and safe display sanitization."""

import unicodedata


class OperationError(Exception):
    """Expected operational error shown to the user without failing the plugin."""


class DeadlineExceeded(OperationError):
    """Raised when the plugin's soft request deadline is reached."""


class UnsafePathError(OperationError):
    """Raised when a checksum manifest entry points outside the allowed directory."""


class NotRegularFileError(OperationError):
    """Raised when a target path is not a regular file (e.g., FIFO, device, dir)."""


def sanitize_display(value: str, max_chars: int = 200) -> str:
    """Return a single-line safe display string without control or bidi chars."""
    if not isinstance(value, str):
        return ""
    cleaned = []
    for char in value:
        cat = unicodedata.category(char)
        if cat in ("Cc", "Cs", "Cf"):
            if char in ("\t", "\n", "\r"):
                cleaned.append(" ")
            continue
        cleaned.append(char)
    text = " ".join("".join(cleaned).split())
    if max_chars and len(text) > max_chars:
        return text[: max_chars - 1].rstrip() + "…"
    return text
