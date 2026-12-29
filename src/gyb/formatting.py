"""Low-level human-readable formatting utilities shared across GYB layers."""

from __future__ import annotations

_BYTE_UNITS: tuple[str, ...] = ("B", "KB", "MB", "GB", "TB", "PB")


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into a concise human-readable string."""
    if num_bytes < 0:
        return f"-{format_bytes(-num_bytes)}"
    if num_bytes < 1024:
        return f"{num_bytes} B"

    value = float(num_bytes)
    unit_index = 0
    while value >= 1024.0 and unit_index < len(_BYTE_UNITS) - 1:
        value /= 1024.0
        unit_index += 1
    return f"{value:.2f} {_BYTE_UNITS[unit_index]}"


__all__ = ["format_bytes"]
