"""What every file meant for a spreadsheet must respect."""
from __future__ import annotations


def safe_cell(value: str) -> str:
    """No formula injection when the file is opened in a spreadsheet."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value
