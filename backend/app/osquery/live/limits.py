"""How much one device may answer to one live query."""
from __future__ import annotations

import re

# Rows kept; one more is asked for, to know that some are missing.
MAX_ROWS = 1000
MAX_ANSWER_BYTES = 1024 * 1024


def bare(sql: str) -> str:
    return re.sub(r"[\s;]+$", "", sql or "").strip()


def bounded(sql: str) -> str:
    """The statement as the devices run it: MAX_ROWS rows at most (and one).
    The line break ends a trailing comment."""
    return f"SELECT * FROM (\n{bare(sql)}\n) LIMIT {MAX_ROWS + 1};"
