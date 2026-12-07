"""
What a finished job of a client refreshes in its business context: the
matches of its CMDB items (a target scanned for the first time gets the
context of its item) and the suggestions read from its scans, devices and
accounts. Each step runs on its own: one failing does not stop the other.
"""
from __future__ import annotations

import logging
from collections.abc import Callable

from sqlalchemy.orm import Session

from app.business_context.cmdb_store import sync_cmdb
from app.business_context.suggestions import refresh_suggestions

logger = logging.getLogger(__name__)


def refresh_after_job(session_factory: Callable[[], Session], workspace_id: int) -> None:
    for step in (sync_cmdb, refresh_suggestions):
        try:
            with session_factory() as db:
                step(db, workspace_id)
        except Exception as exc:  # the next step still runs; the job itself succeeded
            logger.warning("Business context %s failed for workspace #%d: %s", step.__name__, workspace_id, exc)
