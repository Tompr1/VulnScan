"""
The configurations kept for each device, platform side: encrypted, one per
content, the last ``KEPT`` ones. For the client's administrators only
(app.api.routes_network_devices), and never given to the AI: nothing but
those routes and the assessment of their gaps reads them
(app.network_devices.audit), which names no part of them.
"""
from __future__ import annotations

import base64
import hashlib
import zlib
from datetime import datetime

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.crypto import decrypt_str, encrypt_str
from app.db import models
from app.network_devices.commands import Platform
from app.network_devices.configuration import Configuration
from app.network_devices.hardening.assessment import assess
from app.network_devices.hardening.model import Assessment

KEPT = 10


class UnreadableConfiguration(ValueError):
    def __init__(self) -> None:
        super().__init__("This configuration can no longer be decrypted: the platform's SECRET_KEY changed since")


def _seal(text: str) -> str:
    return encrypt_str(base64.b64encode(zlib.compress(text.encode())).decode())


def text_of(row: models.NetworkDeviceConfiguration) -> str:
    try:
        return zlib.decompress(base64.b64decode(decrypt_str(row.content_enc))).decode()
    except ValueError:
        raise UnreadableConfiguration() from None


def kept(db: Session, device: models.NetworkDevice) -> list[models.NetworkDeviceConfiguration]:
    """The last one first."""
    return (
        db.query(models.NetworkDeviceConfiguration).filter(models.NetworkDeviceConfiguration.device_id == device.id)
        .order_by(models.NetworkDeviceConfiguration.id.desc()).all()
    )


def last_scores(db: Session, workspace_id: int, device_id: int | None = None) -> list[tuple[int, int, int, datetime]]:
    """(device, score, gaps, read at) of the last configuration of each
    device, or of one, once scored. Without their content."""
    row = models.NetworkDeviceConfiguration
    last = db.query(func.max(row.id)).filter(row.workspace_id == workspace_id)
    if device_id is not None:
        last = last.filter(row.device_id == device_id)
    return db.query(row.device_id, row.score, row.gap_count, row.last_read_at).filter(
        row.id.in_(last.group_by(row.device_id)), row.score.isnot(None)).all()


def assess_kept(row: models.NetworkDeviceConfiguration) -> Assessment:
    """Raises UnreadableConfiguration."""
    return assess(text_of(row), Platform(row.platform), row.version)


def keep(db: Session, device: models.NetworkDevice, platform: Platform, version: str, received: Configuration,
         now: datetime) -> None:
    """Committed by the caller. The same content as last time only moves its
    date; going back to an older content is a change like another."""
    configuration = received.checked(platform)
    digest = hashlib.sha256(configuration.text.encode()).hexdigest()
    rows = kept(db, device)
    last = rows[0] if rows else None
    if last is None or (last.platform, last.digest) != (platform.value, digest):
        last = models.NetworkDeviceConfiguration(device_id=device.id, workspace_id=device.workspace_id,
                                                 platform=platform.value, digest=digest, first_read_at=now)
        db.add(last)
        for old in rows[KEPT - 1:]:
            db.delete(old)
    last.content_enc = _seal(configuration.text)  # again: SECRET_KEY may have changed
    last.version = version
    last.line_count, last.masked_count, last.last_read_at = configuration.text.count("\n") + 1, configuration.masked, now


def drop(db: Session, device: models.NetworkDevice) -> None:
    db.query(models.NetworkDeviceConfiguration).filter(
        models.NetworkDeviceConfiguration.device_id == device.id).delete(synchronize_session=False)
