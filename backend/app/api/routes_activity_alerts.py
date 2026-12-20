"""
/activity/alert-channels — where the alerts of the activity log are sent
(Root, super admins). Secrets go in, and never come back.
"""
from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.activity.alerts import KINDS, AlertChannels, InvalidChannel
from app.activity.record import changed, describe
from app.api.deps import get_db, require_global_admin
from app.core.crypto import decrypt_str, encrypt_str

router = APIRouter(prefix="/activity/alert-channels", tags=["activity"], dependencies=[Depends(require_global_admin)])


class ChannelBody(BaseModel):
    enabled: bool = True
    config: dict[str, str | int | None] = {}


def get_channels(db: Session = Depends(get_db)) -> AlertChannels:
    return AlertChannels(db, encrypt_str, decrypt_str)


def get_test_sender() -> Callable[[str, dict[str, Any]], bool]:
    from app.scanner.notifier import dispatch_test_notification

    return dispatch_test_notification


def _known(provider: str) -> str:
    if provider not in KINDS:
        raise HTTPException(404, "No such alert channel")
    return provider


@router.get("")
def list_channels(channels: AlertChannels = Depends(get_channels)):
    return channels.described()


@router.put("/{provider}")
def save_channel(request: Request, body: ChannelBody, provider: str = Depends(_known),
                 channels: AlertChannels = Depends(get_channels)):
    before = _of(channels, provider)
    secrets = KINDS[provider].secrets
    # Which secrets, never their value.
    describe(request, resource=provider, replaced=[name for name in secrets if body.config.get(name)])
    try:
        channels.save(provider, body.enabled, body.config)
    except InvalidChannel as exc:
        raise HTTPException(422, str(exc))
    after = _of(channels, provider)
    describe(request, changes=changed(
        {"enabled": before["enabled"], **before["config"]}, {"enabled": after["enabled"], **after["config"]}))
    return after


@router.delete("/{provider}")
def remove_channel(request: Request, provider: str = Depends(_known), channels: AlertChannels = Depends(get_channels)):
    describe(request, resource=provider)
    if not channels.remove(provider):
        raise HTTPException(404, "This channel is not configured")
    return {"ok": True}


@router.post("/{provider}/test")
def test_channel(request: Request, provider: str = Depends(_known), channels: AlertChannels = Depends(get_channels),
                 send: Callable[[str, dict[str, Any]], bool] = Depends(get_test_sender)):
    """Sends a test message with the saved configuration."""
    describe(request, resource=provider)
    config = channels.config_of(provider)
    if config is None:
        raise HTTPException(404, "This channel is not configured")
    if not send(provider, config):
        raise HTTPException(502, "The test message was not accepted: check the address and the password")
    return {"ok": True}


def _of(channels: AlertChannels, provider: str) -> dict[str, Any]:
    return next(c for c in channels.described() if c["provider"] == provider)
