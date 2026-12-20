"""
Where the MSP is told about its own platform: the channels of the activity
alerts, set in Root > Activity > Alerts. Apart from the integrations, which
belong to the clients.

Stored encrypted. What gives access (a webhook's address, a password) is
never given back: the API only says which are set.
"""
from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.activity.watch import Alert
from app.core.platform_settings import get_platform_setting, set_platform_setting
from app.scanner import notifier

logger = logging.getLogger("v0cday.activity")

_KEY = "activity_alerts"


class InvalidChannel(ValueError):
    """The message is shown to the person."""


@dataclass(frozen=True)
class ChannelKind:
    fields: tuple[str, ...]
    secrets: tuple[str, ...]
    required: tuple[str, ...]
    # Another one, and the secrets stored for the former are not sent to it.
    destination: str


KINDS: dict[str, ChannelKind] = {
    "email": ChannelKind(("smtp_host", "smtp_port", "smtp_user", "from_email", "to_email"), ("smtp_pass",),
                         ("smtp_host", "to_email"), "smtp_host"),
    "slack": ChannelKind((), ("webhook_url",), ("webhook_url",), "webhook_url"),
    "teams": ChannelKind((), ("webhook_url",), ("webhook_url",), "webhook_url"),
    "webhook": ChannelKind((), ("url", "secret"), ("url",), "url"),
}


class AlertChannels:
    def __init__(self, db: Session, encrypt: Callable[[str], str], decrypt: Callable[[str], str]) -> None:
        self._db = db
        self._encrypt = encrypt
        self._decrypt = decrypt

    def described(self) -> list[dict[str, Any]]:
        """Every kind of channel, without any secret."""
        stored = self._stored()
        found = []
        for provider, kind in KINDS.items():
            config = self._config(stored, provider)
            found.append({
                "provider": provider, "configured": config is not None,
                "enabled": config is not None and bool(stored[provider].get("enabled")),
                "config": {name: config[name] for name in kind.fields if name in config} if config else {},
                "secrets_set": [name for name in kind.secrets if config and config.get(name)],
            })
        return found

    def config_of(self, provider: str) -> dict[str, Any] | None:
        return self._config(self._stored(), provider)

    def enabled(self) -> dict[str, dict[str, Any]]:
        stored = self._stored()
        configs = {name: self._config(stored, name) for name in KINDS if (stored.get(name) or {}).get("enabled")}
        return {name: config for name, config in configs.items() if config is not None}

    def save(self, provider: str, enabled: bool, given: Mapping[str, Any]) -> None:
        """A secret left out or empty keeps the one stored."""
        kind = KINDS[provider]
        stored = self._stored()
        former = self._config(stored, provider) or {}
        config = {name: value for name in kind.fields if (value := _cleaned(given.get(name)))}
        typed = {name: value for name in kind.secrets if (value := _cleaned(given.get(name)))}
        config |= {name: former[name] for name in kind.secrets if former.get(name)} | typed
        _check(kind, config)
        kept = [name for name in kind.secrets if name != kind.destination and config.get(name) and name not in typed]
        if former and kept and config[kind.destination] != former.get(kind.destination):
            raise InvalidChannel("The destination changed: enter its password or secret again, or remove the channel first")
        self._write({**stored, provider: {"enabled": enabled, "config": self._encrypt(json.dumps(config))}})

    def remove(self, provider: str) -> bool:
        stored = self._stored()
        if provider not in stored:
            return False
        self._write({name: value for name, value in stored.items() if name != provider})
        return True

    def _stored(self) -> dict[str, Any]:
        channels = get_platform_setting(self._db, _KEY, {}).get("channels")
        return channels if isinstance(channels, dict) else {}

    def _write(self, channels: dict[str, Any]) -> None:
        set_platform_setting(self._db, _KEY, {"channels": channels})

    def _config(self, stored: Mapping[str, Any], provider: str) -> dict[str, Any] | None:
        if provider not in stored:
            return None
        try:
            return json.loads(self._decrypt(stored[provider]["config"]))
        except Exception as exc:  # SECRET_KEY changed: to be entered again
            logger.warning("Alert channel %s unreadable (%s): configure it again", provider, type(exc).__name__)
            return None


class ChannelAlertSender:
    """Sends the alerts of one check as one message to each enabled channel."""

    def __init__(self, session_factory: Callable[[], Session], encrypt: Callable[[str], str], decrypt: Callable[[str], str],
                 log_url: str | None = None, deliver: Callable[..., bool] | None = None) -> None:
        self._session_factory = session_factory
        self._crypto = (encrypt, decrypt)
        self._log_url = log_url
        self._deliver = deliver or deliver_alerts

    def send(self, alerts: Sequence[Alert]) -> dict[str, bool]:
        try:
            with self._session_factory() as db:
                channels = AlertChannels(db, *self._crypto).enabled()
        except Exception as exc:  # the alerts are still written in the log
            logger.warning("Alert channels could not be read: %s", exc)
            return {}
        return {provider: self._sent(provider, config, alerts) for provider, config in channels.items()}

    def _sent(self, provider: str, config: dict[str, Any], alerts: Sequence[Alert]) -> bool:
        try:
            return bool(self._deliver(provider, config, alerts, self._log_url))
        except Exception as exc:  # one failing channel must not silence the others
            logger.warning("Alert not sent by %s: %s", provider, type(exc).__name__)
            return False


def deliver_alerts(provider: str, config: dict[str, Any], alerts: Sequence[Alert], log_url: str | None) -> bool:
    subject = "v0cday: sign-in alert" if len(alerts) == 1 else f"v0cday: {len(alerts)} sign-in alerts"
    lines = [alert.text for alert in alerts]
    link = [f"Activity log: {log_url}"] if log_url else []
    if provider == "slack":
        return notifier.send_slack_notification(config, "\n".join([f"*{subject}*", *map(_slack_text, lines), *link]))
    if provider == "teams":
        return notifier.send_teams_notification(config, {"title": subject, "text": "\n\n".join([*lines, *link])})
    if provider == "email":
        return notifier.send_email_notification(config, subject, "\n".join([*lines, "", *link]))
    return notifier.send_webhook_notification(config, {
        "event": "activity_alert",
        "alerts": [{"kind": a.action.code, "subject": a.subject, "text": a.text, **a.details,
                    **({"ip": a.session.ip, "location": a.session.location} if a.session else {})} for a in alerts],
        "url": log_url,
    })


def _slack_text(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _cleaned(value: Any) -> Any:
    return value.strip() if isinstance(value, str) else value


def _check(kind: ChannelKind, config: Mapping[str, Any]) -> None:
    missing = [name for name in kind.required if not config.get(name)]
    if missing:
        raise InvalidChannel(f"Missing: {', '.join(name.replace('_', ' ') for name in missing)}")
    for name, value in config.items():
        if name in ("url", "webhook_url") and not re.match(r"https?://[^\s/]+", str(value)):
            raise InvalidChannel("The webhook address must start with http:// or https://")
        if name in ("to_email", "from_email") and not re.fullmatch(r"[^@\s]+@[^@\s]+", str(value)):
            raise InvalidChannel(f"Not an e-mail address: {value}")
        if name == "smtp_port" and not (str(value).isdigit() and 0 < int(value) < 65536):
            raise InvalidChannel("The SMTP port goes from 1 to 65535")
        if any(ord(character) < 32 for character in str(value)):
            raise InvalidChannel(f"Line breaks are not allowed in {name.replace('_', ' ')}")
    if config.get("smtp_pass") and not config.get("smtp_user"):
        raise InvalidChannel("A password needs a user name")
