"""
The configuration of a device, as it may leave the client's network: its
secrets masked, and without the lines that change by themselves, so that two
readings differ only when someone changed something. Pure.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.network_devices.commands import Platform
from app.network_devices.domain import Vendor
from app.network_devices.masking import mask

MAX_LENGTH = 8 * 1024 * 1024
MIN_LINES = 3

_REFUSED = re.compile(
    r"\s*(?:%|\^|invalid|error|unknown|unrecogni[sz]ed|incomplete|ambiguous|parse error|command (?:fail|parse|not)|"
    r"permission denied|access denied|not authori[sz]ed|cannot execute)", re.IGNORECASE)
# FortiOS: a counter, and who is reading. The others: words around the configuration.
_VOLATILE = re.compile(r"#conf_file_ver=|building configuration|current configuration:|running configuration:", re.IGNORECASE)
_READER = re.compile(r"^(#config-version=.*):user=[^:]*")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class NotAConfiguration(ValueError):
    """The device answered something else. The message never quotes it."""


@dataclass(frozen=True)
class Configuration:
    """Built with :meth:`of` only: ``text`` holds no secret."""

    text: str
    masked: int  # places where a secret was hidden

    @classmethod
    def of(cls, output: str, platform: Platform) -> Configuration:
        """From what the device displayed."""
        lines = [_READER.sub(r"\1", line) for line in _CONTROL.sub("", output).split("\n") if not _VOLATILE.match(line)]
        text = "\n".join(lines).strip("\n")
        filled = [line for line in lines if line.strip()]
        if any(_REFUSED.match(line) for line in filled[:2]):
            raise NotAConfiguration("the device refused the command: the account may lack the right to see it")
        if len(filled) < MIN_LINES or (platform.vendor is Vendor.FORTINET and not re.search(r"^config ", text, re.MULTILINE)):
            raise NotAConfiguration("the device showed no configuration: the account may lack the right to see it")
        hidden = mask(text, platform)
        return cls(hidden.text, hidden.count)

    def checked(self, platform: Platform) -> Configuration:
        """Masked once more, on arrival: the probe may be older than a rule."""
        again = mask(self.text, platform)
        # A text already masked comes out as it was, whatever is counted again.
        return self if again.text == self.text else Configuration(again.text, max(again.count, self.masked + 1))

    def to_dict(self) -> dict[str, Any]:
        return {"text": self.text, "masked": self.masked}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> Configuration | None:
        """Raises ValueError, KeyError or TypeError for an unreadable one."""
        if data is None:
            return None
        text, masked = data["text"], int(data["masked"])
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_LENGTH or masked < 0:
            raise ValueError("Unreadable configuration")
        return cls(_CONTROL.sub("", text), masked)
