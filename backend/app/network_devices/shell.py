"""
An interactive session with a network device. These have no "run this and
give me the output": the probe types a line and reads until the prompt comes
back, through pagers, screen redraws and login messages.

    ProCurve   redraws the line with terminal codes, asks for a key at login
    FortiOS    pages its output, may ask to accept a banner, and its prompt
               changes with the context: "fw #", "fw (global) #"
    Sophos     a firewall opens on a menu, whose choice 4 is its command line
    ArubaOS    marks pending changes in the prompt: "(wlc) *[mynode] #"
"""
from __future__ import annotations

import re
import time

import paramiko

_CODES = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|[()][A-Z0-9]|[=>78DM])")
# ProCurve scrolls instead of sending a new line: "\e[1M … \e[1L", or "\eE".
_NEW_LINE = re.compile(r"\x1b\[1M\x1b\[\??\d+(?:;\d+)*[A-Za-z]\x1b\[1L|\x1bE")
_PAGER = re.compile(r"<?-{2,} ?more ?-{2,}>?|, next page: space, next line: enter, quit: control-c", re.IGNORECASE)
_PRESS_KEY = re.compile(r"press any key to continue\s*$", re.IGNORECASE)
_ACCEPT = re.compile(r"\(press 'a' to accept\):\s*$", re.IGNORECASE)
# Chosen by its name, not by its place: "7" turns the firewall off.
_MENU = re.compile(r"^\s*(\d)\.\s+Device Console\s*$.*Select Menu Number\s*\[[\d-]+\]\s*:\s*$",
                   re.IGNORECASE | re.MULTILINE | re.DOTALL)
_PROMPT = re.compile(r"^[(<\[]?(\w[\w.@:\-]*).{0,80}[#>$]$")

# A device may cut its answer in pieces: a prompt counts once nothing follows it.
QUIET_SECONDS = 0.25
MAX_OUTPUT = 512 * 1024
_TAIL = 4096


class ShellTimeout(OSError):
    """The device stopped answering, or never showed a prompt."""


def plain(raw: str) -> str:
    """The text a person would see, without the terminal's drawing."""
    text = _CODES.sub("", _NEW_LINE.sub("\n", raw))
    text = _PAGER.sub("", re.sub(r"\r+\n", "\n", text))
    lines = []
    for line in text.split("\n"):
        # What follows a carriage return is written over the line.
        kept = [part for part in line.split("\r") if part.strip()]
        lines.append(kept[-1].rstrip() if kept else "")
    return "\n".join(lines)


class DeviceShell:
    """``answer_seconds``: the longest silence accepted while a command
    answers. ``total_seconds``: for the whole session, however slow."""

    def __init__(self, channel: paramiko.Channel, answer_seconds: float = 15.0, total_seconds: float = 60.0) -> None:
        self._channel = channel
        self._answer_seconds = answer_seconds
        self._deadline = time.monotonic() + total_seconds
        self._max_output = MAX_OUTPUT
        self.prompt = ""
        self.name: str | None = None
        self._menu_left = False
        self._prompt_like = _PROMPT
        self._read()
        # A line of a login message may look like a prompt; the real one comes back.
        self._channel.sendall(b"\n")
        self._read()
        found = _PROMPT.match(self.prompt)
        if not self._menu_left:  # its prompt is "console>", whatever the firewall's name
            self.name = found[1]
        self._prompt_like = re.compile(rf"^[(<\[]?{re.escape(found[1])}(?![\w.-]).{{0,80}}[#>$]$")

    def allow(self, total_seconds: float, max_output: int) -> None:
        """More time from now on, and longer answers."""
        self._deadline = time.monotonic() + total_seconds
        self._max_output = max_output

    def send(self, line: str) -> str:
        """Types a line; returns what the device answered."""
        self._channel.sendall(line.encode() + b"\n")
        text = self._read()
        first, _, rest = text.partition("\n")
        return rest if first.strip().endswith(line) else text

    def _read(self) -> str:
        """Until the prompt is back. Returns the text before it."""
        done: list[str] = []  # pieces: a long answer comes in thousands of pages
        pending, received = "", 0
        while True:
            last = plain(pending[-_TAIL:]).rpartition("\n")[2].strip()
            at_prompt = bool(self._prompt_like.match(last))
            chunk = self._receive(QUIET_SECONDS if at_prompt else self._answer_seconds)
            if chunk is None:
                if not at_prompt:
                    raise ShellTimeout("The device did not come back to its prompt")
                self.prompt = last
                return plain("".join(done) + pending).rpartition("\n")[0]
            pending += chunk
            received += len(chunk)
            if received > self._max_output:
                raise ShellTimeout("The device's answer is too long")
            tail = _CODES.sub("", pending[-_TAIL:])
            key = (b" " if _PAGER.search(tail) else b"\n" if _PRESS_KEY.search(tail)
                   else b"a" if _ACCEPT.search(tail) else None)
            if key is None and not self._menu_left and (menu := _MENU.search(plain(tail))):
                key, self._menu_left = menu[1].encode() + b"\n", True
            if key is not None:
                # Answered once: what asked for it must not be seen again.
                done.append(pending)
                pending = ""
                self._channel.sendall(key)

    def _receive(self, seconds: float) -> str | None:
        """The next piece, or None after that much silence."""
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise ShellTimeout("The device answers too slowly")
        self._channel.settimeout(min(seconds, left))
        try:
            data = self._channel.recv(65536)
        except TimeoutError:
            return None
        if not data:
            raise ShellTimeout("The device closed the session")
        return data.decode("utf-8", "replace")
