"""Configurations as the rules read them. Pure."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

_WORD = re.compile(r'"((?:\\.|[^"\\])*)"|(\S+)', re.DOTALL)
_QUOTE = re.compile(r'(?<!\\)(?:\\\\)*"')


def words(text: str) -> tuple[str, ...]:
    return tuple(m[1] if m[1] is not None else m[2] for m in _WORD.finditer(text))


# ── Fortinet: config / edit / set / next / end ──────────────────────────────

@dataclass
class Block:
    """A "config …" (its entries are ``blocks``) or an "edit …"."""

    name: str
    values: dict[str, tuple[str, ...]] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    def get(self, setting: str, default: str = "") -> str:
        return " ".join(self.values.get(setting, (default,)))

    def all(self, setting: str) -> tuple[str, ...]:
        return self.values.get(setting, ())

    def number(self, setting: str, default: int) -> int:
        value = self.get(setting)
        return int(value) if value.isdigit() else default


class FortinetConfig:
    def __init__(self, text: str) -> None:
        self._parts = _fortinet_parts(_fortinet_tree(text))

    def sections(self, name: str) -> Iterator[tuple[str, Block]]:
        """Every "config <name>", with its virtual domain ("" without)."""
        return ((vdom, block) for vdom, block in self._parts if block.name == name)

    def section(self, name: str) -> Block:
        """One that exists once; empty when it is not shown."""
        merged = Block(name)
        for _, block in self.sections(name):
            merged.values.update(block.values)
            merged.blocks += block.blocks
        return merged

    def entries(self, name: str) -> Iterator[tuple[str, Block]]:
        """The "edit" of a section, named with their virtual domain."""
        for vdom, block in self.sections(name):
            for entry in block.blocks:
                yield (f"{entry.name} ({vdom})" if vdom else entry.name), entry

    def starting(self, prefixes: str | tuple[str, ...]) -> list[Block]:
        return [block for _, block in self._parts if block.name.startswith(prefixes)]

    def shows(self, prefix: str) -> bool:
        return bool(self.starting(prefix))


def _fortinet_tree(text: str) -> Block:
    root = Block("")
    stack: list[tuple[str, Block]] = [("config", root)]
    lines = iter(text.split("\n"))
    for line in lines:
        keyword, _, rest = line.strip().partition(" ")
        if keyword in ("set", "append", "edit"):
            while len(_QUOTE.findall(rest)) % 2:  # a value over several lines
                following = next(lines, None)
                if following is None:
                    break
                rest += "\n" + following
        if keyword in ("config", "edit"):
            if keyword == "edit" and stack[-1][0] == "edit":
                stack.pop()  # "next" was left out
            block = Block(rest.strip() if keyword == "config" else " ".join(words(rest)))
            stack[-1][1].blocks.append(block)
            stack.append((keyword, block))
        elif keyword == "set" and (parts := words(rest)):
            stack[-1][1].values[parts[0]] = parts[1:]
        elif keyword == "append" and (parts := words(rest)):
            stack[-1][1].values[parts[0]] = (*stack[-1][1].all(parts[0]), *parts[1:])
        elif keyword == "next" and stack[-1][0] == "edit":
            stack.pop()
        elif keyword == "end":
            if stack[-1][0] == "edit":
                stack.pop()
            if len(stack) > 1:
                stack.pop()
    return root


def _fortinet_parts(root: Block) -> list[tuple[str, Block]]:
    parts = []
    for block in root.blocks:
        if block.name == "global":
            parts += [("", inner) for inner in block.blocks]
        elif block.name == "vdom":
            parts += [(vdom.name, inner) for vdom in block.blocks for inner in vdom.blocks]
        else:
            parts.append(("", block))
    return parts


# ── Sophos Firewall: what app.network_devices.api wrote ─────────────────────

@dataclass
class Setting:
    name: str
    text: str = ""
    children: list[Setting] = field(default_factory=list)

    def child(self, name: str) -> Setting | None:
        return next((c for c in self.children if c.name == name), None)

    def values(self, path: str) -> list[str]:
        """The text of every setting at "A/B"."""
        found = [self]
        for name in path.split("/"):
            found = [c for s in found for c in s.children if c.name == name]
        return [s.text for s in found if s.text]

    def get(self, path: str) -> str:
        return next(iter(self.values(path)), "")


class SophosConfig:
    _LINE = re.compile(r"( *)([\w.-]+)(?:: (.*))?$")
    _HIDDEN = re.compile(r"# Not read: (\w+)")

    def __init__(self, text: str) -> None:
        self._records: list[Setting] = []
        self._hidden: set[str] = set()
        above: list[Setting] = []
        for line in text.split("\n"):
            if hidden := self._HIDDEN.match(line):
                self._hidden.add(hidden[1])
            elif found := self._LINE.match(line):
                setting, depth = Setting(found[2], found[3] or ""), len(found[1]) // 2
                del above[depth:]
                (above[-1].children if above else self._records).append(setting)
                above.append(setting)

    def all(self, entity: str) -> list[Setting]:
        return [r for r in self._records if r.name == entity]

    def one(self, entity: str) -> Setting:
        """One that exists once; empty when it is not shown."""
        return next(iter(self.all(entity)), Setting(entity))

    def is_hidden(self, entity: str) -> bool:
        return entity in self._hidden


# ── The others: lines, under the one that opens their block ─────────────────

@dataclass(frozen=True)
class Line:
    text: str
    block: str  # the line it is under, "" at the top


class LineConfig:
    # A banner and the character that ends it: its words are no settings.
    _BANNER = re.compile(r"banner (?:motd|exec) (.)(.*)")

    def __init__(self, text: str, version: str) -> None:
        self.version = version
        self.lines = list(self._read(text))

    def having(self, pattern: str, block: str = "") -> list[Line]:
        """The lines a pattern matches from their start, in the blocks a
        pattern matches."""
        wanted, within = re.compile(pattern, re.IGNORECASE), re.compile(block, re.IGNORECASE)
        return [line for line in self.lines if wanted.match(line.text) and within.match(line.block)]

    def has(self, pattern: str, block: str = "") -> bool:
        return bool(self.having(pattern, block))

    def blocks(self, pattern: str) -> dict[str, list[str]]:
        """The lines under each block a pattern matches; two blocks opened by
        the same line are one."""
        wanted = re.compile(pattern, re.IGNORECASE)
        found: dict[str, list[str]] = {line.text: [] for line in self.lines if wanted.match(line.text)}
        for line in self.lines:
            if line.block in found and line.text != line.block:
                found[line.block].append(line.text)
        return found

    def _nested(self, raw: str, block: str) -> bool:
        return raw[:1].isspace()

    def _read(self, text: str) -> Iterator[Line]:
        block, banner_ends = "", None
        for raw in text.split("\n"):
            stripped = raw.strip()
            if banner_ends is not None:
                if banner_ends in raw:
                    banner_ends = None
                continue
            if stripped in ("", "!", "#", "exit", "quit"):
                block = "" if stripped in ("!", "#") else block
                continue
            nested = self._nested(raw, block)
            if not nested:
                block = stripped
            yield Line(stripped, block if nested else "")
            opening = self._BANNER.match(stripped)
            if opening and opening[1] not in opening[2]:
                banner_ends = opening[1]


class ArubaConfig(LineConfig):
    _OPENS = re.compile(r"(?:wlan|aaa|ap|user-role|interface|ip access-list|web-server|vrrp|cli-session|mgmt)\b")

    def _nested(self, raw: str, block: str) -> bool:
        # ArubaOS may show the lines of a block at the margin, up to its "!".
        return raw[:1].isspace() or (block.startswith("wlan ") and not self._OPENS.match(raw.strip()))


class CiscoConfig(LineConfig):
    # IOS shows the end of a banner as the two characters "^C".
    _BANNER = re.compile(r"banner (?:motd|exec|login|incoming|prompt-timeout|slip-ppp) (\^C|.)(.*)")


class AsaConfig(LineConfig):
    _BANNER = re.compile(r"(?!)")  # one command per line of the banner
