"""
Takes the secrets out of a device's configuration: passwords and their hashes,
shared keys, SNMP communities, private keys. Done on the probe, before anything
leaves the client's network, and once more on the platform in case the probe is
an older one. Pure.

When in doubt, it masks: a word lost costs a detail, a secret kept is a leak.
Several nets, one behind the other:

    1. blocks between BEGIN and END (keys, certificates)
    2. what follows a word that announces a secret, as each vendor writes it
    3. "password: x", "Authorization: x" and "https://user:x@" in free text
    4. what looks like a hash or an encoded key, wherever it is

A secret always becomes the same word: encrypted ones change at every display
(FortiOS), which would show as changes that never happened. One exception, for
the diagnosis: an SNMP community left at "public" or "private" says so.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.network_devices.commands import Platform
from app.network_devices.domain import Vendor

MASK = "<masked>"
MASK_DEFAULT = "<masked:default>"
_MASKS = (MASK, MASK_DEFAULT)
_DEFAULT_COMMUNITIES = ("public", "private")

_BLOCK = re.compile(r"-----BEGIN [^-\n]+-----.*?(?:-----END [^-\n]+-----|\Z)", re.DOTALL)
_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|\S+')

# ── Words that announce a secret ────────────────────────────────────────────

_SECRET = re.compile(
    r"passw|pwd|passphrase|(?:^|-)pass(?:-|$)|secret|psk|pre-?share|credential|token|community$|securityname"
    r"|(?:^|-)(?:key|keys|cak|pin|sasl|rsso)\d*(?:-|$)|key\d*$|^history\d", re.IGNORECASE)
# The same words, in settings ABOUT secrets.
_ABOUT = re.compile(
    r"-(?:policy|time|expire|expiry|expiration|warning|renewal|length|lifetime|life|type|format|size|attr|attribute|period"
    r"|retries|interval|change|status|mode|algorithms?|exchange|id|index|usage|sync|complexity)$"
    r"|^password-(?:control|min|max|lock|not|expir)|^wpa\d?-psk|^wpa-tkip-psk$", re.IGNORECASE)
_NOT_SECRET = frozenset({"include-credentials", "encrypt-credentials", "hash-mgmt-password", "public-key", "key-chain"})
# In a route map or a BGP neighbour, a community is no password.
_BGP_COMMUNITY = re.compile(r"(?:set|match|send)-(?:ext|large-?)?community6?")


def _announces(word: str) -> bool:
    return word not in _NOT_SECRET and bool(_SECRET.search(word)) and not _ABOUT.search(word)


# Between the word and the secret: how it is written, whose it is.
_QUALIFIERS = frozenset((
    "ciphertext plaintext cleartext hash hashed md5 sha sha1 sha224 sha256 sha384 sha512 cipher simple enc encrypted hex "
    "read write manager operator port-access authentication accounting").split())
_WITH_NAME = frozenset({"user-name", "ckn"})  # followed by a name, then the secret
# After the secret: the rest of the line that can be shown.
_KEPT_AFTER = frozenset((
    "operator manager unrestricted restricted role usertype read-only guest-mgmt inform trap-level acct-port auth-port "
    "udp-port port timeout vrf mgmt default auth priv aes des md5 sha all critical not-info debug none").split())
_PROTOCOL = re.compile(r"(?:md5|sha|des|3des|aes)[\w-]*", re.IGNORECASE)
_BEFORE_PROTOCOL = frozenset({"auth", "priv", "auth-prot", "priv-prot", "authentication-mode", "privacy-mode"})

# ── Free text, and shapes ───────────────────────────────────────────────────

_IN_TEXT = re.compile(
    r"((?:pass(?:word|wd|phrase)?|pwd|mdp|mot de passe|secret|psk|token|community|authorization|api[-_ ]?key|(?<![\w-])[\w-]{0,64}key)"
    r"(?:\s*[:=]\s*|\s+(?:is|est)\s+))(?!\s|<masked)[^\"\n]+", re.IGNORECASE)
_BEARER = re.compile(r"\b(bearer|basic)\s+(?!<masked)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_URL_USER = re.compile(r"(://)[^/\s@\"<]+(@)")
_CRYPT = re.compile(r"\$\w{1,8}\$[^\s\"]+")
_LONG = re.compile(r"(?<![\w+/=.:-])[A-Za-z0-9+/]{32,}={0,2}(?![\w.:-])")


@dataclass(frozen=True)
class Masked:
    text: str
    count: int


def mask(text: str, platform: Platform) -> Masked:
    """The configuration without its secrets, and how many places it hid.
    Masking a masked text changes nothing."""
    return _Masker(platform).run(text)


class _Masker:
    def __init__(self, platform: Platform) -> None:
        self._platform = platform
        self._count = 0

    def run(self, text: str) -> Masked:
        text = _BLOCK.sub(self._hide, text)
        lines = text.split("\n")
        lines = self._fortinet(lines) if self._platform.vendor is Vendor.FORTINET else self._words(lines)
        return Masked("\n".join(self._free_text(line) for line in lines), self._count)

    def _hide(self, *_: object) -> str:
        self._count += 1
        return MASK

    def _free_text(self, line: str) -> str:
        line = _URL_USER.sub(lambda m: m[1] + self._hide() + m[2], line)
        line = _IN_TEXT.sub(lambda m: m[1] + self._hide(), line)
        line = _BEARER.sub(lambda m: f"{m[1]} {self._hide()}", line)
        line = _CRYPT.sub(self._hide, line)
        return _LONG.sub(lambda m: self._hide() if _looks_encoded(m[0]) else m[0], line)

    # ── Fortinet: "set <name> <value>", in nested "config" blocks ───────────

    def _fortinet(self, lines: list[str]) -> list[str]:
        out: list[str] = []
        path: list[str] = []
        in_value = False  # the secret goes on over several lines, until its quote
        for line in lines:
            if in_value:
                in_value = not _closes(line)
                continue
            word, _, rest = line.strip().partition(" ")
            if word == "config":
                # A block at the margin starts afresh: a text holding "end" or
                # "config" cannot shift what follows for long.
                path = [rest] if line[:1] != " " else [*path, rest]
            elif word == "end":
                path = [] if line[:1] != " " else path[:-1]
            elif word in ("set", "append"):
                found = re.match(r"(\s*\w+\s+)(\S+)(\s+)(.*)$", line)
                if found and self._is_secret_setting(found[2].lower(), found[4], path):
                    value = found[4].strip()
                    in_value = value.startswith('"') and not _closes(value[1:])
                    line = found[1] + found[2] + found[3] + self._value(value, "snmp community" in " ".join(path))
            if " ENC " in line:
                line = line.partition(" ENC ")[0] + " ENC " + self._hide()
            out.append(line)
        return out

    @staticmethod
    def _is_secret_setting(name: str, value: str, path: list[str]) -> bool:
        value = value.strip()
        if value in _MASKS or value in ("enable", "disable"):
            return False
        if value.startswith("ENC "):
            return True
        where = " ".join(path)
        if name == "name" and "snmp community" in where:
            return True
        if name in ("uri", "headers", "http-body") and "automation-action" in where:
            return True  # a webhook's address is its password
        if name == "value" and "http-headers" in where:
            return True
        return _announces(name) and not _BGP_COMMUNITY.fullmatch(name)

    # ── HPE Aruba: "<word> … <secret> …" ────────────────────────────────────

    def _words(self, lines: list[str]) -> list[str]:
        out, awaited = [], False
        for line in lines:
            if awaited and re.match(r'\s+"', line):  # AOS-S writes a hash under its line
                out.append(re.match(r"\s+", line)[0] + self._hide() if line.strip() not in _MASKS else line)
                awaited = False
                continue
            line, awaited = self._line(line)
            out.append(line)
        return out

    def _line(self, line: str) -> tuple[str, bool]:
        words = [(m.start(), m.end(), m[0]) for m in _TOKEN.finditer(line)]
        if not words or re.match(r"\s*password (?:complexity|configuration|composition|minimum-length|non-plaintext-sha256)\b", line):
            return line, False
        hidden, awaited = self._secret_words([w for _, _, w in words])
        if not hidden:
            return line, awaited
        out, at, previous = [], 0, -2
        for i, (start, end, word) in enumerate(words):
            if i not in hidden or word in _MASKS:
                continue
            if previous == i - 1:  # several words hidden in a row: once
                at = end
                previous = i
                continue
            out += [line[at:start], self._value(word, "community" in line or "snmp" in line)]
            at, previous = end, i
        return "".join(out) + line[at:], awaited

    def _secret_words(self, words: list[str]) -> tuple[set[int], bool]:
        """The places of the secrets in the line, and whether one is still to
        come on the next line."""
        lowered = [w.lower() for w in words]
        first, hidden = lowered[0], set(self._by_position(lowered))
        armed = seen = named = awaited = False
        snmp_user = first.startswith("snmp") and any(w in ("user", "usm-user") for w in lowered)
        for i, word in enumerate(lowered):
            quoted, last = word.startswith('"'), i == len(words) - 1
            if not armed:
                armed = not quoted and (
                    _announces(word) or word == "ciphertext"
                    or (self._platform is Platform.COMWARE and word in ("cipher", "simple") and "algorithm" not in lowered)
                    or bool(i and (snmp_user or lowered[i - 1] in _BEFORE_PROTOCOL) and _PROTOCOL.fullmatch(word)))
                seen = False
                awaited = armed and last
            elif named:
                named = False
            elif word in _MASKS:
                seen = True
            elif not seen:
                # The last word is the secret, whatever it looks like.
                if not last and not quoted and (word in _QUALIFIERS or word in _WITH_NAME or _announces(word)):
                    named = word in _WITH_NAME
                    continue
                hidden.add(i)
                seen = True
                awaited = last and not quoted and word in _QUALIFIERS
            elif not quoted and not last and _announces(word):
                seen = False
            elif quoted or word not in _KEPT_AFTER:
                hidden.add(i)
        return hidden, awaited and first != "no"

    def _by_position(self, words: list[str]) -> list[int]:
        """Secrets no word announces."""
        first, count = words[0], len(words)
        if first == "mgmt-user":  # <name> <role> <hash>, or <name> <hash> [<role>]
            roles = {"root", "guest-provisioning", "network-operations", "read-only", "location-api-mgmt", "guest-mgmt", "node"}
            return [i for i in range(2, count) if words[i] not in roles and not words[i].startswith("/")]
        if first == "user" and self._platform is Platform.ARUBA_INSTANT:
            return [i for i in range(2, count) if words[i] not in ("portal", "radius")]
        if first in ("opendns", "facebook", "ap1x-peap-user"):
            return list(range(2, count))
        if first == "mobility-manager" and "user" in words:
            return list(range(words.index("user") + 2, count))
        if first == "authentication" and count == 2:  # of a VRRP group
            return [] if re.fullmatch(r"pre-share|psk|rsa-sig|ecdsa-\d+|dot1x|mac|none|local|captive-portal", words[1]) else [1]
        if words[:2] == ["snmp-server", "host"] and "community" not in words:
            at = words.index("version") + 2 if "version" in words else 3
            while at < count and words[at] in ("trap", "traps", "inform", "informs"):
                at += 1
            return [at] if at < count else []
        if count > 2 and words[-2] == "ipsec":  # peer-ip-address <address> ipsec <key>
            return [count - 1]
        return []

    def _value(self, word: str, community: bool) -> str:
        self._count += 1
        return MASK_DEFAULT if community and word.strip('"').lower() in _DEFAULT_COMMUNITIES else MASK


def _closes(text: str) -> bool:
    """Whether a quote ends the value here."""
    return bool(re.search(r'(?<!\\)(?:\\\\)*"', text))


def _looks_encoded(word: str) -> bool:
    if re.fullmatch(r"[0-9a-fA-F]+", word):
        return not word.isdigit()
    return all(re.search(kind, word) for kind in ("[a-z]", "[A-Z]", "[0-9]"))
