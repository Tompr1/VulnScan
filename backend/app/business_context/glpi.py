"""
Read-only client of the GLPI REST API (``apirest.php``, GLPI 9.5 to 11).

- Authentication: a user's API token (``user_token``), plus the App-Token
  of the API client when GLPI asks for one; one session per sync, killed at
  the end. An MSP's GLPI holding several clients is narrowed to the
  client's entity (and its sub-entities).
- What is read: the search engine of GLPI (``/search/<itemtype>``) with
  the columns a person chose, by their label as GLPI shows it ("Name",
  "Networking - IP", a custom field of the Fields plugin…), page by page.
- Errors become messages that say what to fix (token, App-Token, the API
  client's IP range, the URL), shown to the user. Nothing GLPI answers is
  echoed back except its own error codes.
- The platform never calls its own loopback or link-local addresses (cloud
  metadata) for a client: the URL is a client's setting.

The HTTP layer is an injected ``httpx.Client``: tests plug a MockTransport.
"""
from __future__ import annotations

import html
import ipaddress
import re
import socket
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

ITEMTYPES: dict[str, str] = {
    "Computer": "Computers",
    "NetworkEquipment": "Network devices",
    "Printer": "Printers",
    "Phone": "Phones",
}
DEFAULT_ITEMTYPES = ("Computer", "NetworkEquipment")
PAGE_SIZE = 500
GLPI_ITEM_COLUMN = "GLPI item"
TIMEOUT_SECONDS = 30
_LONG_SEPARATOR, _SHORT_SEPARATOR = "$$##$$", "$#$"  # how GLPI's search joins several values


class GlpiError(RuntimeError):
    """GLPI could not be read; the message says what to fix."""


@dataclass(frozen=True)
class GlpiSettings:
    url: str
    user_token: str = field(repr=False)
    app_token: str | None = field(default=None, repr=False)
    entity_id: int | None = None
    itemtypes: tuple[str, ...] = DEFAULT_ITEMTYPES


@dataclass(frozen=True)
class Column:
    """A column of GLPI's search: its option id and the label people see."""

    id: int
    label: str


# ── The URL ──────────────────────────────────────────────────────────────────

def api_url(url: str) -> str:
    """The address of ``apirest.php`` from what a person typed: the GLPI
    home page, its API URL, with or without a trailing slash."""
    text = (url or "").strip()
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise GlpiError("Give the address of GLPI, such as https://glpi.example.com.")
    path = parts.path.rstrip("/")
    if "apirest.php" in path:
        path = path[: path.index("apirest.php") + len("apirest.php")]
    else:
        path = f"{path}/apirest.php"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def check_host(
    url: str, resolve: Callable[..., Iterable[Any]] = socket.getaddrinfo,
) -> None:
    """Refuse an address of the platform itself (loopback, link-local such
    as cloud metadata, unspecified, multicast). The client's private
    networks are allowed: an MSP's GLPI often lives there."""
    host = urlsplit(url).hostname or ""
    try:
        infos = resolve(host, None)
    except (OSError, UnicodeError):
        raise GlpiError(f"The name {host} does not resolve: check the address of GLPI.") from None
    for info in infos:
        try:
            address = ipaddress.ip_address(str(info[4][0]))
        except (ValueError, IndexError, TypeError):
            continue
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped  # older Pythons do not look inside "::ffff:127.0.0.1"
        if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
            raise GlpiError(f"{host} points to {address}, an address v0cday does not call for a client.")


# ── The client ───────────────────────────────────────────────────────────────

class GlpiClient:
    """Use as a context manager: the session opens and closes with it."""

    def __init__(
        self, settings: GlpiSettings, http: httpx.Client | None = None,
        resolve: Callable[..., Iterable[Any]] = socket.getaddrinfo,
    ) -> None:
        self._settings = settings
        self._base = api_url(settings.url)
        self._http = http or httpx.Client(timeout=TIMEOUT_SECONDS, follow_redirects=False)
        self._resolve = resolve
        self._session: str | None = None

    def __enter__(self) -> GlpiClient:
        check_host(self._base, self._resolve)
        headers = {"Authorization": f"user_token {self._settings.user_token}"}
        body = self._call("GET", "initSession", headers=headers)
        token = body.get("session_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise GlpiError("GLPI opened no session: is this the address of GLPI's API?")
        self._session = token
        if self._settings.entity_id is not None:
            self._call("POST", "changeActiveEntities",
                       json={"entities_id": self._settings.entity_id, "is_recursive": True})
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._session is not None:
            try:
                self._call("GET", "killSession")
            except GlpiError:
                pass  # the session expires by itself
            self._session = None

    def columns(self, itemtype: str) -> list[Column]:
        """The columns of an item type's search, labelled as in GLPI's
        exports: "Name" for the item's own fields, "Networking - IP" for
        those of a linked group."""
        options = self._call("GET", f"listSearchOptions/{itemtype}")
        if not isinstance(options, dict):
            raise GlpiError(f"GLPI gave no search columns for {itemtype}.")
        return label_columns(options)

    def rows(
        self, itemtype: str, column_ids: Sequence[int], limit: int | None = None,
    ) -> tuple[list[dict[int, str]], int]:
        """The items of a type with these columns (all of them, or the first
        ``limit``), and how many GLPI has."""
        found: list[dict[int, str]] = []
        start, total = 0, None
        page = PAGE_SIZE if limit is None else min(PAGE_SIZE, limit)
        params: list[tuple[str, str | int]] = [(f"forcedisplay[{i}]", c) for i, c in enumerate(dict.fromkeys(column_ids))]
        while total is None or start < total:
            body = self._call("GET", f"search/{itemtype}", params=[*params, ("range", f"{start}-{start + page - 1}")],
                              empty_range_ok=True)
            if body is None:
                break
            data = body.get("data") if isinstance(body, dict) else None
            total = _int(body.get("totalcount")) if isinstance(body, dict) else 0
            if not isinstance(data, list) or not data:
                break
            for raw in data:
                if isinstance(raw, dict):
                    found.append({int(k): cell(v) for k, v in raw.items() if str(k).isdigit()})
            start += len(data)
            if limit is not None and len(found) >= limit:
                return found[:limit], total
        return found, total or 0

    # ── HTTP ──

    def _call(self, method: str, path: str, *, headers: dict[str, str] | None = None, empty_range_ok: bool = False,
              **kwargs: Any) -> Any:
        sent = {"Content-Type": "application/json", **(headers or {})}
        if self._settings.app_token:
            sent["App-Token"] = self._settings.app_token
        if self._session:
            sent["Session-Token"] = self._session
        host = urlsplit(self._base).hostname
        try:
            response = self._http.request(method, f"{self._base}/{path}", headers=sent, **kwargs)
        except httpx.TimeoutException:
            raise GlpiError(f"GLPI at {host} did not answer in {TIMEOUT_SECONDS} seconds.") from None
        except httpx.HTTPError as exc:
            raise GlpiError(f"Cannot reach GLPI at {host}: {type(exc).__name__}.") from None
        if response.status_code < 300:
            if not response.content:
                return {}
            try:
                return response.json()
            except ValueError:
                raise GlpiError("GLPI's answer is not JSON: is this the address of GLPI's API?") from None
        code, message = _glpi_error(response)
        if empty_range_ok and code == "ERROR_RANGE_EXCEED_TOTAL":
            return None
        raise GlpiError(_explain(response.status_code, code, message, path))


def label_columns(options: dict[str, Any]) -> list[Column]:
    """Search options → columns. Groups are announced by a string value;
    the first group holds the item's own fields."""
    columns: list[Column] = []
    group, first_group = None, None
    seen: set[str] = set()
    for key, value in options.items():
        if isinstance(value, str):
            group = value.strip()
            first_group = group if first_group is None else first_group
            continue
        if not str(key).isdigit() or not isinstance(value, dict) or value.get("nodisplay"):
            continue
        name = html.unescape(str(value.get("name") or "")).strip()
        if not name:
            continue
        label = name if not group or group == first_group else f"{group} - {name}"
        if label in seen:
            label = f"{label} ({key})"
        seen.add(label)
        columns.append(Column(int(key), label))
    return columns


def cell(value: Any) -> str:
    """A value of GLPI's search as text: several values one per line, ids
    GLPI appends ("name$#$12") and HTML removed."""
    if value is None:
        return ""
    if isinstance(value, list):
        return "\n".join(part for part in (cell(v) for v in value) if part)
    text = str(value)
    parts = [part.split(_SHORT_SEPARATOR, 1)[0] for part in text.split(_LONG_SEPARATOR)]
    cleaned = [html.unescape(re.sub(r"<[^>]*>", " ", part)).strip() for part in parts]
    return "\n".join(part for part in cleaned if part)


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _glpi_error(response: httpx.Response) -> tuple[str | None, str]:
    """GLPI's errors are ["ERROR_CODE", "message"]; anything else is not
    GLPI's, and is not repeated."""
    try:
        body = response.json()
    except ValueError:
        return None, ""
    if isinstance(body, list) and body and isinstance(body[0], str) and body[0].startswith("ERROR"):
        message = body[1] if len(body) > 1 and isinstance(body[1], str) else ""
        return body[0][:80], re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]*>", " ", message))).strip()[:200]
    return None, ""


_EXPLAINED = {
    "ERROR_GLPI_LOGIN_USER_TOKEN": "GLPI refused the user token: copy it again from the user's preferences "
                                   "(Remote access keys > API token).",
    "ERROR_LOGIN_PARAMETERS_MISSING": "GLPI did not receive the user token.",
    "ERROR_WRONG_APP_TOKEN_PARAMETER": "GLPI refused the App-Token: see Setup > General > API > API clients.",
    "ERROR_APP_TOKEN_PARAMETERS_MISSING": "GLPI asks for an App-Token: see Setup > General > API > API clients.",
    "ERROR_NOT_ALLOWED_IP": "GLPI refuses calls from v0cday's address: widen the IP range of the API client "
                            "(Setup > General > API).",
    "ERROR_SESSION_TOKEN_INVALID": "GLPI closed the session during the sync: try again.",
}


def _explain(status: int, code: str | None, message: str, path: str) -> str:
    if code in _EXPLAINED:
        return _EXPLAINED[code]
    if code and "changeActiveEntities" in path:
        return "GLPI refused the entity: check its ID and that the token's user can see it."
    if code in ("ERROR_ITEM_NOT_FOUND", "ERROR_RESOURCE_NOT_FOUND_NOR_COMMONDBTM"):
        return f"GLPI does not know {path.rsplit('/', 1)[-1]}."
    if code == "ERROR_RIGHT_MISSING":
        return f"The token's user cannot read {path.rsplit('/', 1)[-1]} in GLPI: give its profile read rights."
    if code:
        return f"GLPI answered {code}{': ' + message if message else ''}."
    if status == 404:
        return "No GLPI API at this address: check it, and that the REST API is enabled (Setup > General > API)."
    if status in (401, 403):
        return f"GLPI refused access (HTTP {status}): check the tokens and that the REST API is enabled."
    if status in (301, 302, 307, 308):
        return "GLPI redirects the API: give its final address (https?)."
    return f"GLPI answered HTTP {status}."
