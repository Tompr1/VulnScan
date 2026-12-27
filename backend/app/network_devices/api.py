"""
The connection test and the reading of a Sophos Firewall through its XML API
(HTTPS, port of the web administration). Same promises as over SSH
(app.network_devices.ssh):

    1. TLS handshake: the firewall shows its certificate, usually self-signed.
    2. It is not the approved one: stop there, nothing was sent.
    3. Sign in once. The API has no session: every request carries the
       password, so the certificate is checked again on every connection.
    4. Ask for settings of a closed list, one kind at a time. A request here
       only ever holds <Get>: nothing can be changed.

The API gives the release line, not the maintenance release: "2200.1" is any
22.0. Such a version is written "22.0.x" (app.network_devices.versions).
"""
from __future__ import annotations

import http.client
import re
import ssl
import time
from collections.abc import Iterator
from urllib.parse import urlencode
from xml.etree import ElementTree
from xml.sax.saxutils import escape

from app.network_devices.assignment import DeviceCheckAssignment
from app.network_devices.commands import Platform
from app.network_devices.configuration import MAX_LENGTH, Configuration, NotAConfiguration
from app.network_devices.connection import Ended, open_socket
from app.network_devices.domain import TLS_CERTIFICATE, HostKey, Outcome
from app.network_devices.identity import DeviceIdentity
from app.scanner.resources import PASSWORD, ScanCredential

PATH = "/webconsole/APIController"
SETTINGS = "AdminSettings"
# What the rules read (app.network_devices.hardening.sophos). Left out: the
# accounts, which are people, and the objects, thousands of addresses.
ENTITIES = (
    SETTINGS, "AdminAuthentication", "OTPSettings", "Hotfix", "PatternDownload", "BackupRestore", "Time", "Zone",
    "LocalServiceACL", "SNMPAgentConfiguration", "SNMPCommunity", "SNMPv3User", "SyslogServers", "SpoofPrevention",
    "DoSSettings", "VPNProfile", "VPNIPSecConnection", "FirewallRule",
)
READING_SECONDS = 240.0

_SIGN_IN_REFUSED = "535"
_NO_RIGHT = "599"
_CLOSED = {
    "532": "The API is turned off on the firewall: turn it on in its API settings",
    "534": "The firewall does not allow the API from the probe's address: add it in its API settings",
}
_VOLATILE = frozenset({"SetDateTime", "SyncNow"})


def check(assignment: DeviceCheckAssignment, timeout: float, seen: dict) -> None:
    """Fills ``seen`` as it goes; raises Ended."""
    firewall = _Firewall(assignment, timeout, seen)
    firewall.look()
    if assignment.host_key is None:
        raise Ended(Outcome.HOST_KEY_UNKNOWN, "")
    if assignment.credential is None:
        raise Ended(Outcome.CREDENTIAL_UNUSABLE, "The platform sent no credential")
    if assignment.credential.secret_type.lower() != PASSWORD:
        raise Ended(Outcome.CREDENTIAL_UNUSABLE, "The API takes a password, not a private key")

    first = firewall.get(SETTINGS)  # a refused password ends here: it is never sent twice
    seen["identity"] = _identity(first)
    if seen["identity"] is None:
        seen["unread"] = "Signed in, but the firewall did not say which version it runs"
        return
    if assignment.read_configuration:
        try:
            seen["configuration"] = _configuration(firewall, first)
        except (NotAConfiguration, Ended) as exc:
            if getattr(exc, "outcome", None) is Outcome.HOST_KEY_CHANGED:
                raise
            seen["configuration_problem"] = f"Configuration not read: {exc}"


class _Firewall:
    def __init__(self, assignment: DeviceCheckAssignment, timeout: float, seen: dict) -> None:
        self._a, self._timeout, self._seen = assignment, timeout, seen
        # Self-signed as a rule: people approve its fingerprint instead.
        self._tls = ssl.create_default_context()
        self._tls.check_hostname, self._tls.verify_mode = False, ssl.CERT_NONE

    def look(self) -> None:
        self._connect().close()

    def _connect(self) -> ssl.SSLSocket:
        """A connection to the approved firewall (or to an unknown one, when
        none is approved yet: nothing may be sent to it)."""
        raw = open_socket(self._a.host, self._a.port, self._timeout)
        try:
            sock = self._tls.wrap_socket(raw)
        except (OSError, ValueError) as exc:  # ssl.SSLError is an OSError
            raw.close()
            raise Ended(Outcome.NOT_SSH, f"Port {self._a.port} is open but the HTTPS exchange failed: {exc}") from None
        key = HostKey.of(TLS_CERTIFICATE, sock.getpeercert(binary_form=True))
        self._seen["host_key"] = key
        if self._a.host_key is not None and key != self._a.host_key:
            sock.close()
            raise Ended(Outcome.HOST_KEY_CHANGED, "")
        return sock

    def get(self, entity: str) -> ElementTree.Element:
        if entity not in ENTITIES:
            raise ValueError(f"'{entity}' is not in the closed list of settings")
        connection = http.client.HTTPConnection(self._a.host, self._a.port, timeout=self._timeout)
        connection.sock = self._connect()
        try:
            connection.request("POST", PATH, urlencode({"reqxml": _request(self._a.credential, entity)}), {
                "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/xml", "Connection": "close"})
            answer = connection.getresponse()
            body = answer.read(MAX_LENGTH + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise Ended(Outcome.ERROR, f"The firewall did not answer the request: {type(exc).__name__}") from None
        finally:
            connection.close()
        if answer.status == 403:
            raise Ended(Outcome.SESSION_REFUSED, _CLOSED["534"])
        if answer.status != 200:
            raise Ended(Outcome.NOT_SSH, f"No Sophos Firewall API on this port (HTTP {answer.status})")
        return _response(body)


def _request(credential: ScanCredential, entity: str) -> str:
    return (f"<Request><Login><Username>{escape(credential.username)}</Username><Password>{escape(credential.secret)}"
            f"</Password></Login><Get><{entity}></{entity}></Get></Request>")


def _response(body: bytes) -> ElementTree.Element:
    if len(body) > MAX_LENGTH:
        raise Ended(Outcome.ERROR, "The firewall's answer is too long")
    try:
        # A document type can hold entities that grow without end; the API sends none.
        if b"<!DOCTYPE" in body or b"<!ENTITY" in body:
            raise ElementTree.ParseError
        root = ElementTree.fromstring(body)
    except (ElementTree.ParseError, ValueError, LookupError):
        root = None
    if root is None or root.tag != "Response":
        raise Ended(Outcome.NOT_SSH, "What answers on this port is not the Sophos Firewall API")
    code = _code(root)
    if code in _CLOSED:
        raise Ended(Outcome.SESSION_REFUSED, _CLOSED[code])
    login = (root.findtext("Login/status") or "").lower()
    if code == _SIGN_IN_REFUSED or "success" not in login:
        raise Ended(Outcome.AUTH_FAILED, "")
    return root


def _code(element: ElementTree.Element) -> str | None:
    """The code of its status, when it is one of the API's: rules have a
    <Status> too, on or off."""
    status = element.find("Status")
    return status.get("code") if status is not None else None


def _identity(root: ElementTree.Element) -> DeviceIdentity | None:
    # 1905.1 is 19.5, 2200.1 is 22.0.
    found = re.fullmatch(r"(\d{2})(\d{2})(?:\.\d+)?", root.get("APIVersion", ""))
    if found is None:
        return None
    name = (root.findtext(f"{SETTINGS}/HostnameSettings/HostName") or "").strip()[:255]
    return DeviceIdentity(Platform.SOPHOS_SFOS, f"{int(found[1])}.{int(found[2])}.x", hostname=name or None)


def _configuration(firewall: _Firewall, first: ElementTree.Element) -> Configuration:
    """Every setting of the list the account may see, as lines:

        Zone
          Name: WAN
          Type: WAN

    and one for each that it may not: absent, it would look empty."""
    until = time.monotonic() + READING_SECONDS
    lines, missing, length = [], [], 0
    for entity in ENTITIES:
        if time.monotonic() > until:
            raise NotAConfiguration("the firewall answers too slowly")
        root = first if entity == SETTINGS else firewall.get(entity)
        records = root.findall(entity)
        codes = {_code(record) for record in records} | {_code(root)}
        if codes - {None, "200"}:
            missing.append(f"# Not read: {entity} ({'no right' if _NO_RIGHT in codes else 'refused by the firewall'})")
        for record in records:
            # A lone status is a message: "No. of records Zero."
            if [child.tag for child in record] != ["Status"]:
                lines += _lines(record, 0)
        length = sum(map(len, lines))
        if length > MAX_LENGTH:
            raise NotAConfiguration("it is too long")
    if missing and not any(line == SETTINGS for line in lines):
        raise NotAConfiguration("the account's profile gives no right to see the settings (Profiles > Device access: read-only)")
    return Configuration.of("\n".join(lines + missing), Platform.SOPHOS_SFOS)


def _lines(element: ElementTree.Element, depth: int) -> Iterator[str]:
    if element.tag in _VOLATILE:
        return
    if len(element):
        yield "  " * depth + element.tag
        for child in element:
            yield from _lines(child, depth + 1)
    elif text := " ".join((element.text or "").split()):
        yield f"{'  ' * depth}{element.tag}: {text}"
