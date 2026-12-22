"""
The connection test and the reading of the version, run by the client's probe.

    1. TCP and SSH handshake: the device shows its host key.
    2. The key is not the approved one (or none is approved yet): stop there.
       Nothing was sent, not even the user name.
    3. Sign in, ONCE: devices lock an account after a few refusals.
    4. Open a shell and read what the device is, with the display commands of
       app.network_devices.drivers.
    5. When the client's administrators asked for it, read its configuration
       and mask its secrets, here: what the device showed goes no further.
"""
from __future__ import annotations

import logging
import socket

import paramiko

from app.network_devices.assignment import DeviceCheckAssignment, DeviceCheckReport, clean_text
from app.network_devices.configuration import MAX_LENGTH, Configuration, NotAConfiguration
from app.network_devices.domain import HostKey, Outcome
from app.network_devices.drivers import read_configuration, read_identity
from app.network_devices.identity import DeviceIdentity
from app.network_devices.shell import DeviceShell
from app.scanner.resources import PASSWORD, ScanCredential
from app.scanner.ssh_client import _load_pkey

logger = logging.getLogger("v0cday.network_devices")

TIMEOUT_SECONDS = 15.0
CONFIGURATION_SECONDS = 240.0  # a large one, page after page
PTY_WIDTH = 1000  # no line folded in the middle of a value
# One RSA host key is offered under several signature algorithms.
_ALGORITHMS_OF = {"ssh-rsa": ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")}


class _Ended(Exception):
    """The test ends here, with this outcome."""

    def __init__(self, outcome: Outcome, detail: str) -> None:
        super().__init__(detail)
        self.outcome = outcome


def run_check(assignment: DeviceCheckAssignment, timeout: float = TIMEOUT_SECONDS) -> DeviceCheckReport:
    """Never raises: whatever happens is the result of the test."""
    seen: dict = {}
    try:
        _check(assignment, timeout, seen)
        outcome, detail = Outcome.CONNECTED, seen.get("unread")
    except _Ended as ended:
        outcome, detail = ended.outcome, str(ended)
    except Exception as exc:  # noqa: BLE001 — people must hear about it
        logger.warning("Test of %s:%d failed: %s", assignment.host, assignment.port, exc)
        outcome, detail = Outcome.ERROR, f"{type(exc).__name__}: {exc}"
    return DeviceCheckReport(assignment.check_id, outcome, clean_text(detail), seen.get("host_key"),
                             seen.get("banner"), seen.get("identity"), seen.get("configuration"),
                             clean_text(seen.get("configuration_problem")))


def _check(assignment: DeviceCheckAssignment, timeout: float, seen: dict) -> None:
    approved = assignment.host_key
    try:
        transport = _handshake(assignment.host, assignment.port, timeout, approved.type if approved else None)
    except paramiko.ssh_exception.IncompatiblePeer:
        if approved is None:
            raise _Ended(Outcome.NOT_SSH, "The device and the probe have no SSH algorithm in common") from None
        # The device no longer has a key of the approved type: see the one it has.
        try:
            transport = _handshake(assignment.host, assignment.port, timeout, None)
        except paramiko.ssh_exception.IncompatiblePeer:
            raise _Ended(Outcome.NOT_SSH, "The device and the probe have no SSH algorithm in common") from None
    try:
        key = transport.get_remote_server_key()
        host_key = HostKey.of(key.get_name(), key.asbytes())
        seen.update(host_key=host_key, banner=clean_text(transport.remote_version, 255))
        if approved is None:
            raise _Ended(Outcome.HOST_KEY_UNKNOWN, "")
        if host_key != approved:
            raise _Ended(Outcome.HOST_KEY_CHANGED, "")
        if assignment.credential is None:
            raise _Ended(Outcome.CREDENTIAL_UNUSABLE, "The platform sent no credential")
        _sign_in(transport, assignment.credential, timeout)
        channel = _open_shell(transport, timeout)
        if assignment.vendor is not None:
            _read(channel, assignment, timeout, seen)
    finally:
        transport.close()


def _handshake(host: str, port: int, timeout: float, key_type: str | None) -> paramiko.Transport:
    """A transport whose key exchange is done, not signed in. ``key_type``
    asks for that key only: a device may have several, and must show the
    approved one."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except socket.gaierror:
        raise _Ended(Outcome.UNREACHABLE, f"The probe cannot resolve the name {host}") from None
    except TimeoutError:
        raise _Ended(Outcome.UNREACHABLE, f"No answer on port {port}") from None
    except ConnectionRefusedError:
        raise _Ended(Outcome.UNREACHABLE, f"Port {port} is closed") from None
    except OSError as exc:
        raise _Ended(Outcome.UNREACHABLE, exc.strerror or str(exc)) from None

    transport = None
    try:
        transport = paramiko.Transport(sock)
        transport.banner_timeout = transport.auth_timeout = timeout
        if key_type is not None:
            options = transport.get_security_options()
            wanted = [a for a in _ALGORITHMS_OF.get(key_type, (key_type,)) if a in options.key_types]
            if wanted:
                options.key_types = wanted
        transport.start_client(timeout=timeout)
        transport.get_remote_server_key()  # start_client gives up silently on a timeout
        return transport
    except BaseException as exc:
        transport.close() if transport is not None else sock.close()
        if isinstance(exc, paramiko.ssh_exception.IncompatiblePeer):
            raise
        if isinstance(exc, (paramiko.SSHException, EOFError, OSError)):
            raise _Ended(Outcome.NOT_SSH, f"Port {port} is open but the SSH exchange failed: {exc}") from None
        raise


def _sign_in(transport: paramiko.Transport, credential: ScanCredential, timeout: float) -> None:
    key = None
    if credential.secret_type.lower() != PASSWORD:
        try:
            key = _load_pkey(credential.secret, credential.passphrase)
        except Exception:  # noqa: BLE001 — the parser's message may quote the key
            raise _Ended(Outcome.CREDENTIAL_UNUSABLE, "The private key or its passphrase cannot be read") from None
    try:
        if key is not None:
            missing = transport.auth_publickey(credential.username, key)
        else:
            # Falls back to keyboard-interactive only when the device does not
            # take passwords: still a single attempt.
            missing = transport.auth_password(credential.username, credential.secret)
    except paramiko.BadAuthenticationType as exc:
        raise _Ended(Outcome.AUTH_FAILED, f"The device only accepts: {', '.join(exc.allowed_types)}") from None
    except paramiko.AuthenticationException:
        raise _Ended(Outcome.AUTH_FAILED, "") from None
    except (paramiko.SSHException, EOFError, OSError) as exc:
        raise _Ended(Outcome.AUTH_FAILED, f"The device closed the connection during the sign-in: {exc}") from None
    if missing or not transport.is_authenticated():
        raise _Ended(Outcome.AUTH_FAILED, "The device asks for a second factor: use an account without one")


def _open_shell(transport: paramiko.Transport, timeout: float) -> paramiko.Channel:
    try:
        channel = transport.open_session(timeout=timeout)
        channel.settimeout(timeout)
        channel.get_pty(width=PTY_WIDTH)
        channel.invoke_shell()
        return channel
    except (paramiko.SSHException, EOFError, OSError) as exc:
        raise _Ended(Outcome.SESSION_REFUSED, str(exc)) from None


def _read(channel: paramiko.Channel, assignment: DeviceCheckAssignment, timeout: float, seen: dict) -> None:
    """What the device is, else why it could not be read: the sign-in worked
    all the same."""
    try:
        shell = DeviceShell(channel, answer_seconds=timeout)
        identity = read_identity(shell, assignment.vendor)
    except (paramiko.SSHException, EOFError, OSError) as exc:
        seen["unread"] = f"Signed in, but the version could not be read: {exc}"
        return
    if identity is None:
        seen["unread"] = "Signed in, but this operating system is not one the platform knows"
        return
    seen["identity"] = identity
    if assignment.read_configuration:
        seen["configuration"], seen["configuration_problem"] = _configuration(shell, identity)


def _configuration(shell: DeviceShell, identity: DeviceIdentity) -> tuple[Configuration | None, str | None]:
    """The masked configuration, else why there is none. All of it or nothing:
    half a configuration would look like removed settings."""
    try:
        shell.allow(CONFIGURATION_SECONDS, MAX_LENGTH)
        return read_configuration(shell, identity.platform), None
    except NotAConfiguration as exc:
        return None, f"Configuration not read: {exc}"
    except (paramiko.SSHException, EOFError, OSError) as exc:
        return None, f"Configuration not read: {exc}"
    except Exception as exc:  # noqa: BLE001 — its message may quote the configuration
        logger.error("Configuration not read: %s", type(exc).__name__)
        return None, "Configuration not read: the probe could not process it"
