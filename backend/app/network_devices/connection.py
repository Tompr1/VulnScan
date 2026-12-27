"""What the two ways to a device share (app.network_devices.ssh and .api)."""
from __future__ import annotations

import socket

from app.network_devices.domain import Outcome


class Ended(Exception):
    """The test ends here, with this outcome."""

    def __init__(self, outcome: Outcome, detail: str) -> None:
        super().__init__(detail)
        self.outcome = outcome


def open_socket(host: str, port: int, timeout: float) -> socket.socket:
    try:
        return socket.create_connection((host, port), timeout=timeout)
    except socket.gaierror:
        raise Ended(Outcome.UNREACHABLE, f"The probe cannot resolve the name {host}") from None
    except TimeoutError:
        raise Ended(Outcome.UNREACHABLE, f"No answer on port {port}") from None
    except ConnectionRefusedError:
        raise Ended(Outcome.UNREACHABLE, f"Port {port} is closed") from None
    except OSError as exc:
        raise Ended(Outcome.UNREACHABLE, exc.strerror or str(exc)) from None
