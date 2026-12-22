"""Un vrai serveur SSH local, pour les tests : il note ce qu'on lui envoie."""
import socket
import threading

import paramiko


class SshServer:
    """``interactive``: refuse la méthode « password », comme certains
    équipements, et pose la question lui-même. ``shell``: accepte d'ouvrir une
    session. ``second_factor``: demande encore quelque chose après."""

    def __init__(self, keys, password="bon-mdp", public_key=None, interactive=False, shell=True, second_factor=False):
        self.keys, self.password, self.public_key = list(keys), password, public_key
        self.interactive, self.shell, self.second_factor = interactive, shell, second_factor
        self.attempts: list[tuple[str, str]] = []  # (utilisateur, secret reçu)
        self.commands: list[bytes] = []
        self.shells = 0
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.port = self._socket.getsockname()[1]
        self._transports = []
        threading.Thread(target=self._serve, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._socket.close()
        for transport in self._transports:
            transport.close()

    def _serve(self):
        while True:
            try:
                conn, _ = self._socket.accept()
            except OSError:
                return
            transport = paramiko.Transport(conn)
            self._transports.append(transport)
            for key in self.keys:
                transport.add_server_key(key)
            try:
                transport.start_server(server=_Session(self))
            except (paramiko.SSHException, EOFError, OSError):
                pass


class _Session(paramiko.ServerInterface):
    def __init__(self, server):
        self._s = server

    def get_allowed_auths(self, username):
        return "keyboard-interactive" if self._s.interactive else "password,publickey"

    def _verdict(self, ok):
        if not ok:
            return paramiko.AUTH_FAILED
        return paramiko.AUTH_PARTIALLY_SUCCESSFUL if self._s.second_factor else paramiko.AUTH_SUCCESSFUL

    def check_auth_password(self, username, password):
        if self._s.interactive:
            return paramiko.AUTH_FAILED
        self._s.attempts.append((username, password))
        return self._verdict(password == self._s.password)

    def check_auth_publickey(self, username, key):
        self._s.attempts.append((username, "clé"))
        return self._verdict(self._s.public_key is not None and key.asbytes() == self._s.public_key.asbytes())

    def check_auth_interactive(self, username, submethods):
        return paramiko.InteractiveQuery("", "", ("Password: ", False))

    def check_auth_interactive_response(self, responses):
        self._s.attempts.append(("interactif", responses[0]))
        return self._verdict(responses[0] == self._s.password)

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self._s.shells += 1
        return self._s.shell

    def check_channel_exec_request(self, channel, command):
        self._s.commands.append(command)
        return True
