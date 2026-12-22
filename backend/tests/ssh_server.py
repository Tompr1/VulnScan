"""Un vrai serveur SSH local, pour les tests : il note ce qu'on lui envoie."""
import socket
import threading

import paramiko


class SshServer:
    """``interactive``: refuse la méthode « password », comme certains
    équipements, et pose la question lui-même. ``shell``: accepte d'ouvrir une
    session. ``second_factor``: demande encore quelque chose après.
    ``console``: ce que l'équipement affiche (voir :class:`Console`)."""

    def __init__(self, keys, password="bon-mdp", public_key=None, interactive=False, shell=True, second_factor=False,
                 console=None):
        self.keys, self.password, self.public_key = list(keys), password, public_key
        self.interactive, self.shell, self.second_factor = interactive, shell, second_factor
        self.attempts: list[tuple[str, str]] = []  # (utilisateur, secret reçu)
        self.console = console or Console()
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


class Console:
    """Une session interactive scénarisée. ``accueil``: affiché à l'ouverture
    (invite comprise). ``dialogue``: ce qui suit chaque saisie, dans l'ordre
    où elles arrivent si une saisie est listée plusieurs fois. ``invite``:
    ce qui revient après une saisie inconnue ; None pour rester muet."""

    def __init__(self, accueil=None, dialogue=(), invite="fw # "):
        self.accueil = invite if accueil is None else accueil
        self.dialogue = [list(e) for e in (dialogue.items() if isinstance(dialogue, dict) else dialogue)]
        self.invite = invite
        self.saisies: list[str] = []

    def serve(self, channel):
        try:
            channel.sendall((self.accueil or "").encode())
            attendu = ""
            while data := channel.recv(1024):
                attendu += data.decode()
                while (saisie := self._prochaine(attendu)) is not None:
                    attendu = attendu[len(saisie):]
                    self.saisies.append(saisie)
                    self._repondre(channel, saisie)
        except (OSError, EOFError, paramiko.SSHException):
            pass

    @staticmethod
    def _prochaine(texte):
        if texte[:1] in (" ", "a"):  # une touche, sans Entrée
            return texte[0]
        return texte[:texte.index("\n") + 1] if "\n" in texte else None

    def _repondre(self, channel, saisie):
        for i, (attendue, reponse) in enumerate(self.dialogue):
            if attendue == saisie:
                if any(a == saisie for a, _ in self.dialogue[i + 1:]):
                    del self.dialogue[i]
                # En morceaux : les équipements ne répondent pas d'un bloc.
                octets = reponse.encode()
                for debut in range(0, len(octets), 700):
                    channel.sendall(octets[debut:debut + 700])
                return
        if self.invite is not None:
            channel.sendall(f"{saisie.strip()}\r\n{self.invite}".encode())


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
        if self._s.shell:
            threading.Thread(target=self._s.console.serve, args=(channel,), daemon=True).start()
        return self._s.shell

    def check_channel_exec_request(self, channel, command):
        self._s.commands.append(command)
        return True
