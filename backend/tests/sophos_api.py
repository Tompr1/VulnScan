"""Un faux pare-feu Sophos : l'API XML en HTTPS, certificat auto-signé. Il note
tout ce qu'il reçoit. Réponses à la forme de la documentation de Sophos."""
import ssl
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from xml.etree import ElementTree

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.network_devices.domain import TLS_CERTIFICATE, HostKey


class Certificat:
    def __init__(self, dossier, nom="Appliance"):
        cle = ec.generate_private_key(ec.SECP256R1())
        sujet = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
        maintenant = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(sujet).issuer_name(sujet).public_key(cle.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(maintenant - timedelta(days=1))
                .not_valid_after(maintenant + timedelta(days=30)).sign(cle, hashes.SHA256()))
        self.chemin = dossier / f"{nom}.pem"
        self.chemin.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + cle.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.empreinte = HostKey.of(TLS_CERTIFICATE, cert.public_bytes(serialization.Encoding.DER))


class SophosApi:
    """``reglages``: entité -> son XML ("" : aucun). ``brut``: répond toujours
    ceci. ``change_apres``: présente ``autre`` après n connexions."""

    def __init__(self, certificat, reglages=None, mot_de_passe="bon-mdp", version="2200.1", brut=None, http=200,
                 autre=None, change_apres=None):
        self.recues: list[dict] = []
        self.connexions = 0
        api = self

        class Reponse(BaseHTTPRequestHandler):
            def do_POST(self):
                corps = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                requete = ElementTree.fromstring(corps["reqxml"][0])
                entite = requete.find("Get")[0].tag
                recue = {"chemin": self.path, "actions": [e.tag for e in requete], "entite": entite,
                         "utilisateur": requete.findtext("Login/Username"), "secret": requete.findtext("Login/Password")}
                api.recues.append(recue)
                if brut is not None:
                    texte = brut
                elif recue["secret"] != mot_de_passe:
                    texte = f'<Response APIVersion="{version}"><Login><status>Authentication Failure</status></Login></Response>'
                else:
                    contenu = (reglages or {}).get(entite, "") or f"<{entite}><Status>No. of records Zero.</Status></{entite}>"
                    texte = (f'<?xml version="1.0" encoding="UTF-8"?><Response APIVersion="{version}" IPS_CAT_VER="1"><Login>'
                             f"<status>Authentication Successful</status></Login>{contenu}</Response>")
                octets = texte.encode()
                self.send_response(http)
                self.send_header("Content-Length", str(len(octets)))
                self.end_headers()
                self.wfile.write(octets)

            def log_message(self, *args):
                pass

        def contexte(c):
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(c.chemin)
            return tls

        normal, second = contexte(certificat), contexte(autre) if autre else None

        class Serveur(ThreadingHTTPServer):
            daemon_threads = True

            def finish_request(self, request, client_address):
                api.connexions += 1
                tls = second if second and api.connexions > change_apres else normal
                try:
                    with tls.wrap_socket(request, server_side=True) as chiffre:
                        super().finish_request(chiffre, client_address)
                except OSError:
                    pass

        self._serveur = Serveur(("127.0.0.1", 0), Reponse)
        self.port = self._serveur.server_port
        threading.Thread(target=self._serveur.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._serveur.shutdown()
        self._serveur.server_close()
