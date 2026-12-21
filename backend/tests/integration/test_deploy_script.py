"""
scripts/deploy.sh va jusqu'au bout avec un .env créé par une ancienne
version, où manquent les réglages ajoutés depuis : le 21/12/2026, l'absence de
CADDY_TLS l'arrêtait sans message, une fois les conteneurs démarrés.

Le vrai script, avec de faux docker, curl et rsync : seul son enchaînement est
vérifié.
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "deploy.sh"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not SCRIPT.exists() or shutil.which("bash") is None, reason="scripts/deploy.sh et bash nécessaires"),
]

ANCIEN_ENV = {"REDIS_PASSWORD": "x", "OSQUERY_GATEWAY_DB_PASSWORD": "x", "PUBLIC_HOST": "192.0.2.10"}
FAUX_DOCKER = '#!/bin/sh\ncase "$*" in *root.crt*) echo "-----BEGIN CERTIFICATE-----";; esac\nexit 0\n'


@pytest.fixture
def deployer(tmp_path):
    faux, source, cible = tmp_path / "bin", tmp_path / "source", tmp_path / "v0cday"
    for dossier in (faux, source, cible / "data"):
        dossier.mkdir(parents=True)
    (cible / ".bootstrapped").touch()
    for commande in ("docker", "curl", "rsync", "openssl", "ip"):
        (faux / commande).write_text(FAUX_DOCKER if commande == "docker" else "#!/bin/sh\nexit 0\n")
        (faux / commande).chmod(0o755)

    def lancer(**reglages):
        (cible / ".env").write_text("".join(f"{cle}={valeur}\n" for cle, valeur in {**ANCIEN_ENV, **reglages}.items()))
        env = {"PATH": f"{faux}:{os.environ['PATH']}", "HOME": str(tmp_path), "DEPLOY_DIR": str(cible),
               "DEPLOY_STACK": "prod", "PUBLIC_HOST": ANCIEN_ENV["PUBLIC_HOST"]}
        fini = subprocess.run(["bash", str(SCRIPT), str(source)], env=env, capture_output=True, text=True, timeout=60)
        return fini, cible

    return lancer


@pytest.mark.parametrize("reglages, ca_exportee", [
    ({}, True), ({"CADDY_TLS": ""}, True), ({"CADDY_TLS": "internal"}, True), ({"CADDY_TLS": "admin@example.org"}, False),
])
def test_le_deploiement_va_au_bout_meme_quand_un_reglage_recent_manque(deployer, reglages, ca_exportee):
    fini, cible = deployer(**reglages)

    assert fini.returncode == 0, fini.stdout + fini.stderr
    assert (cible / "data/osquery/server-ca.pem").exists() is ca_exportee
    assert (cible / ".deployed-commit").exists() and (cible / "data/platform-build").exists()
