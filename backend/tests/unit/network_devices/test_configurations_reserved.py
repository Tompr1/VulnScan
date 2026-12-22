"""Les configurations ne vont qu'aux administrateurs : aucun autre code (IA,
rapports, recherche…) ne lit leur table ni leur contenu."""
import re
from pathlib import Path

APP = Path(__file__).resolve().parents[3] / "app"
AUTORISES = {"db/models.py", "network_devices/configurations.py", "network_devices/checks.py", "api/routes_network_devices.py"}


def test_personne_d_autre_ne_lit_les_configurations():
    motif = re.compile(r"NetworkDeviceConfiguration|network_device_configurations|network_devices(?:\.| import .*)\bconfigurations\b")
    lecteurs = {str(f.relative_to(APP)) for f in APP.rglob("*.py") if motif.search(f.read_text(encoding="utf-8"))}

    assert lecteurs == AUTORISES
