"""
Mises à jour automatiques d'osquery, côté plateforme : osquery remonte l'état
du programme installé à côté de lui, la passerelle lui dit quoi installer et
lui donne le paquet, et chaque client choisit s'il les veut.
"""
import json
import stat
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.db import models
from app.osquery import packages
from app.osquery.gateway_app import create_app
from app.osquery.limits import SlidingWindow
from app.osquery.packages import Asset, PackageUnavailable
from app.osquery.updater import PackageShare, UpdateDelivery
from tests.fakes import FakeClock
from tests.integration.test_osquery_admin_api import Plateforme, activer, secret
from tests.integration.test_osquery_collection import instantane

pytestmark = pytest.mark.integration

NOUVELLE, ANCIENNE = packages.VERSIONS[0], packages.VERSIONS[-1]
CLE, AUTRE_CLE = "ab" * 32, "cd" * 32
PAQUET = b"paquet officiel"
DEB = "linux-deb-x64"


@pytest.fixture
def plateforme(session_factory, session_de, workspace, monkeypatch, tmp_path):
    from app.core.config import settings
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://192.168.2.11")
    monkeypatch.setitem(packages.RELEASES[NOUVELLE], DEB, Asset("osquery.deb", "e" * 64, len(PAQUET)))
    p = Plateforme(session_factory, session_de)
    horloge = FakeClock()
    p.dossier = tmp_path / "updates"
    p.agent = TestClient(create_app(p.passerelle, SlidingWindow(1000, 60, horloge.monotonic),
                                    updates=UpdateDelivery(session_factory, p.dossier)), base_url="https://testserver")
    return p


@pytest.fixture
def admin(plateforme):
    return plateforme.api("admin")


def deposer_paquet(plateforme, contenu=PAQUET):
    (plateforme.dossier / NOUVELLE).mkdir(parents=True, exist_ok=True)
    (plateforme.dossier / NOUVELLE / "osquery.deb").write_bytes(contenu)


class Poste:
    """Un appareil inscrit, son osquery et son programme de mise à jour."""

    def __init__(self, plateforme, admin, cle=CLE, hote="4c4c4544-0042-3510-8051-b4c04f4a4d32", **reglages):
        self.agent, self.cle = plateforme.agent, cle
        self.reglages = activer(admin, **reglages)
        self.noeud = plateforme.inscrire(self.reglages, secret(admin), hote).json()["node_key"]

    def remonter(self, *noms, quand=None):
        quand = quand or datetime.now(timezone.utc).replace(microsecond=0)
        lignes = [{"filename": n, "mtime": str(int(quand.timestamp()))} for n in noms]
        return self.agent.post(f"/agent/{self.reglages['public_id']}/v1/log",
                               json={"node_key": self.noeud, "log_type": "result", "data": [instantane("v0_updater_linux", lignes)]})

    def pret(self):
        self.remonter(f"key_{self.cle}", f"check_ok_{ANCIENNE}_{DEB}")
        return self

    def demander(self, chemin="", adresse=None, **champs):
        corps = {"key": self.cle, "platform": DEB, "installed": ANCIENNE, **champs}
        return self.agent.post(f"/agent/{adresse or self.reglages['public_id']}/v1/update{chemin}", json=corps)


def rien(reponse):
    return reponse.status_code == 200 and reponse.text == "action=none\n"


# ── Ce que la passerelle répond ──────────────────────────────────────────────

def test_un_agent_en_retard_recoit_la_version_choisie_et_son_paquet(plateforme, admin):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin, auto_update=True).pret()

    reponse, paquet = poste.demander(), poste.demander("/package", version=NOUVELLE)

    assert reponse.text == f"action=update\nversion={NOUVELLE}\nsha256={'e' * 64}\nsize={len(PAQUET)}\n"
    assert paquet.status_code == 200 and paquet.content == PAQUET


def test_par_defaut_un_client_met_a_jour_a_la_main(plateforme, admin):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin).pret()

    assert poste.reglages["auto_update"] is False
    assert rien(poste.demander()) and poste.demander("/package", version=NOUVELLE).status_code == 409


@pytest.mark.parametrize("champs", [
    {"installed": NOUVELLE}, {"installed": "99.0.0"}, {"installed": "unknown"}, {"installed": None},
    {"platform": "amiga"}, {"platform": None}, {"platform": "macos"},  # macos : paquet absent du dossier
    {"key": AUTRE_CLE}, {"key": None}, {"key": ""}, {"key": CLE.upper()}, {"key": 5},
])
def test_rien_n_est_propose_hors_du_cas_prevu(plateforme, admin, champs):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin, auto_update=True).pret()
    assert not rien(poste.demander())

    assert rien(poste.demander(**champs))
    assert poste.demander("/package", version=NOUVELLE, **champs).status_code == 409


@pytest.mark.parametrize("contenu", [None, PAQUET[:-1]])
def test_un_paquet_absent_ou_incomplet_n_est_pas_propose(plateforme, admin, contenu):
    if contenu is not None:
        deposer_paquet(plateforme, contenu)
    poste = Poste(plateforme, admin, auto_update=True).pret()

    assert rien(poste.demander())


@pytest.mark.parametrize("version", [ANCIENNE, "../../secret", None])
def test_seul_le_paquet_propose_se_telecharge(plateforme, admin, version):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin, auto_update=True).pret()
    assert not rien(poste.demander())

    assert poste.demander("/package", version=version).status_code == 409


def test_un_client_reste_a_la_version_qu_il_a_choisie(plateforme, admin):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin, auto_update=True, osquery_version=ANCIENNE).pret()

    assert rien(poste.demander())


@pytest.mark.parametrize("etat", ["pending", "blocked"])
def test_un_appareil_bloque_ou_en_attente_ne_recoit_rien(plateforme, admin, db, etat):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin, auto_update=True).pret()
    db.query(models.OsqueryNode).update({"status": etat})
    db.commit()

    assert rien(poste.demander())


def test_couper_osquery_pour_un_client_coupe_ses_mises_a_jour(plateforme, admin):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin, auto_update=True).pret()
    activer(admin, enabled=False)

    assert rien(poste.demander())


def test_la_cle_d_un_appareil_ne_vaut_rien_a_l_adresse_d_un_autre_client(plateforme, admin):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin, auto_update=True).pret()
    voisin = activer(plateforme.api("admin", ws=2), auto_update=True)

    assert rien(poste.demander(adresse=voisin["public_id"]))
    assert poste.demander("/package", adresse=voisin["public_id"], version=NOUVELLE).status_code == 409


def test_les_cles_essayees_au_hasard_et_les_telechargements_sont_limites(session_factory, plateforme, admin):
    deposer_paquet(plateforme)
    horloge = FakeClock()
    limite = lambda n: SlidingWindow(n, 60, horloge.monotonic)  # noqa: E731
    poste = Poste(plateforme, admin, auto_update=True).pret()
    poste.agent = TestClient(create_app(plateforme.passerelle, limite(100), failure_limit=limite(3), download_limit=limite(2),
                                        updates=UpdateDelivery(session_factory, plateforme.dossier)), base_url="https://testserver")

    assert poste.demander().text.startswith("action=update")
    telechargements = [poste.demander("/package", version=NOUVELLE).status_code for _ in range(3)]
    essais = [poste.demander(key=AUTRE_CLE).status_code for _ in range(4)]

    assert telechargements == [200, 200, 429]
    assert essais == [200, 200, 200, 429]


# ── Ce que osquery remonte du programme ──────────────────────────────────────

def fiche(admin):
    return admin.get("/osquery/nodes").json()[0]


def test_la_fiche_dit_ce_que_le_programme_a_fait(plateforme, admin):
    poste = Poste(plateforme, admin)
    avant = fiche(admin)["updater"]
    quand = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)

    poste.remonter(f"key_{CLE}", f"check_ok_{ANCIENNE}_{DEB}", f"update_signature_{NOUVELLE}_{DEB}", quand=quand)

    assert avant is None
    assert fiche(admin)["updater"] == {"check": "ok", "checked_at": quand.isoformat(), "result": "signature",
                                       "version": NOUVELLE, "at": quand.isoformat(), "silent": False, "seen_at": None}
    assert admin.get("/osquery/settings").json()["updaters"] == {"installed": 1, "missing": 0, "failed": 1}


def test_un_programme_retire_n_est_plus_annonce(plateforme, admin):
    poste = Poste(plateforme, admin).pret()
    poste.remonter()

    assert fiche(admin)["updater"] is None
    assert admin.get("/osquery/settings").json()["updaters"] == {"installed": 0, "missing": 1, "failed": 0}


def test_la_cle_n_est_gardee_nulle_part_en_clair(plateforme, admin, db):
    Poste(plateforme, admin).pret()

    noeud, resultat = db.query(models.OsqueryNode).one(), db.query(models.OsqueryResult).filter_by(query_name="v0_updater_linux").one()

    assert noeud.updater_key_hash and CLE not in noeud.updater_key_hash and CLE not in resultat.rows_json
    assert resultat.row_count == len(json.loads(resultat.rows_json)) == 1
    assert CLE not in admin.get(f"/osquery/nodes/{noeud.id}").text and noeud.updater_key_hash not in admin.get("/osquery/nodes").text


def test_chaque_essai_entre_une_seule_fois_dans_l_historique(plateforme, admin):
    poste = Poste(plateforme, admin)
    hier, ce_jour = (datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=h) for h in (25, 1))
    rate, reussi = f"update_install_{NOUVELLE}_{DEB}", f"update_updated_{NOUVELLE}_{DEB}"

    for nom, quand in ((rate, hier), (rate, hier), (reussi, ce_jour), (reussi, ce_jour)):
        poste.remonter(f"key_{CLE}", nom, quand=quand)

    evenements = [(e["kind"], e["detail"]) for e in admin.get("/osquery/events").json() if e["kind"].startswith("agent_")]
    assert admin.get("/osquery/settings").json()["updaters"]["failed"] == 0  # la dernière a réussi
    assert evenements == [("agent_updated", NOUVELLE), ("agent_update_failed", f"{NOUVELLE} install")]


def test_un_appareil_non_approuve_n_a_pas_de_cle(plateforme, admin):
    deposer_paquet(plateforme)
    poste = Poste(plateforme, admin, require_approval=True, auto_update=True).pret()

    assert fiche(admin)["updater"] is None and rien(poste.demander())


# ── Réglage ──────────────────────────────────────────────────────────────────

def test_seul_un_administrateur_choisit_les_mises_a_jour_automatiques(plateforme, admin):
    activer(admin)

    refus = plateforme.api("analyst").put("/osquery/settings", json={"auto_update": True}).status_code
    fait = admin.put("/osquery/settings", json={"auto_update": True}).json()["auto_update"]

    assert (refus, fait) == (403, True)
    # Changer autre chose ne touche pas au choix.
    assert admin.put("/osquery/settings", json={"silent_days": 10}).json()["auto_update"] is True


# ── Paquets mis à la portée de la passerelle ─────────────────────────────────

class FauxMagasin:
    def __init__(self, tmp_path):
        self.source, self.demandes, self.panne = tmp_path / "source", [], None
        self.source.write_bytes(PAQUET)
        self.source.chmod(0o600)

    def path(self, version, platform):
        self.demandes.append((version, platform))
        if self.panne:
            raise self.panne
        return self.source


@pytest.fixture
def partage(session_factory, plateforme, tmp_path):
    magasin, horloge = FauxMagasin(tmp_path), FakeClock()
    p = PackageShare(session_factory, magasin, plateforme.dossier, horloge.utc_now)
    p.magasin, p.horloge = magasin, horloge
    return p


def en_retard(plateforme, admin, db, **reglages):
    poste = Poste(plateforme, admin, **{"auto_update": True, **reglages}).pret()
    db.query(models.OsqueryNode).update({"osquery_version": ANCIENNE})
    db.commit()
    return poste


def test_le_paquet_dont_un_appareil_a_besoin_est_prepare_une_fois(plateforme, admin, db, partage):
    poste = en_retard(plateforme, admin, db)
    avant = poste.demander()

    faits = [partage.run(), partage.run()]

    fichier = plateforme.dossier / NOUVELLE / "osquery.deb"
    assert faits == [1, 0] and partage.magasin.demandes == [(NOUVELLE, DEB)]
    assert rien(avant) and poste.demander().text.startswith("action=update")
    # Lisible par l'utilisateur sans droit de la passerelle, sans rien de plus à côté.
    assert stat.S_IMODE(fichier.stat().st_mode) == 0o644 and [f.name for f in fichier.parent.iterdir()] == ["osquery.deb"]


@pytest.mark.parametrize("reglages, colonnes", [
    ({"auto_update": False}, {}), ({"osquery_version": ANCIENNE}, {}), ({}, {"osquery_version": NOUVELLE}),
    ({}, {"status": "blocked"}), ({}, {"updater_platform": None}), ({}, {"updater_platform": "amiga"}),
])
def test_aucun_paquet_n_est_prepare_sans_appareil_qui_en_a_besoin(plateforme, admin, db, partage, reglages, colonnes):
    en_retard(plateforme, admin, db, **reglages)
    if colonnes:
        db.query(models.OsqueryNode).update(colonnes)
        db.commit()

    assert partage.run() == 0 and partage.magasin.demandes == []


def test_aucun_paquet_n_est_prepare_quand_osquery_est_coupe(plateforme, admin, db, partage):
    en_retard(plateforme, admin, db)
    activer(admin, enabled=False)

    assert partage.run() == 0 and partage.magasin.demandes == []


def test_un_telechargement_impossible_est_retente_un_quart_d_heure_apres(plateforme, admin, db, partage):
    en_retard(plateforme, admin, db)
    partage.magasin.panne = PackageUnavailable("GitHub injoignable")

    partage.run()
    partage.run()
    essais = len(partage.magasin.demandes)
    partage.magasin.panne = None
    partage.horloge.utc += timedelta(minutes=15)

    assert (essais, partage.run()) == (1, 1)
