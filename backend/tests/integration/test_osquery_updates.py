"""
Mises à jour d'osquery : chaque client voit quels agents sont en retard sur
la version qu'il a choisie, et la plateforme annonce les nouvelles versions
d'osquery, demandées à GitHub une fois par jour.
"""
from datetime import datetime, timedelta, timezone

import pytest

from app.core.platform_settings import get_platform_setting
from app.db import models
from app.osquery.packages import DEFAULT_VERSION, VERSIONS
from app.osquery.updates import RELEASE_KEY, ReleaseWatch, new_release
from tests.integration.test_osquery_admin_api import Plateforme, activer

pytestmark = pytest.mark.integration

J0 = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)
ANCIENNE = VERSIONS[-1]
FUTURE = {"tag_name": "99.1.0", "prerelease": False, "draft": False, "published_at": "2027-01-15T10:00:00Z"}


@pytest.fixture
def plateforme(session_factory, session_de, workspace, monkeypatch):
    from app.core.config import settings
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://192.168.2.11")
    return Plateforme(session_factory, session_de)


@pytest.fixture
def admin(plateforme):
    return plateforme.api("admin")


def agents(db, *versions, ws=1, status="active"):
    reglages = db.query(models.OsquerySettings).filter_by(workspace_id=ws).one()
    db.add_all(models.OsqueryNode(workspace_id=ws, settings_id=reglages.id, host_identifier=f"{ws}-{status}-{i}", hostname=f"PC-{v}",
                                  status=status, osquery_version=v) for i, v in enumerate(versions))
    db.commit()


# ── Agents en retard ─────────────────────────────────────────────────────────

def test_chaque_appareil_dit_s_il_est_en_retard(admin, db):
    activer(admin)
    agents(db, DEFAULT_VERSION, ANCIENNE, None)

    lus = {n["osquery_version"]: (n["agent_state"], n["osquery_target"]) for n in admin.get("/osquery/nodes").json()}

    assert lus == {DEFAULT_VERSION: ("up_to_date", DEFAULT_VERSION), ANCIENNE: ("outdated", DEFAULT_VERSION),
                   None: ("unknown", DEFAULT_VERSION)}


def test_le_compteur_ne_retient_que_les_appareils_actifs(admin, db):
    activer(admin)
    agents(db, DEFAULT_VERSION, ANCIENNE, ANCIENNE, None)
    agents(db, ANCIENNE, status="pending")
    agents(db, ANCIENNE, status="blocked")

    assert admin.get("/osquery/settings").json()["agents"] == {"up_to_date": 1, "outdated": 2, "ahead": 0, "unknown": 1}


def test_choisir_une_version_plus_ancienne_ne_met_personne_en_retard(admin, db):
    activer(admin)
    agents(db, DEFAULT_VERSION, ANCIENNE)

    reglages = admin.put("/osquery/settings", json={"osquery_version": ANCIENNE}).json()

    assert reglages["agents"] == {"up_to_date": 1, "outdated": 0, "ahead": 1, "unknown": 0}
    assert {n["agent_state"] for n in admin.get("/osquery/nodes").json()} == {"up_to_date", "ahead"}


def test_les_agents_d_un_autre_client_ne_sont_pas_comptes(plateforme, admin, db):
    activer(admin)
    activer(plateforme.api("admin", ws=2))
    agents(db, ANCIENNE, ANCIENNE, ws=2)

    assert sum(admin.get("/osquery/settings").json()["agents"].values()) == 0


def test_la_fiche_et_la_decision_disent_aussi_l_etat_de_l_agent(admin, db):
    activer(admin)
    agents(db, ANCIENNE, status="pending")
    id = admin.get("/osquery/nodes").json()[0]["id"]

    approuve = admin.post(f"/osquery/nodes/{id}/approve").json()

    assert approuve["agent_state"] == admin.get(f"/osquery/nodes/{id}").json()["agent_state"] == "outdated"


# ── Nouvelles versions ───────────────────────────────────────────────────────

class FauxGitHub:
    def __init__(self, reponse=FUTURE):
        self.reponse, self.appels = reponse, 0

    def __call__(self):
        self.appels += 1
        if isinstance(self.reponse, Exception):
            raise self.reponse
        return self.reponse


class Veille:
    """La veille, à l'heure qu'on lui donne ; recréée à chaque fois, comme après un redémarrage."""

    def __init__(self, session_factory, github, **options):
        self._creer = lambda quand: ReleaseWatch(session_factory, lambda: quand, github, **options)

    def a(self, quand):
        return self._creer(quand).run_if_due()


def test_une_nouvelle_version_est_annoncee_dans_les_reglages(session_factory, admin):
    activer(admin)
    avant = admin.get("/osquery/settings").json()["new_release"]

    Veille(session_factory, FauxGitHub()).a(J0)

    assert avant is None
    assert admin.get("/osquery/settings").json()["new_release"] == {
        "version": "99.1.0", "published_at": "2027-01-15T10:00:00Z", "url": "https://github.com/osquery/osquery/releases/tag/99.1.0"}


@pytest.mark.parametrize("version", [DEFAULT_VERSION, ANCIENNE])
def test_une_version_deja_proposee_n_est_pas_annoncee(session_factory, workspace, db, version):
    Veille(session_factory, FauxGitHub({**FUTURE, "tag_name": version})).a(J0)

    assert new_release(db) is None


def test_github_n_est_demande_qu_une_fois_par_jour_meme_apres_un_redemarrage(session_factory, workspace):
    github = FauxGitHub()
    veille = Veille(session_factory, github)

    faits = [veille.a(J0), veille.a(J0 + timedelta(hours=23)), veille.a(J0 + timedelta(hours=24))]

    assert faits == [True, False, True] and github.appels == 2


@pytest.mark.parametrize("panne", [OSError("réseau"), {**FUTURE, "prerelease": True}, "pas un objet"])
def test_une_panne_garde_ce_qui_etait_connu_et_reessaie_une_heure_apres(session_factory, workspace, db, panne):
    github = FauxGitHub()
    veille = Veille(session_factory, github)
    veille.a(J0)
    github.reponse = panne
    demain = J0 + timedelta(days=1)

    faits = [veille.a(demain), veille.a(demain + timedelta(minutes=59)), veille.a(demain + timedelta(hours=1))]

    assert faits == [True, False, True]
    assert new_release(db)["version"] == "99.1.0"


def test_une_panne_des_le_premier_jour_n_annonce_rien(session_factory, workspace, db):
    Veille(session_factory, FauxGitHub(OSError("réseau"))).a(J0)

    assert new_release(db) is None and get_platform_setting(db, RELEASE_KEY, {})["failed"] is True


def test_avec_un_miroir_github_n_est_jamais_demande(session_factory, workspace):
    github = FauxGitHub()

    assert Veille(session_factory, github, package_base_url="https://miroir.local/osquery").a(J0) is False
    assert github.appels == 0
