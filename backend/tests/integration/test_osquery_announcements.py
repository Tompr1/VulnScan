"""Une nouvelle version d'osquery est annoncée à chaque client, même à celui
qui en a choisi une autre : une fois, sur ses canaux et dans la console."""
from datetime import datetime, timezone

import pytest

from app.core.platform_settings import set_platform_setting
from app.db import models
from app.osquery.announcements import EVENT, VersionAnnouncements, VersionAvailable
from app.osquery.packages import VERSIONS
from app.osquery.updates import RELEASE_KEY
from app.scan_jobs.notifications import EmailChannel, SlackChannel, TeamsChannel, WebhookChannel
from tests.fakes import SpyNotifier

MAINTENANT = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
RECENTE, ANCIENNE = VERSIONS[0], VERSIONS[1]


@pytest.fixture
def client_osquery(session_factory):
    def creer(choisie=None, appareils=(), actif=True, nom="Acme"):
        with session_factory() as db:
            ws = models.Workspace(name=nom)
            db.add(ws)
            db.flush()
            reglages = models.OsquerySettings(workspace_id=ws.id, enabled=actif, public_id=f"pub-{ws.id}", enroll_secret_hash="x", enroll_secret_enc="x",
                                              osquery_version=choisie)
            db.add(reglages)
            db.flush()
            for rang, (version, statut) in enumerate(appareils):
                db.add(models.OsqueryNode(workspace_id=ws.id, settings_id=reglages.id, host_identifier=f"h{rang}", status=statut, osquery_version=version))
            db.commit()
            return ws.id
    return creer


def annonces(session_factory, espion, version=RECENTE):
    return VersionAnnouncements(session_factory, espion, lambda: MAINTENANT, "https://soc.example", newest=version)


def publier(session_factory, version):
    with session_factory() as db:
        set_platform_setting(db, RELEASE_KEY, {"version": version})
        db.commit()


def test_un_client_reste_sur_une_autre_version_est_prevenu_une_seule_fois(session_factory, client_osquery):
    ws, espion = client_osquery(ANCIENNE, [(ANCIENNE, "active"), (RECENTE, "active"), (ANCIENNE, "trashed")]), SpyNotifier()

    envois = [annonces(session_factory, espion).run() for _ in range(3)]

    [(client, alerte)] = espion.alerts
    assert envois == [1, 0, 0]
    assert (client, alerte.version, alerte.chosen, alerte.behind, alerte.pinned) == (ws, RECENTE, ANCIENNE, 1, True)
    assert "until an administrator chooses" in " ".join(alerte.lines)


def test_un_client_qui_suit_la_plus_recente_n_est_prevenu_qu_a_la_suivante(session_factory, client_osquery):
    client_osquery(None, [(RECENTE, "active")])
    espion = SpyNotifier()

    au_depart = annonces(session_factory, espion).run()
    ensuite = annonces(session_factory, espion, "99.1.0").run()

    assert (au_depart, ensuite) == (0, 1)


def test_une_version_publiee_par_osquery_est_annoncee_avant_d_etre_proposee(session_factory, client_osquery):
    client_osquery(None, [(RECENTE, "active")])
    client_osquery(ANCIENNE, nom="Beta")
    client_osquery(ANCIENNE, actif=False, nom="Sans osquery")
    espion = SpyNotifier()
    annonces(session_factory, espion).run()
    espion.alerts.clear()
    publier(session_factory, "99.1.0")

    annonces(session_factory, espion).run()
    annonces(session_factory, espion).run()

    assert [(a.client_name, a.version, a.offered) for _, a in espion.alerts] == [("Acme", "99.1.0", False), ("Beta", "99.1.0", False)]


def test_un_canal_en_panne_ne_fait_pas_repeter_l_annonce(session_factory, client_osquery):
    client_osquery(ANCIENNE)

    class EnPanne:
        appels = 0

        def agent_version_available(self, *_):
            self.appels += 1
            raise RuntimeError("panne")

    panne = EnPanne()
    annonces(session_factory, panne).run()
    annonces(session_factory, panne).run()

    assert panne.appels == 1


@pytest.mark.parametrize("canal", [SlackChannel, TeamsChannel, WebhookChannel, EmailChannel])
def test_chaque_canal_donne_la_version_et_le_client(canal):
    envois = []
    alerte = VersionAvailable("Acme <1>", "5.25.0", "5.24.1", True, 3, "https://soc.example/#/c/1/settings")

    canal(lambda *args: envois.append(args)).agent_version_available({"url": "x"}, alerte)

    assert "Acme" in str(envois) and "5.25.0" in str(envois)


def test_l_evenement_a_une_preference_par_canal():
    from app.core.workspace_settings import DEFAULT_NOTIFICATION_PREFS

    assert DEFAULT_NOTIFICATION_PREFS[EVENT] == {"email": True, "slack": True, "webhook": True}
