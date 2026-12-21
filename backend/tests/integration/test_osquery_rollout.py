"""
Déploiement prudent, de bout en bout : les pilotes d'abord, quelques appareils
à la fois, arrêt quand des mises à jour échouent, « Update now » pour un seul
appareil. Le temps est celui d'une horloge simulée, commune à toute la plateforme.
"""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.api import routes_osquery
from app.core.crypto import decrypt_str, encrypt_str
from app.db import models
from app.osquery import collection, packages
from app.osquery.administration import OsqueryAdministration
from app.osquery.gateway import OsqueryGateway
from app.osquery.gateway_app import create_app
from app.osquery.limits import SlidingWindow
from app.osquery.packages import Asset
from app.osquery.rollout import RolloutWatch
from app.osquery.updater import PackageShare, UpdateDelivery
from tests.fakes import FakeClock
from tests.integration.test_osquery_admin_api import Plateforme, activer, secret
from tests.integration.test_osquery_collection import instantane

pytestmark = pytest.mark.integration

V, AVANT = packages.VERSIONS[0], packages.VERSIONS[-1]
DEB = "linux-deb-x64"
RIEN = "action=none\n"


class Alertes:
    def __init__(self):
        self.envoyees, self.panne = [], False

    def agent_updates_stopped(self, workspace_id, alerte):
        self.envoyees.append((workspace_id, alerte))
        if self.panne:
            raise RuntimeError("Slack injoignable")


class Banc(Plateforme):
    """La plateforme, sa passerelle et son planificateur à la même heure."""

    def __init__(self, session_factory, session_de, dossier):
        super().__init__(session_factory, session_de)
        self.sessions, self.dossier = session_factory, dossier
        self.horloge = FakeClock()
        self.horloge.utc = datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc)
        self.passerelle = OsqueryGateway(session_factory, self.horloge.utc_now, default_max_devices=1000)
        beaucoup = lambda: SlidingWindow(100_000, 60, self.horloge.monotonic)  # noqa: E731
        self.agent = TestClient(create_app(self.passerelle, beaucoup(), beaucoup(), beaucoup(), download_limit=beaucoup(),
                                           updates=UpdateDelivery(session_factory, dossier, self.horloge.utc_now)),
                                base_url="https://testserver")
        self.alertes = Alertes()
        self.surveillance = RolloutWatch(session_factory, self.alertes, self.horloge.utc_now, "https://192.168.2.11")

    def passer(self, **duree):
        self.horloge.advance(timedelta(**duree).total_seconds())


class Poste:
    def __init__(self, banc, admin, n, version=AVANT, ws=1):
        self.banc, self.cle, self.nom = banc, f"{n:064x}", f"PC-{n:04d}"
        self.adresse = admin.get("/osquery/settings").json()["public_id"]
        self.noeud = banc.inscrire({"public_id": self.adresse}, secret(admin), f"{n:04d}-hote").json()["node_key"]
        self.version = version
        self.essai = []
        self.remonter()
        with banc.sessions() as db:
            self.id = db.query(models.OsqueryNode).filter_by(workspace_id=ws, host_identifier=f"{n:04d}-hote").one().id

    def _agent(self, chemin, **corps):
        return self.banc.agent.post(f"/agent/{self.adresse}/v1/{chemin}", json=corps)

    def remonter(self):
        quand = int(self.banc.horloge.utc.timestamp())
        etat = [{"filename": n, "mtime": str(quand)} for n in (f"key_{self.cle}", f"check_ok_{self.version}_{DEB}")] + self.essai
        self._agent("log", node_key=self.noeud, log_type="result", data=[instantane("v0_updater_linux", etat)])
        with self.banc.sessions() as db:  # ce que osquery dirait de lui-même
            db.query(models.OsqueryNode).filter_by(updater_key_hash=self._empreinte()).update({"osquery_version": self.version})
            db.commit()

    def _empreinte(self):
        from app.osquery import keys
        return keys.digest(self.cle)

    def battre(self):
        self._agent("config", node_key=self.noeud)

    def demander(self, chemin="update", **champs):
        return self._agent(chemin, **{"key": self.cle, "platform": DEB, "installed": self.version, **champs})

    @property
    def invite(self):
        """Le programme demande : la plateforme lui dit-elle de se mettre à jour ?"""
        return self.demander().text.startswith("action=update")

    def finir(self, resultat="updated", annonce=True):
        self.essai = [{"filename": f"update_{resultat}_{V}_{DEB}", "mtime": str(int(self.banc.horloge.utc.timestamp()))}]
        if resultat == "updated":
            self.version = V
        if annonce:
            self.remonter()


@pytest.fixture
def banc(session_factory, session_de, workspace, monkeypatch, tmp_path):
    from app.core.config import settings
    monkeypatch.setattr(settings, "PUBLIC_URL", "https://192.168.2.11")
    monkeypatch.setitem(packages.RELEASES[V], DEB, Asset("osquery.deb", "e" * 64, 6))
    b = Banc(session_factory, session_de, tmp_path / "updates")
    (b.dossier / V).mkdir(parents=True)
    (b.dossier / V / "osquery.deb").write_bytes(b"paquet")
    monkeypatch.setattr(routes_osquery, "_administration",
                        lambda db: OsqueryAdministration(db, b.horloge.utc_now, encrypt_str, decrypt_str))
    return b


@pytest.fixture
def admin(banc):
    client = banc.api("admin")
    activer(client)
    return client


def parc(banc, admin, nombre, pilotes=0, auto=True):
    postes = [Poste(banc, admin, n) for n in range(nombre)]
    for p in postes[:pilotes]:
        assert admin.put(f"/osquery/nodes/{p.id}/pilot", json={"pilot": True}).status_code == 200
    if auto:
        activer(admin, auto_update=True)
    return postes


def deploiement(admin):
    return admin.get("/osquery/settings").json()["rollout"]


def genres(admin):
    return [e["kind"] for e in admin.get("/osquery/events").json() if e["kind"].startswith("rollout")]


# ── Pilotes ──────────────────────────────────────────────────────────────────

def test_les_pilotes_passent_les_premiers_et_le_reste_suit_un_jour_apres(banc, admin):
    pilote, autre = parc(banc, admin, 2, pilotes=1)
    premiers = (pilote.invite, autre.invite)
    pilote.finir()
    vue = deploiement(admin)

    banc.passer(hours=23)
    pilote.battre()
    banc.surveillance.run()
    veille = autre.invite
    banc.passer(hours=1, minutes=1)
    pilote.battre()
    banc.surveillance.run()

    assert premiers == (True, False) and veille is False and autre.invite
    assert (vue["stage"], vue["pilots"], vue["pilots_updated"]) == ("pilots", 1, 1) and vue["opens_at"].startswith("2026-12-22T08:00")
    assert deploiement(admin)["stage"] == "everyone" and genres(admin) == ["rollout_opened"]


def test_sans_pilote_tout_le_parc_est_concerne(banc, admin):
    a, b = parc(banc, admin, 2)

    assert a.invite and b.invite and deploiement(admin)["stage"] == "everyone"


def test_retirer_le_dernier_pilote_n_ouvre_pas_aux_autres(banc, admin):
    pilote, autre = parc(banc, admin, 2, pilotes=1)
    admin.put(f"/osquery/nodes/{pilote.id}/pilot", json={"pilot": False})
    banc.surveillance.run()

    assert not autre.invite and deploiement(admin)["stage"] == "pilots"


def test_un_administrateur_peut_ne_pas_attendre_les_pilotes(banc, admin):
    _pilote, autre = parc(banc, admin, 2, pilotes=1)

    reponse = admin.post("/osquery/rollout/everyone")

    assert reponse.json()["rollout"]["stage"] == "everyone" and autre.invite
    assert admin.post("/osquery/rollout/everyone").status_code == 409


def test_une_nouvelle_version_repart_des_pilotes(banc, admin):
    _pilote, autre = parc(banc, admin, 2, pilotes=1)
    admin.post("/osquery/rollout/everyone")
    activer(admin, osquery_version=AVANT)
    activer(admin, osquery_version=V)

    assert deploiement(admin)["stage"] == "pilots" and not autre.invite


def test_une_version_dont_le_deploiement_n_a_pas_commence_n_est_pas_proposee(banc, admin, db):
    [poste] = parc(banc, admin, 1)
    db.query(models.OsquerySettings).update({"rollout_version": AVANT})
    db.commit()
    avant = poste.invite
    banc.surveillance.run()

    assert (avant, poste.invite) == (False, True)


# ── Arrêt ────────────────────────────────────────────────────────────────────

def test_un_pilote_en_echec_arrete_tout_et_previent(banc, admin):
    pilote, second, _autre = parc(banc, admin, 3, pilotes=2)
    assert pilote.invite
    banc.passer(minutes=2)
    pilote.finir("signature")

    arrets = [banc.surveillance.run(), banc.surveillance.run()]

    vue = deploiement(admin)
    assert arrets == [1, 0] and vue["stage"] == "stopped" and not second.invite
    assert [(f["node_id"], f["reason"]) for f in vue["failures"]] == [(pilote.id, "signature")]
    [(client, alerte)] = banc.alertes.envoyees
    assert client == 1 and "signature" in alerte.lines[0] and alerte.url == "https://192.168.2.11/#/c/1/settings"
    assert genres(admin) == ["rollout_stopped"]


def test_un_osquery_qui_ne_revient_pas_arrete_tout(banc, admin):
    muet, autre = parc(banc, admin, 2)
    banc.passer(minutes=1)
    assert muet.invite
    muet.finir(annonce=False)
    arrets = []
    for _ in range(7):       # le programme appelle toutes les 5 minutes, osquery non
        banc.passer(minutes=5)
        muet.demander()
        arrets.append(banc.surveillance.run())

    assert arrets == [0, 0, 0, 0, 0, 1, 0]
    assert deploiement(admin)["failures"][0]["reason"] == "silent" and not autre.invite


def test_un_ancien_programme_qui_ne_passe_que_toutes_les_heures_le_revele_aussi(banc, admin):
    muet, _autre = parc(banc, admin, 2)
    banc.passer(minutes=1)
    assert muet.invite
    muet.finir(annonce=False)

    for _ in range(3):
        banc.passer(minutes=65)
        muet.demander()

    assert banc.surveillance.run() == 1


def test_un_portable_souvent_en_veille_n_arrete_rien(banc, admin):
    """Au réveil, le programme peut appeler avant osquery."""
    portable, _autre = parc(banc, admin, 2)
    assert portable.invite
    portable.finir()

    for _ in range(6):
        banc.passer(hours=3)
        portable.demander()
        assert banc.surveillance.run() == 0
        banc.passer(seconds=40)
        portable.battre()
        banc.passer(minutes=4)
        portable.demander()


def test_un_appareil_eteint_pendant_sa_mise_a_jour_n_arrete_rien(banc, admin):
    eteint, _autre = parc(banc, admin, 2)
    assert eteint.invite
    banc.passer(days=2)

    assert banc.surveillance.run() == 0 and deploiement(admin)["stage"] == "everyone"


def test_une_alerte_qui_ne_part_pas_n_empeche_pas_l_arret(banc, admin):
    pilote, _ = parc(banc, admin, 2, pilotes=1)
    banc.alertes.panne = True
    assert pilote.invite
    banc.passer(minutes=2)
    pilote.finir("install")

    assert banc.surveillance.run() == 1 and deploiement(admin)["stage"] == "stopped"


def test_reprendre_oublie_les_echecs_connus_mais_pas_les_suivants(banc, admin):
    pilote, second, autre = parc(banc, admin, 3, pilotes=2)
    assert pilote.invite
    banc.passer(minutes=2)
    pilote.finir("install")
    banc.surveillance.run()
    banc.passer(minutes=1)

    repris = admin.post("/osquery/rollout/resume").json()["rollout"]
    calme = banc.surveillance.run()
    assert second.invite and not autre.invite
    banc.passer(minutes=2)
    second.finir("start")

    assert (repris["stage"], repris["failures"], calme) == ("pilots", [], 0)
    assert banc.surveillance.run() == 1 and genres(admin) == ["rollout_stopped", "rollout_resumed", "rollout_stopped"]


def test_reprendre_n_a_de_sens_qu_apres_un_arret(banc, admin):
    parc(banc, admin, 1)

    assert admin.post("/osquery/rollout/resume").status_code == 409


def test_couper_puis_remettre_l_automatique_recommence(banc, admin):
    pilote, autre = parc(banc, admin, 2, pilotes=1)
    admin.post("/osquery/rollout/everyone")
    coupe = activer(admin, auto_update=False)["rollout"]
    manuel = pilote.invite

    assert coupe is None and manuel is False
    assert activer(admin, auto_update=True)["rollout"]["stage"] == "pilots" and not autre.invite


def test_l_arret_d_un_client_ne_touche_pas_l_autre(banc, admin):
    voisin = banc.api("admin", ws=2)
    activer(voisin)
    [mien] = parc(banc, admin, 1)
    chez_lui = Poste(banc, voisin, 900, ws=2)
    activer(voisin, auto_update=True)
    assert mien.invite
    banc.passer(minutes=2)
    mien.finir("install")
    banc.surveillance.run()

    assert deploiement(admin)["stage"] == "stopped" and deploiement(voisin)["stage"] == "everyone" and chez_lui.invite
    assert voisin.put(f"/osquery/nodes/{mien.id}/pilot", json={"pilot": True}).status_code == 404
    assert voisin.post(f"/osquery/nodes/{mien.id}/update").status_code == 404
    assert voisin.delete(f"/osquery/nodes/{mien.id}/update").status_code == 404


# ── Quelques appareils à la fois ─────────────────────────────────────────────

def test_cinq_appareils_a_la_fois_au_plus(banc, admin):
    postes = parc(banc, admin, 7)

    invites = [p.invite for p in postes]
    encore = postes[0].invite                # déjà invité : il garde sa place
    banc.passer(minutes=5)
    postes[1].finir()                        # une place se libère

    assert invites == [True] * 5 + [False] * 2 and encore
    assert (postes[5].invite, postes[6].invite) == (True, False)
    assert deploiement(admin)["in_progress"] == 5


def test_une_place_n_est_pas_gardee_pour_un_appareil_eteint(banc, admin):
    postes = parc(banc, admin, 6)
    for p in postes[:5]:
        assert p.invite
    attend = postes[5].invite
    banc.passer(hours=6)

    assert (attend, postes[5].invite) == (False, True)


def test_un_appareil_qui_vient_d_echouer_ne_reprend_pas_de_place(banc, admin):
    postes = parc(banc, admin, 12)
    assert postes[0].invite
    banc.passer(minutes=2)
    postes[0].finir("install")
    aussitot = postes[0].invite
    banc.passer(hours=23)

    assert (aussitot, postes[0].invite) == (False, True)


def test_le_paquet_n_est_donne_qu_apres_l_invitation_et_pas_apres_un_arret(banc, admin):
    pilote, second = parc(banc, admin, 2, pilotes=2)
    paquet = lambda p: p.demander("update/package", version=V).status_code  # noqa: E731
    sans = paquet(second)
    assert pilote.invite and second.invite
    avec = paquet(second)
    banc.passer(minutes=2)
    pilote.finir("digest")
    banc.surveillance.run()

    assert (sans, avec, paquet(second)) == (409, 200, 409)


def test_une_invitation_ne_vaut_que_deux_heures(banc, admin):
    [poste] = parc(banc, admin, 1)
    assert poste.invite
    banc.passer(hours=2)

    assert poste.demander("update/package", version=V).status_code == 409


def test_osquery_est_interroge_plus_souvent_tant_que_le_resultat_manque(banc, admin):
    [poste] = parc(banc, admin, 1)
    banc.passer(hours=2)  # le premier inventaire est loin
    rythme = lambda nom: poste._agent("config", node_key=poste.noeud).json()["schedule"][nom]["interval"]  # noqa: E731
    avant = rythme("v0_updater_linux")
    assert poste.invite
    pendant = (rythme("v0_updater_linux"), rythme("v0_deb_packages"))
    banc.passer(minutes=2)
    poste.finir()

    assert (avant, pendant, rythme("v0_updater_linux")) == (3600, (collection.FIRST_INTERVAL, 3600), 3600)


def test_osquery_est_interroge_souvent_jusqu_a_ce_que_sa_nouvelle_version_arrive(banc, admin, db):
    [poste] = parc(banc, admin, 1)
    banc.passer(hours=2)
    rythme = lambda: poste._agent("config", node_key=poste.noeud).json()["schedule"]["v0_osquery"]["interval"]  # noqa: E731
    assert poste.invite
    banc.passer(minutes=2)
    poste.finir()
    db.query(models.OsqueryNode).update({"osquery_version": AVANT})  # « réussie » est arrivé avant la version
    db.commit()
    entre_deux = rythme()
    banc.passer(hours=6)  # une version qui ne vient jamais ne garde pas ce rythme

    assert (entre_deux, rythme()) == (collection.FIRST_INTERVAL, 3600)


# ── « Update now » ───────────────────────────────────────────────────────────

def fiche(admin, poste):
    return next(n for n in admin.get("/osquery/nodes").json() if n["id"] == poste.id)


def test_un_appareil_choisi_se_met_a_jour_meme_en_manuel(banc, admin):
    choisi, autre = parc(banc, admin, 2, auto=False)

    demande = admin.post(f"/osquery/nodes/{choisi.id}/update")
    reponse = choisi.demander().text

    assert demande.json()["update_asked"] is True and not autre.invite
    assert reponse.startswith("action=update") and reponse.endswith("retry=yes\n")
    assert choisi.demander("update/package", version=V).status_code == 200


@pytest.mark.parametrize("resultat", ["updated", "install"])
def test_la_demande_ne_vaut_qu_une_fois(banc, admin, resultat):
    [poste] = parc(banc, admin, 1, auto=False)
    admin.post(f"/osquery/nodes/{poste.id}/update")
    assert poste.invite
    banc.passer(minutes=2)
    poste.finir(resultat)

    assert fiche(admin, poste)["update_asked"] is False and not poste.invite


def test_la_demande_passe_outre_l_arret_et_un_echec_du_jour(banc, admin):
    pilote, _ = parc(banc, admin, 2, pilotes=1)
    assert pilote.invite
    banc.passer(minutes=2)
    pilote.finir("install")
    banc.surveillance.run()
    refuse = pilote.invite

    admin.post(f"/osquery/nodes/{pilote.id}/update")

    assert refuse is False and pilote.invite


def test_le_resultat_d_un_essai_precedent_n_efface_pas_la_demande(banc, admin):
    [poste] = parc(banc, admin, 1)
    assert poste.invite
    poste.finir("install", annonce=False)
    admin.post(f"/osquery/nodes/{poste.id}/update")
    poste.remonter()

    assert fiche(admin, poste)["update_asked"] is True and poste.invite


def test_une_demande_s_annule(banc, admin):
    [poste] = parc(banc, admin, 1, auto=False)
    admin.post(f"/osquery/nodes/{poste.id}/update")

    assert admin.delete(f"/osquery/nodes/{poste.id}/update").json()["update_asked"] is False and not poste.invite


def test_seul_un_appareil_en_retard_et_equipe_peut_etre_mis_a_jour(banc, admin, db):
    a_jour, sans_programme, bloque = parc(banc, admin, 3, auto=False)
    a_jour.finir()
    db.query(models.OsqueryNode).filter_by(id=sans_programme.id).update({"updater_key_hash": None})
    db.commit()
    admin.post(f"/osquery/nodes/{bloque.id}/block")

    assert [admin.post(f"/osquery/nodes/{p.id}/update").status_code for p in (a_jour, sans_programme, bloque)] == [409, 409, 409]


def test_le_paquet_d_une_demande_est_prepare_en_manuel_pour_elle_seule(banc, admin, tmp_path):
    [poste] = parc(banc, admin, 1, auto=False)
    source = tmp_path / "source"
    source.write_bytes(b"paquet")
    demandes = []

    class Magasin:
        def path(self, version, plateforme):
            demandes.append((version, plateforme))
            return source

    partage = PackageShare(banc.sessions, Magasin(), tmp_path / "vide", banc.horloge.utc_now)
    avant = partage.run()
    admin.post(f"/osquery/nodes/{poste.id}/update")

    assert (avant, partage.run(), demandes) == (0, 1, [(V, DEB)])


# ── Droits ───────────────────────────────────────────────────────────────────

def test_seul_un_administrateur_agit_sur_les_mises_a_jour(banc, admin):
    [poste] = parc(banc, admin, 1)
    analyste = banc.api("analyst")

    refus = [analyste.put(f"/osquery/nodes/{poste.id}/pilot", json={"pilot": True}), analyste.post(f"/osquery/nodes/{poste.id}/update"),
             analyste.delete(f"/osquery/nodes/{poste.id}/update"), analyste.post("/osquery/rollout/resume"),
             analyste.post("/osquery/rollout/everyone")]

    assert [r.status_code for r in refus] == [403] * 5


def test_chaque_geste_entre_dans_l_historique(banc, admin):
    [poste] = parc(banc, admin, 1, auto=False)
    admin.post(f"/osquery/nodes/{poste.id}/update")

    assert admin.get(f"/osquery/events?node_id={poste.id}").json()[0]["kind"] == "update_asked"


# ── Une version changée entre-temps, un appareil bloqué ──────────────────────

MILIEU = packages.VERSIONS[1]


def test_une_demande_ne_vaut_que_pour_la_version_demandee(banc, admin, tmp_path):
    [poste] = parc(banc, admin, 1, auto=False)
    activer(admin, osquery_version=MILIEU)
    assert admin.post(f"/osquery/nodes/{poste.id}/update").json()["update_asked"] is True

    activer(admin, osquery_version=V)

    assert fiche(admin, poste)["update_asked"] is False and not poste.invite
    assert PackageShare(banc.sessions, None, tmp_path / "vide", banc.horloge.utc_now)._wanted() == set()


def test_une_invitation_ne_donne_pas_le_paquet_d_une_autre_version(banc, admin, monkeypatch):
    monkeypatch.setitem(packages.RELEASES[MILIEU], DEB, Asset("osquery.deb", "d" * 64, 6))
    (banc.dossier / MILIEU).mkdir()
    (banc.dossier / MILIEU / "osquery.deb").write_bytes(b"milieu")
    [poste] = parc(banc, admin, 1, auto=False)
    activer(admin, osquery_version=MILIEU, auto_update=True)
    assert poste.invite

    activer(admin, osquery_version=V)

    assert poste.demander("update/package", version=V).status_code == 409


def test_un_appareil_bloque_ne_compte_plus_dans_le_deploiement(banc, admin):
    pilote, _ = parc(banc, admin, 2, pilotes=1)
    assert pilote.invite
    banc.passer(minutes=2)
    pilote.finir("install")
    admin.post(f"/osquery/nodes/{pilote.id}/block")

    assert banc.surveillance.run() == 0 and deploiement(admin)["devices"] == 1
