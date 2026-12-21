"""
Un appareil quitte la console : désinstallé (son script ou son programme le
dit), mis à la corbeille, restauré, ou supprimé pour de bon.
"""
from datetime import timedelta, timezone

import pytest

from app.db import models
from app.osquery.trash import TrashRetention
from tests.fakes import FakeClock
from tests.integration.test_osquery_auto_update import (  # noqa: F401 (fixtures)
    AUTRE_CLE, CLE, Poste, admin, deposer_paquet, plateforme, rien,
)

pytestmark = pytest.mark.integration


@pytest.fixture
def poste(plateforme, admin):  # noqa: F811
    return Poste(plateforme, admin, auto_update=True).pret()


def noeud(db):
    db.expire_all()
    return db.query(models.OsqueryNode).filter_by(workspace_id=1).first()


def adresse(db, action=""):
    return f"/osquery/nodes/{noeud(db).id}{action}"


def retire(poste, cle=None, par="script"):
    return poste.agent.post(f"/agent/{poste.reglages['public_id']}/v1/update/removed", json={"key": cle or poste.cle, "by": par})


def config(poste):
    return poste.agent.post(f"/agent/{poste.reglages['public_id']}/v1/config", json={"node_key": poste.noeud})


def reinscrire(plateforme, admin, poste):  # noqa: F811
    from tests.integration.test_osquery_admin_api import secret
    return plateforme.inscrire(poste.reglages, secret(admin), "4c4c4544-0042-3510-8051-b4c04f4a4d32")


def nature(db):
    return [e.kind for e in db.query(models.OsqueryNodeEvent).order_by(models.OsqueryNodeEvent.id)]


# ── Désinstallation annoncée ─────────────────────────────────────────────────

@pytest.mark.parametrize("par", ["script", "program"])
def test_un_appareil_desinstalle_se_voit_et_ne_compte_plus(poste, admin, db, par):  # noqa: F811
    reponse = retire(poste, par=par)

    [vu] = admin.get("/osquery/nodes").json()
    comptes = admin.get("/osquery/settings").json()["devices"]
    assert reponse.text == "known=yes\n" and vu["status"] == "uninstalled" and vu["uninstalled_at"]
    assert (comptes["active"], comptes["uninstalled"]) == (0, 1)
    assert db.query(models.OsqueryNodeEvent).filter_by(kind="uninstalled").one().detail == par
    assert rien(poste.demander())


def test_l_annonce_repetee_n_est_notee_qu_une_fois(poste, db):
    retire(poste)

    assert retire(poste).text == "known=yes\n" and nature(db).count("uninstalled") == 1


@pytest.mark.parametrize("cle", [AUTRE_CLE, "", "../x", CLE.upper()])
def test_sans_la_cle_de_l_appareil_rien_ne_change(poste, db, cle):
    reponse = poste.agent.post(f"/agent/{poste.reglages['public_id']}/v1/update/removed", json={"key": cle, "by": "script"})

    assert reponse.text == "known=no\n" and noeud(db).status == "active"


def test_la_cle_d_un_autre_client_ne_retire_rien(plateforme, poste, db):  # noqa: F811
    voisin = Poste(plateforme, plateforme.api("admin", 2), cle=AUTRE_CLE)

    reponse = poste.agent.post(f"/agent/{voisin.reglages['public_id']}/v1/update/removed", json={"key": CLE, "by": "script"})

    assert reponse.text == "known=no\n" and noeud(db).status == "active"


def test_osquery_reinstalle_l_appareil_redevient_actif(plateforme, poste, admin, db):  # noqa: F811
    retire(poste)

    assert reinscrire(plateforme, admin, poste).status_code == 200
    assert (noeud(db).status, noeud(db).uninstalled_at) == ("active", None)


def test_un_appareil_bloque_ne_se_debloque_pas_en_se_disant_desinstalle(plateforme, poste, admin, db):  # noqa: F811
    admin.post(adresse(db, "/block"))

    assert retire(poste).text == "known=yes\n"
    assert noeud(db).status == "blocked" and noeud(db).uninstalled_at is not None
    assert reinscrire(plateforme, admin, poste).status_code == 403


def test_osquery_eteint_pour_le_client_l_appareil_peut_encore_le_dire(poste, admin, db):  # noqa: F811
    admin.put("/osquery/settings", json={"enabled": False})

    assert retire(poste).text == "known=yes\n" and noeud(db).status == "uninstalled"


# ── Corbeille ────────────────────────────────────────────────────────────────

def test_mis_a_la_corbeille_l_appareil_quitte_la_liste_et_n_est_plus_ecoute(plateforme, poste, admin, db):  # noqa: F811
    deposer_paquet(plateforme)

    jete = admin.post(adresse(db, "/trash"))

    [dedans] = admin.get("/osquery/trash").json()
    assert jete.status_code == 200 and admin.get("/osquery/nodes").json() == []
    assert dedans["trash"]["was"] == "active" and admin.get("/osquery/settings").json()["devices"]["trashed"] == 1
    assert config(poste).json().get("node_invalid") is True or config(poste).status_code in (401, 403)
    assert rien(poste.demander())


def test_restaure_il_reprend_sans_reinstaller(poste, admin, db):  # noqa: F811
    admin.post(adresse(db, "/trash"))

    restaure = admin.post(adresse(db, "/restore"))

    assert restaure.json()["status"] == "active" and restaure.json()["trash"] is None
    assert config(poste).status_code == 200 and "schedule" in config(poste).json()


def test_un_osquery_encore_installe_se_voit_dans_la_corbeille_sans_encombrer_l_historique(plateforme, poste, admin, db):  # noqa: F811
    admin.post(adresse(db, "/trash"))
    avant = nature(db)
    plus_tard = noeud(db).trashed_at - timedelta(minutes=1)
    db.query(models.OsqueryNode).update({"trashed_at": plus_tard})
    db.commit()

    for _ in range(3):
        config(poste)
        reinscrire(plateforme, admin, poste)

    assert admin.get("/osquery/trash").json()[0]["trash"]["still_installed"] is True
    assert noeud(db).status == "trashed" and nature(db) == avant


def test_desinstalle_pendant_qu_il_etait_dans_la_corbeille(poste, admin, db):  # noqa: F811
    admin.post(adresse(db, "/trash"))
    retire(poste)
    reste = noeud(db).status

    assert reste == "trashed" and admin.post(adresse(db, "/restore")).json()["status"] == "uninstalled"


def test_supprime_pour_de_bon_il_ne_reste_que_l_historique(poste, admin, db):  # noqa: F811
    refuse = admin.delete(adresse(db))
    admin.post(adresse(db, "/trash"))
    supprime = admin.delete(adresse(db))

    assert refuse.status_code == 409 and supprime.status_code in (200, 204)
    assert noeud(db) is None and db.query(models.OsqueryResult).count() == 0
    assert nature(db)[-2:] == ["trashed", "forgotten"]


@pytest.mark.parametrize("role, ws, attendu", [("analyst", 1, 403), ("viewer", 1, 403), ("admin", 2, 404)])
def test_la_corbeille_est_a_l_administrateur_du_client(plateforme, poste, role, ws, attendu, db):  # noqa: F811
    autre = plateforme.api(role, ws)

    assert autre.post(adresse(db, "/trash")).status_code == attendu
    assert autre.post(adresse(db, "/restore")).status_code == attendu


def test_restaurer_un_appareil_hors_de_la_corbeille_est_refuse(poste, admin, db):  # noqa: F811
    assert admin.post(adresse(db, "/restore")).status_code == 409


# ── Suppression automatique ──────────────────────────────────────────────────

def vider(session_factory, db, apres, jours=30):
    horloge = FakeClock()
    horloge.now = lambda: noeud(db).trashed_at.replace(tzinfo=timezone.utc) + apres
    return TrashRetention(session_factory, horloge.now, jours).run_if_due()


@pytest.mark.parametrize("apres, jours, supprimes", [(timedelta(days=29), 30, 0), (timedelta(days=31), 30, 1), (timedelta(days=400), 0, 0)])
def test_la_corbeille_se_vide_apres_le_delai(session_factory, poste, admin, db, apres, jours, supprimes):  # noqa: F811
    admin.post(adresse(db, "/trash"))
    retire(poste)

    assert vider(session_factory, db, apres, jours) == supprimes
    assert (noeud(db) is None) == bool(supprimes)


def test_un_appareil_bloque_reste_dans_la_corbeille(session_factory, poste, admin, db):  # noqa: F811
    admin.post(adresse(db, "/block"))
    admin.post(adresse(db, "/trash"))

    assert vider(session_factory, db, timedelta(days=90)) == 0


# ── Journal ──────────────────────────────────────────────────────────────────

def test_les_nouvelles_actions_sont_au_catalogue_du_journal():
    from app.activity.catalog import ACTIONS

    for cle in (("POST", "/osquery/nodes/{node_id}/trash"), ("POST", "/osquery/nodes/{node_id}/restore"),
                ("GET", "/osquery/uninstallers/{platform}"), ("POST", "/osquery/shared/uninstaller")):
        assert cle in ACTIONS
