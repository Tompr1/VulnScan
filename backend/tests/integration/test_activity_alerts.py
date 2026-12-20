"""
Les alertes du journal : connexions refusées à répétition, super admin à une
nouvelle adresse ; chacune dite une fois, notée au journal et envoyée aux
canaux réglés dans Root, dont les secrets ne ressortent jamais.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import main
from app.activity.alerts import AlertChannels, ChannelAlertSender, deliver_alerts
from app.activity.watch import ActivityWatch
from app.api.deps import get_db
from app.api.routes_activity_alerts import get_test_sender
from app.core.auth import sign_jwt
from app.core.config import settings
from app.core.crypto import decrypt_str, encrypt_str
from app.core.sessions import UserSessions
from app.db import models

pytestmark = pytest.mark.integration

MIDI = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
EMAIL = {"smtp_host": "smtp.msp.example", "smtp_user": "v0cday", "smtp_pass": "s3cret-smtp", "to_email": "soc@msp.example"}


class Canal:
    def __init__(self, resultat=None):
        self.envois, self.resultat = [], resultat if resultat is not None else {"email": True}

    def send(self, alerts):
        self.envois.append(list(alerts))
        return self.resultat


@pytest.fixture
def monde(session_factory, db):
    db.add_all([models.User(id=1, email="Root@msp.example", password_hash="x", is_global_admin=True),
                models.User(id=2, email="tech@msp.example", password_hash="x")])
    db.commit()
    heure, canal = [MIDI], Canal()
    return ActivityWatch(session_factory, canal, lambda: heure[0]), canal, heure


def refus(db, compte, fois=1, ip="198.51.100.7", il_y_a=timedelta(minutes=1), status=401):
    for _ in range(fois):
        db.add(models.AuditLog(event="session.login", action="POST /auth/login", outcome="denied", status_code=status,
                               resource=compte, ip=ip, created_at=MIDI - il_y_a))
    db.commit()


def connexion(db, ip, il_y_a, user_id=1, lieu=None):
    debut = MIDI - il_y_a
    nom = f"s{db.query(models.UserSession).count()}"
    db.add(models.UserSession(id=nom, user_id=user_id, email="Root@msp.example", ip=ip, location=lieu, user_agent="Firefox",
                              started_at=debut, last_seen_at=debut, expires_at=debut + timedelta(hours=12)))
    db.commit()
    return nom


def textes(alertes):
    return [a.text for a in alertes]


# ── Connexions refusées à répétition ─────────────────────────────────────────

def test_cinq_refus_sur_un_compte_levent_une_seule_alerte_notee_et_envoyee(monde, db):
    surveillance, canal, _ = monde
    refus(db, "tech@msp.example", 4)
    assert surveillance.check() == []

    refus(db, "TECH@msp.example", 1, status=429)

    assert textes(surveillance.check()) == ["5 refused sign-ins in 15 minutes on tech@msp.example, from 198.51.100.7"]
    assert surveillance.check() == [] and len(canal.envois) == 1
    ligne = db.query(models.AuditLog).filter_by(event="alert.sign_in_failures").one()
    assert (ligne.actor_email, ligne.resource, ligne.resource_id, ligne.outcome) == ("system", "tech@msp.example", "2", "success")
    assert json.loads(ligne.details_json)["sent_to"] == ["email"]


def test_des_refus_etales_ou_sans_mauvais_mot_de_passe_n_alertent_pas(monde, db):
    surveillance, *_ = monde
    refus(db, "tech@msp.example", 4)
    refus(db, "tech@msp.example", 4, il_y_a=timedelta(minutes=16))
    refus(db, "sans-droit@msp.example", 6, status=403)

    assert surveillance.check() == []


def test_une_attaque_qui_dure_est_redite_six_heures_plus_tard(monde, db):
    surveillance, _, heure = monde
    refus(db, "tech@msp.example", 5)
    assert len(surveillance.check()) == 1
    # La ligne de l'alerte porte l'heure réelle : la dater de midi.
    db.query(models.AuditLog).filter_by(event="alert.sign_in_failures").update({"created_at": MIDI})
    db.commit()

    for heures, attendu in ((5, 0), (7, 1)):
        heure[0] = MIDI + timedelta(hours=heures)
        refus(db, "tech@msp.example", 5, il_y_a=-timedelta(hours=heures) + timedelta(minutes=1))
        assert len(surveillance.check()) == attendu


def test_des_essais_sur_plusieurs_comptes_designent_l_adresse_sans_citer_les_noms(monde, db):
    surveillance, canal, _ = monde
    for nom in ("a@x.example", "<http://piege|b>@x.example", "tech@msp.example", "c@x.example", "d@x.example"):
        refus(db, nom)

    [alerte] = surveillance.check()

    assert alerte.text == "5 refused sign-ins in 15 minutes from 198.51.100.7, on 5 account names"
    assert "<http://piege|b>@x.example" in alerte.details["names_tried"]


def test_un_compte_attaque_de_partout_le_dit_une_fois(monde, db):
    surveillance, *_ = monde
    for i in range(6):
        refus(db, "tech@msp.example", 1, ip=f"198.51.100.{i}")

    assert textes(surveillance.check()) == ["6 refused sign-ins in 15 minutes on tech@msp.example, from 6 addresses"]


# ── Super admin à une nouvelle adresse ───────────────────────────────────────

def test_un_super_admin_a_une_nouvelle_adresse_est_signale_avec_sa_session(monde, db):
    surveillance, canal, _ = monde
    connexion(db, "203.0.113.9", timedelta(days=30))
    nouvelle = connexion(db, "192.0.2.44", timedelta(minutes=2), lieu="Lyon, France")

    assert textes(surveillance.check()) == ["Super admin Root@msp.example signed in from a new address: 192.0.2.44 (Lyon, France)"]
    assert surveillance.check() == []
    ligne = db.query(models.AuditLog).filter_by(event="alert.new_address").one()
    assert (ligne.session_id, ligne.ip, ligne.location) == (nouvelle, "192.0.2.44", "Lyon, France")


@pytest.mark.parametrize("avant, apres", [
    ("203.0.113.9", "203.0.113.9"),
    ("2001:db8:1:2:aaaa::1", "2001:db8:1:2:bbbb::9"),  # même réseau : l'adresse IPv6 change chaque jour
    ("203.0.113.9", "unknown"),
    (None, "203.0.113.9"),  # première connexion : rien à comparer
    ("unknown", "203.0.113.9"),
])
def test_une_adresse_connue_inconnaissable_ou_la_premiere_n_alerte_pas(monde, db, avant, apres):
    surveillance, *_ = monde
    if avant:
        connexion(db, avant, timedelta(days=3))
    connexion(db, apres, timedelta(minutes=2))

    assert surveillance.check() == []


def test_l_adresse_d_un_compte_ordinaire_n_est_pas_surveillee(monde, db):
    surveillance, *_ = monde
    connexion(db, "203.0.113.9", timedelta(days=3), user_id=2)
    connexion(db, "192.0.2.44", timedelta(minutes=2), user_id=2)

    assert surveillance.check() == []


# ── Envoi ────────────────────────────────────────────────────────────────────

def test_un_canal_en_panne_est_dit_au_journal_et_n_arrete_pas_les_autres(monde, session_factory, db):
    canaux = AlertChannels(db, encrypt_str, decrypt_str)
    canaux.save("email", True, EMAIL)
    canaux.save("slack", True, {"webhook_url": "https://hooks.example/T/B"})
    canaux.save("teams", False, {"webhook_url": "https://teams.example/x"})
    envoyes = []

    def livrer(provider, config, alerts, url):
        if provider == "email":
            raise OSError("smtp en panne")
        envoyes.append((provider, config, url))
        return True

    refus(db, "tech@msp.example", 5)
    ActivityWatch(session_factory, ChannelAlertSender(session_factory, encrypt_str, decrypt_str, "https://soc/#/root/activity", livrer),
                  lambda: MIDI).check()

    assert envoyes == [("slack", {"webhook_url": "https://hooks.example/T/B"}, "https://soc/#/root/activity")]
    ligne = db.query(models.AuditLog).filter_by(event="alert.sign_in_failures").one()
    details = json.loads(ligne.details_json)
    assert (ligne.outcome, details["sent_to"], details["not_sent_to"]) == ("failed", ["slack"], ["email"])


@pytest.mark.parametrize("provider, fonction", [
    ("email", "send_email_notification"), ("slack", "send_slack_notification"),
    ("teams", "send_teams_notification"), ("webhook", "send_webhook_notification"),
])
def test_chaque_canal_recoit_l_alerte_et_le_lien(monde, db, monkeypatch, provider, fonction):
    recu = []
    monkeypatch.setattr(f"app.scanner.notifier.{fonction}", lambda config, *message: recu.append(str(message)) or True)
    refus(db, "tech@msp.example", 5)
    alertes = monde[0].check()

    assert deliver_alerts(provider, {}, alertes, "https://soc/#/root/activity") is True
    assert "5 refused sign-ins" in recu[0] and "https://soc/#/root/activity" in recu[0]


# ── Réglage des canaux ───────────────────────────────────────────────────────

@pytest.fixture
def http(session_factory, workspace, monkeypatch):
    monkeypatch.setattr(main, "SessionLocal", session_factory)
    monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:1/0")

    def test_db():
        with session_factory() as s:
            yield s

    main.app.dependency_overrides[get_db] = test_db
    yield TestClient(main.app)
    for cle in (get_db, get_test_sender):
        main.app.dependency_overrides.pop(cle, None)


def entetes(db, super_admin):
    user = models.User(email=f"u{super_admin}@msp.example", password_hash="x", is_global_admin=super_admin)
    db.add(user)
    db.flush()
    db.add(models.AccessGrant(user_id=user.id, workspace_id=1, role="admin"))
    session = UserSessions(db).open(user, "203.0.113.9", None, "Firefox")
    db.commit()
    jeton = sign_jwt({"ws": None if super_admin else 1, "uid": user.id, "sub": user.email, "role": "admin", "sid": session.id})
    return {"Authorization": f"Bearer {jeton}"}


@pytest.fixture
def root(http, db):
    http.headers.update(entetes(db, True))
    return http


def canal(http, provider="email"):
    return next(c for c in http.get("/activity/alert-channels").json() if c["provider"] == provider)


def regler(http, config, provider="email", enabled=True):
    return http.put(f"/activity/alert-channels/{provider}", json={"enabled": enabled, "config": config})


def test_un_admin_de_client_ne_voit_ni_ne_regle_les_canaux(http, db):
    h = entetes(db, False)

    assert http.get("/activity/alert-channels", headers=h).status_code == 403
    assert http.put("/activity/alert-channels/email", headers=h, json={"config": EMAIL}).status_code == 403
    assert http.delete("/activity/alert-channels/email", headers=h).status_code == 403
    assert http.post("/activity/alert-channels/email/test", headers=h).status_code == 403


def test_un_secret_est_chiffre_jamais_rendu_ni_note_et_garde_si_omis(root, db):
    reponse = regler(root, EMAIL)

    assert reponse.status_code == 200 and reponse.json()["secrets_set"] == ["smtp_pass"]
    regler(root, {**EMAIL, "smtp_pass": "", "to_email": "astreinte@msp.example"})
    assert AlertChannels(db, encrypt_str, decrypt_str).enabled()["email"]["smtp_pass"] == "s3cret-smtp"
    assert canal(root)["config"]["to_email"] == "astreinte@msp.example"
    partout = json.dumps([root.get("/activity/alert-channels").text, *[r.value_json for r in db.query(models.PlatformSetting)],
                          *[r.details_json for r in db.query(models.AuditLog)]])
    assert "s3cret-smtp" not in partout
    ligne = db.query(models.AuditLog).filter_by(event="alert_channel.saved").order_by(models.AuditLog.id.desc()).first()
    assert json.loads(ligne.details_json)["changes"] == {"to_email": {"from": "soc@msp.example", "to": "astreinte@msp.example"}}


def test_changer_de_serveur_exige_de_ressaisir_le_mot_de_passe(root):
    regler(root, EMAIL)

    refuse = regler(root, {**EMAIL, "smtp_host": "ailleurs.example", "smtp_pass": ""})

    assert refuse.status_code == 422 and "again" in refuse.json()["detail"]
    assert canal(root)["config"]["smtp_host"] == "smtp.msp.example"
    assert regler(root, {**EMAIL, "smtp_host": "ailleurs.example"}).status_code == 200


@pytest.mark.parametrize("provider, config", [
    ("email", {"smtp_host": "smtp.example"}), ("email", {**EMAIL, "to_email": "pas une adresse"}),
    ("email", {**EMAIL, "smtp_port": 0.5}), ("email", {**EMAIL, "smtp_port": 70000}),
    ("email", {**EMAIL, "smtp_user": "a\nBcc: b@x.example"}), ("email", {**EMAIL, "smtp_user": ""}),
    ("slack", {}), ("slack", {"webhook_url": "file:///etc/passwd"}), ("webhook", {"secret": "x"}),
])
def test_un_reglage_incomplet_ou_invalide_est_refuse(root, provider, config):
    assert regler(root, config, provider).status_code == 422
    assert canal(root, provider)["configured"] is False


def test_un_canal_inconnu_ou_absent_est_introuvable(root):
    assert regler(root, {}, "pigeon").status_code == 404
    assert root.delete("/activity/alert-channels/email").status_code == 404
    assert root.post("/activity/alert-channels/email/test").status_code == 404


def test_le_message_d_essai_part_avec_le_reglage_enregistre_et_dit_son_echec(root):
    recus = []
    main.app.dependency_overrides[get_test_sender] = lambda: lambda p, c: recus.append((p, c["webhook_url"])) or len(recus) == 1
    regler(root, {"webhook_url": "https://hooks.example/T/B"}, "slack")

    assert root.post("/activity/alert-channels/slack/test").status_code == 200
    assert root.post("/activity/alert-channels/slack/test").status_code == 502
    assert recus == [("slack", "https://hooks.example/T/B")] * 2


def test_retirer_un_canal_oublie_son_secret(root, db):
    regler(root, {"webhook_url": "https://hooks.example/T/B"}, "slack")

    assert root.delete("/activity/alert-channels/slack").status_code == 200
    assert canal(root, "slack") == {"provider": "slack", "configured": False, "enabled": False, "config": {}, "secrets_set": []}


def test_une_cle_de_chiffrement_changee_ne_bloque_ni_la_page_ni_la_surveillance(root, session_factory, db):
    regler(root, EMAIL)

    def illisible(_):
        raise ValueError("clé changée")

    assert AlertChannels(db, encrypt_str, illisible).enabled() == {}
    assert ChannelAlertSender(session_factory, encrypt_str, illisible).send([]) == {}


def test_filtrer_un_compte_montre_aussi_ses_alertes(root, session_factory, db):
    db.add(models.User(email="tech@msp.example", password_hash="x"))
    refus(db, "tech@msp.example", 5)
    ActivityWatch(session_factory, Canal(), lambda: MIDI).check()

    lignes = root.get("/activity", params={"user": "tech@msp.example", "category": "alert"}).json()["items"]

    assert [(l["label"], l["resource"]) for l in lignes] == [("Repeated refused sign-ins", "tech@msp.example")]
    assert root.get("/activity/choices").json()["keep_days"] == 365
