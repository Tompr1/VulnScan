"""
Ce que la plateforme demande aux appareils et comment elle lit leurs
réponses : configuration, instantanés, résumé de l'appareil, logiciels.
"""
from datetime import datetime, timedelta, timezone

import pytest

from app.osquery import collection
from app.osquery.collection import (
    ENCRYPTED, MAX_ROWS, MAX_VALUE, NOT_ENCRYPTED, QUERIES, UNKNOWN, agent_config, connectivity, extensions, last_error,
    latest_snapshots, missing_queries, software, summarize,
)

MAINTENANT = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def instantane(nom, lignes, quand=MAINTENANT):
    return {"name": nom, "action": "snapshot", "snapshot": lignes, "unixTime": int(quand.timestamp()),
            "hostIdentifier": "hote"}


# ── Configuration ────────────────────────────────────────────────────────────

def test_un_appareil_en_attente_ne_recoit_aucune_requete():
    assert agent_config(active=False, interval_seconds=3600) == {"schedule": {}}


def test_un_appareil_actif_recoit_chaque_requete_en_instantane():
    planning = agent_config(active=True, interval_seconds=3600)["schedule"]

    assert set(planning) == {q.name for q in QUERIES}
    assert all(e["snapshot"] is True and e["interval"] == 3600 for e in planning.values())


def test_les_requetes_propres_a_un_systeme_portent_leur_plateforme():
    planning = agent_config(active=True, interval_seconds=3600)["schedule"]

    assert planning["v0_programs"]["platform"] == "windows"
    assert planning["v0_apps"]["platform"] == "darwin"
    assert planning["v0_deb_packages"]["platform"] == "linux"
    assert "platform" not in planning["v0_os_version"]


def test_l_intervalle_ne_descend_pas_sous_une_minute():
    planning = agent_config(active=True, interval_seconds=5)["schedule"]

    assert {e["interval"] for e in planning.values()} == {60}


def test_les_extensions_de_navigateur_sont_lues_pour_chaque_utilisateur():
    # Sans jointure sur users, osquery ne lit que le profil de son propre compte.
    planning = agent_config(active=True, interval_seconds=3600)["schedule"]

    for nom in ("v0_chrome_extensions", "v0_firefox_addons", "v0_safari_extensions"):
        assert "CROSS JOIN" in planning[nom]["query"] and "USING (uid)" in planning[nom]["query"]


def test_les_requetes_attendues_partent_a_la_minute_les_autres_au_rythme_normal():
    planning = agent_config(active=True, interval_seconds=3600, awaited={"v0_programs"})["schedule"]

    assert planning.pop("v0_programs")["interval"] == 60
    assert {e["interval"] for e in planning.values()} == {3600}


def test_un_appareil_en_attente_ne_recoit_rien_meme_si_des_requetes_sont_attendues():
    assert agent_config(active=False, interval_seconds=3600, awaited={"v0_programs"}) == {"schedule": {}}


@pytest.mark.parametrize("plateforme, logiciels", [
    ("windows", {"v0_programs"}), ("darwin", {"v0_apps"}), ("ubuntu", {"v0_deb_packages", "v0_rpm_packages"}),
    ("rhel", {"v0_deb_packages", "v0_rpm_packages"}),
    (None, {"v0_programs", "v0_apps", "v0_deb_packages", "v0_rpm_packages"}),
])
def test_on_n_attend_d_un_appareil_que_les_requetes_de_son_systeme(plateforme, logiciels):
    assert {q.name for q in missing_queries(plateforme, (), (collection.SOFTWARE,))} == logiciels


def test_une_requete_deja_recue_n_est_plus_attendue():
    noms = {q.name for q in missing_queries("windows", {"v0_programs"})}

    assert "v0_programs" not in noms and "v0_os_version" in noms


# ── Lecture des résultats ────────────────────────────────────────────────────

def test_seul_le_plus_recent_instantane_de_chaque_requete_est_garde():
    lot = [
        instantane("v0_os_version", [{"version": "ancienne"}], MAINTENANT - timedelta(hours=2)),
        instantane("v0_os_version", [{"version": "recente"}], MAINTENANT - timedelta(hours=1)),
        instantane("v0_kernel", [{"version": "6.8"}]),
    ]

    retenus = latest_snapshots(lot, MAINTENANT)

    assert retenus["v0_os_version"].rows == [{"version": "recente"}]
    assert retenus["v0_os_version"].collected_at == MAINTENANT - timedelta(hours=1)
    assert set(retenus) == {"v0_os_version", "v0_kernel"}


def test_une_requete_inconnue_ou_un_resultat_differentiel_est_ignore():
    lot = [
        instantane("requete_inventee", [{"x": "1"}]),
        {"name": "v0_apps", "action": "added", "columns": {"name": "x"}},
        "pas du json",
        42,
    ]

    assert latest_snapshots(lot, MAINTENANT) == {}
    assert latest_snapshots("pas une liste", MAINTENANT) == {}


def test_une_ligne_envoyee_comme_texte_json_est_lue():
    import json
    lot = [json.dumps(instantane("v0_kernel", [{"version": "6.8"}]))]

    assert latest_snapshots(lot, MAINTENANT)["v0_kernel"].rows == [{"version": "6.8"}]


def test_les_valeurs_et_les_lignes_sont_coupees_a_la_taille_permise():
    lignes = [{"name": "x" * (MAX_VALUE + 50), "version": None, "n": 3}] + [{"name": "y"}] * MAX_ROWS

    retenu = latest_snapshots([instantane("v0_apps", lignes)], MAINTENANT)["v0_apps"]

    assert len(retenu.rows) == MAX_ROWS and retenu.truncated
    assert retenu.rows[0] == {"name": "x" * MAX_VALUE, "version": "", "n": "3"}


def test_les_caracteres_de_controle_sont_retires():
    retenu = latest_snapshots([instantane("v0_kernel", [{"version": "6.8\x1b[31m\n"}])], MAINTENANT)["v0_kernel"]

    assert retenu.rows == [{"version": "6.8[31m"}]


@pytest.mark.parametrize("date", [None, "abc", 10**15, int((MAINTENANT + timedelta(days=1)).timestamp()),
                                  int((MAINTENANT - timedelta(days=90)).timestamp())])
def test_une_date_absente_ou_invraisemblable_est_remplacee_par_l_heure_d_arrivee(date):
    entree = {**instantane("v0_kernel", []), "unixTime": date}

    assert latest_snapshots([entree], MAINTENANT)["v0_kernel"].collected_at == MAINTENANT


def test_seule_la_derniere_erreur_des_journaux_d_etat_est_gardee():
    journaux = [
        {"severity": "0", "message": "information"},
        {"severity": "2", "message": "Error executing scheduled query v0_apps: no such table"},
        {"severity": "1", "message": "avertissement"},
        {"severity": "2", "message": "Error executing scheduled query v0_kernel"},
        {"severity": "x", "message": "illisible"},
    ]

    assert last_error(journaux) == "Error executing scheduled query v0_kernel"
    assert last_error([{"severity": "1", "message": "avertissement"}]) is None
    assert last_error(None) is None


# ── Résumé de l'appareil ─────────────────────────────────────────────────────

WINDOWS = {
    "v0_os_version": [{"name": "Microsoft Windows 11 Pro", "version": "10.0.26100", "build": "26100",
                       "platform": "windows", "arch": "64-bit"}],
    "v0_windows_build": [{"name": "CurrentBuild", "data": "26100"}, {"name": "UBR", "data": "2605"},
                         {"name": "DisplayVersion", "data": "24H2"}],
    "v0_system_info": [{"hostname": "PC-COMPTA-01", "hardware_serial": "5CG1234XYZ", "hardware_vendor": "HP",
                        "hardware_model": "EliteBook 840"}],
    "v0_disk_windows": [{"drive_letter": "C:", "protection_status": "1"}, {"drive_letter": "D:", "protection_status": "0"}],
}


def test_le_build_windows_exact_vient_du_registre():
    resume = summarize(WINDOWS)

    assert (resume.os_build, resume.os_release) == ("26100.2605", "24H2")
    assert (resume.hostname, resume.hardware_serial, resume.hardware_model) == ("PC-COMPTA-01", "5CG1234XYZ", "HP EliteBook 840")


def test_bitlocker_compte_pour_le_disque_systeme():
    assert summarize(WINDOWS).disk_encryption == ENCRYPTED
    sans = {**WINDOWS, "v0_disk_windows": [{"drive_letter": "C:", "protection_status": "0"},
                                           {"drive_letter": "D:", "protection_status": "1"}]}
    assert summarize(sans).disk_encryption == NOT_ENCRYPTED


def test_filevault_indique_le_chiffrement_d_un_mac():
    actif = {"v0_disk_macos": [{"name": "/dev/disk3s1", "encrypted": "1", "filevault_status": "on"}]}
    inactif = {"v0_disk_macos": [{"name": "/dev/disk3s1", "encrypted": "0", "filevault_status": "off"}]}

    assert summarize(actif).disk_encryption == ENCRYPTED
    assert summarize(inactif).disk_encryption == NOT_ENCRYPTED


def test_filevault_actif_sur_le_volume_de_donnees_suffit():
    # Relevé réel (Mac du lab) : un volume par ligne, seul Data est chiffré.
    volumes = {"v0_disk_macos": [
        {"name": "/dev/disk3s2", "encrypted": "0", "filevault_status": "off"},
        {"name": "/dev/disk3s5", "encrypted": "1", "filevault_status": "on", "type": "APFS Encryption"},
        {"name": "/dev/disk3s6", "encrypted": "0", "filevault_status": "off"},
    ]}

    assert summarize(volumes).disk_encryption == ENCRYPTED


def test_sans_les_droits_root_filevault_reste_inconnu():
    sans_root = {"v0_disk_macos": [{"name": "/dev/disk0", "encrypted": "0", "filevault_status": "unknown"}]}

    assert summarize(sans_root).disk_encryption == UNKNOWN


def test_le_chiffrement_linux_se_lit_sur_le_disque_de_la_racine():
    luks = {"v0_disk_linux": [{"path": "/", "name": "/dev/dm-0", "encrypted": "1", "type": "crypto_LUKS"}]}
    clair = {"v0_disk_linux": [{"path": "/", "name": "/dev/sda2", "encrypted": "0"}]}
    conteneur = {"v0_disk_linux": [{"path": "/", "device": "overlay", "name": "", "encrypted": ""}]}

    assert summarize(luks).disk_encryption == ENCRYPTED
    assert summarize(clair).disk_encryption == NOT_ENCRYPTED
    assert summarize(conteneur).disk_encryption == UNKNOWN


def test_sans_instantane_de_chiffrement_la_colonne_reste_inchangee():
    resume = summarize({"v0_kernel": [{"version": "6.8.0-51-generic"}]})

    assert resume.columns() == {"kernel_version": "6.8.0-51-generic"}


def test_le_build_de_macos_et_le_nom_de_code_de_linux_sont_gardes():
    mac = summarize({"v0_os_version": [{"name": "macOS", "version": "15.2", "build": "24C101", "platform": "darwin"}]})
    ubuntu = summarize({"v0_os_version": [{"name": "Ubuntu", "version": "24.04.1 LTS", "codename": "noble", "build": ""}]})

    assert (mac.os_build, mac.platform) == ("24C101", "darwin")
    assert (ubuntu.os_build, ubuntu.os_release) == (None, "noble")


# ── Logiciels et extensions ──────────────────────────────────────────────────

def test_les_logiciels_de_chaque_systeme_forment_une_seule_liste_triee():
    liste = software({
        "v0_programs": [{"name": "7-Zip", "version": "24.08", "publisher": "Igor Pavlov"}],
        "v0_apps": [{"name": "Firefox.app", "bundle_short_version": "133.0", "bundle_identifier": "org.mozilla.firefox"}],
        "v0_deb_packages": [{"name": "openssl", "version": "3.0.13-0ubuntu3.4", "arch": "arm64", "status": "install ok installed"}],
        "v0_rpm_packages": [{"name": "bash", "version": "5.2.26", "release": "3.fc40", "epoch": "", "arch": "x86_64"}],
    })

    assert [(i["kind"], i["name"], i["version"]) for i in liste] == [
        ("Windows program", "7-Zip", "24.08"), ("rpm package", "bash", "5.2.26-3.fc40"),
        ("macOS app", "Firefox.app", "133.0"), ("deb package", "openssl", "3.0.13-0ubuntu3.4")]


def test_un_paquet_deb_desinstalle_n_est_pas_un_logiciel_installe():
    liste = software({"v0_deb_packages": [
        {"name": "ancien", "version": "1", "status": "deinstall ok config-files"},
        {"name": "present", "version": "2", "status": "install ok installed"},
    ]})

    assert [i["name"] for i in liste] == ["present"]


def test_l_epoque_rpm_precede_la_version():
    liste = software({"v0_rpm_packages": [{"name": "openssl", "version": "3.2.2", "release": "9.el10", "epoch": "1"}]})

    assert liste[0]["version"] == "1:3.2.2-9.el10"


def test_les_extensions_de_chaque_navigateur_avec_leur_utilisateur():
    liste = extensions({
        "v0_chrome_extensions": [{"username": "alice", "browser_type": "edge", "name": "uBlock Origin",
                                  "identifier": "odfafepnkmbhccpbejgmiehpchacaeak", "version": "1.61.0", "profile": "Default"}],
        "v0_firefox_addons": [{"username": "bob", "name": "Thème sombre", "type": "theme", "version": "1"},
                              {"username": "bob", "name": "Bitwarden", "type": "extension", "identifier": "bw", "version": "2024.12"}],
        "v0_safari_extensions": [{"username": "carol", "name": "1Password", "identifier": "com.1password", "version": "8"}],
    })

    assert [(i["browser"], i["name"], i["user"]) for i in liste] == [
        ("safari", "1Password", "carol"), ("firefox", "Bitwarden", "bob"), ("edge", "uBlock Origin", "alice")]


# ── En ligne ou silencieux ───────────────────────────────────────────────────

def test_un_appareil_est_silencieux_passe_le_delai_de_contact():
    assert connectivity(None, MAINTENANT) == "never"
    assert connectivity(MAINTENANT - collection.ONLINE_WINDOW + timedelta(seconds=1), MAINTENANT) == "online"
    assert connectivity(MAINTENANT - collection.ONLINE_WINDOW, MAINTENANT) == "silent"
    assert connectivity((MAINTENANT - timedelta(minutes=1)).replace(tzinfo=None), MAINTENANT) == "online"


@pytest.mark.parametrize("fichier, attendue", [
    ("openssl-3.0.7-27.el9.src.rpm", "openssl (3.0.7-27.el9)"), ("python3.12-pip-23.2.1-4.el9.src.rpm", "python3.12-pip (23.2.1-4.el9)"),
    ("(none)", ""), ("", ""), (None, ""),
])
def test_le_paquet_source_rpm_est_ecrit_comme_celui_de_dpkg(fichier, attendue):
    [paquet] = software({"v0_rpm_packages": [{"name": "x", "version": "1", "release": "1", "source": fichier}]})

    assert paquet["source"] == attendue


def test_les_cles_de_signature_rpm_ne_sont_pas_des_logiciels():
    assert software({"v0_rpm_packages": [{"name": "gpg-pubkey", "version": "fd431d51", "release": "4ae0493b"}]}) == []
