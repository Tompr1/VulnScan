"""Contexte métier suggéré à partir de ce que v0cday sait déjà : ports
ouverts, noms, façon de scanner, système et utilisateur d'un appareil,
rôles d'un compte. Une criticité 4 ou 5 attend une personne."""

import pytest

from app.business_context.domain import ContextStatus, Environment, Exposure
from app.business_context.inference import (
    AccountFacts,
    AccountRole,
    DeviceFacts,
    TargetFacts,
    account_roles,
    is_single_host,
    open_ports_in,
    suggest_for_account,
    suggest_for_device,
    suggest_for_target,
)

ADMIN_GLOBAL = AccountRole("Global Administrator", "62e90394-69f5-4237-9190-012177145e10")
ADMIN_EXCHANGE = AccountRole("Exchange Administrator", "29232cdf-9323-42fd-ade2-1d097af3e4de")
ADMIN_UTILISATEURS = AccountRole("User Administrator", "fe930be7-5e62-47db-91af-98c3a49a38b1")
LECTEUR = AccountRole("Global Reader", "f2ef992c-3afb-46b9-b7cf-a126ee74c451")


def cible(target="10.0.0.5", ports=(), alias=None, externe=False):
    return suggest_for_target(TargetFacts(target, alias, frozenset(ports), externe))


# ── Cibles : ports ────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("ports", "criticite", "raison"),
    [
        ((53, 88, 389, 445), 5, "Ports 88 (Kerberos), 389 (LDAP) open: looks like a domain controller."),
        ((88, 3268), 5, "Ports 88 (Kerberos), 3268 (Global Catalog) open: looks like a domain controller."),
        ((443, 902), 5, "Port 902 (VMware ESXi) open: looks like a hypervisor or its management."),
        ((8006,), 5, "Port 8006 (Proxmox VE) open: looks like a hypervisor or its management."),
        ((9392,), 5, "Port 9392 (Veeam) open: looks like a backup server."),
        ((22, 5432), 4, "Port 5432 (PostgreSQL) open: looks like a database server."),
        ((1433, 1521), 4, "Ports 1433 (SQL Server), 1521 (Oracle) open: looks like a database server."),
        ((25, 993), 4, "Ports 25 (SMTP), 993 (IMAPS) open: looks like a mail server."),
        ((9100,), 2, "Port 9100 (raw printing) open: looks like a printer."),
    ],
)
def test_les_ports_ouverts_trahissent_le_role_d_une_cible(ports, criticite, raison):
    suggestion = cible(ports=ports)

    assert suggestion.values.criticality == criticite
    assert suggestion.reasons == (raison,)


@pytest.mark.parametrize("ports", [(88,), (389, 636), (25,), (22, 80, 443), (445, 3389), ()])
def test_des_ports_sans_role_clair_ne_suggerent_rien(ports):
    assert cible(ports=ports) is None


def test_seul_le_role_le_plus_critique_est_retenu_et_explique():
    suggestion = cible(ports=(88, 389, 5432, 9100))

    assert suggestion.values.criticality == 5
    assert suggestion.reasons == ("Ports 88 (Kerberos), 389 (LDAP) open: looks like a domain controller.",)


def test_plusieurs_roles_au_meme_niveau_sont_tous_expliques():
    suggestion = cible(ports=(88, 389, 902))

    assert len(suggestion.reasons) == 2


# ── Cibles : noms ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    ("target", "alias", "criticite"),
    [
        ("srv-dc01.corp.local", None, 5),
        ("10.0.0.9", "AD principal", 5),
        ("https://vcenter.corp.local/ui", None, 5),
        ("esxi03:443", None, 5),
        ("veeamprod.corp.local", None, 5),
        ("10.0.0.9", "SQL compta", 4),
        ("fw-siege.corp.local", None, 4),
        ("fortigate-60f", None, 4),
    ],
)
def test_le_nom_ou_l_alias_trahit_le_role(target, alias, criticite):
    assert cible(target, alias=alias).values.criticality == criticite


@pytest.mark.parametrize("target", ["advantage.corp.local", "adm-poste12", "dcim.corp.local", "sqlite-tools", "www.exemple.fr"])
def test_un_mot_qui_ne_fait_que_ressembler_ne_suggere_rien(target):
    assert cible(target) is None


def test_le_nom_d_une_adresse_n_est_pas_lu_comme_un_nom():
    assert cible("10.0.0.88") is None


def test_l_alias_egal_au_nom_d_hote_ne_compte_qu_une_fois():
    assert cible("srv-dc01", alias="SRV-DC01").reasons == ('Its name "srv-dc01" suggests a domain controller.',)


# ── Cibles : exposition et environnement ──────────────────────────────────────

def test_une_adresse_publique_est_exposee_a_internet_et_s_applique_sans_validation():
    suggestion = cible("51.15.20.30")

    assert (suggestion.values.exposure, suggestion.values.criticality) == (Exposure.INTERNET, None)
    assert suggestion.reasons == ("Public address 51.15.20.30: reachable from the internet.",)
    assert suggestion.status is ContextStatus.VALIDATED


@pytest.mark.parametrize("target", ["100.64.0.5", "51.15.0.0/16", "fd00::dc"])
def test_une_adresse_partagee_une_plage_ou_une_adresse_v6_ne_suggerent_rien(target):
    assert cible(target) is None


def test_une_cible_scannee_en_externe_est_exposee_a_internet():
    suggestion = cible("extranet.client.fr", externe=True)

    assert suggestion.values.exposure is Exposure.INTERNET
    assert suggestion.reasons == ("Scanned as an external (internet-facing) target.",)


@pytest.mark.parametrize("target", ["10.0.0.5", "192.168.1.1", "intranet.corp.local", "fd00::1"])
def test_une_adresse_privee_scannee_en_interne_n_a_pas_d_exposition_suggeree(target):
    assert cible(target) is None


@pytest.mark.parametrize(
    ("target", "environnement"),
    [("erp-test.corp.local", Environment.TEST), ("dev01", Environment.TEST), ("lab-reseau", Environment.TEST),
     ("erp-preprod.corp.local", Environment.STAGING), ("rec-paie", Environment.STAGING),
     ("uat.client.fr", Environment.STAGING)],
)
def test_le_nom_trahit_un_environnement_hors_production(target, environnement):
    suggestion = cible(target)

    assert suggestion.values.environment is environnement
    assert suggestion.status is ContextStatus.VALIDATED


def test_un_seul_environnement_est_retenu_celui_du_nom_d_hote():
    suggestion = cible("erp-test.corp.local", alias="ERP preprod")

    assert suggestion.values.environment is Environment.TEST
    assert suggestion.reasons == ('Its name "erp-test.corp.local" suggests a test environment.',)


@pytest.mark.parametrize("target", ["devices.corp.local", "records.corp.local", "latest.corp.local"])
def test_un_debut_de_mot_court_ne_suffit_pas_pour_l_environnement(target):
    assert cible(target) is None


def test_role_exposition_et_environnement_se_cumulent():
    suggestion = cible("db-test.client.fr", ports=(5432,), externe=True)

    assert (suggestion.values.criticality, suggestion.values.exposure, suggestion.values.environment) == (
        4, Exposure.INTERNET, Environment.TEST,
    )
    assert len(suggestion.reasons) == 4
    assert suggestion.status is ContextStatus.SUGGESTED


# ── Appareils et comptes ──────────────────────────────────────────────────────

def test_un_serveur_gere_par_intune_est_suggere_a_4():
    suggestion = suggest_for_device(DeviceFacts("SRV-APP", "Windows Server 2022"))

    assert suggestion.values.criticality == 4
    assert suggestion.reasons == ("Runs Windows Server 2022: a server, not a workstation.",)
    assert suggestion.status is ContextStatus.SUGGESTED


def test_le_poste_d_un_administrateur_est_suggere_a_4():
    suggestion = suggest_for_device(DeviceFacts("PC-12", "Windows", "it@client.fr", (ADMIN_GLOBAL, LECTEUR)))

    assert suggestion.values.criticality == 4
    assert suggestion.reasons == ("Its user it@client.fr holds Global Administrator: an administrator's device.",)


def test_un_poste_ordinaire_ne_suggere_rien():
    assert suggest_for_device(DeviceFacts("PC-13", "Windows", "compta@client.fr", (LECTEUR,))) is None
    assert suggest_for_device(DeviceFacts("iPhone", "iOS")) is None


def test_un_administrateur_global_peut_prendre_tout_le_tenant():
    suggestion = suggest_for_account(AccountFacts((ADMIN_GLOBAL, ADMIN_EXCHANGE)))

    assert suggestion.values.criticality == 5
    assert suggestion.reasons == ("Holds Global Administrator: can take over the whole tenant.",)


def test_un_autre_role_privilegie_est_suggere_a_4():
    suggestion = suggest_for_account(AccountFacts((ADMIN_UTILISATEURS, ADMIN_EXCHANGE, LECTEUR)))

    assert suggestion.values.criticality == 4
    assert suggestion.reasons == (
        "Holds Exchange Administrator and User Administrator: can take over users, mail or applications.",
    )


def test_un_role_de_lecture_ou_aucun_role_ne_suggere_rien():
    assert suggest_for_account(AccountFacts((LECTEUR,))) is None
    assert suggest_for_account(AccountFacts()) is None


def test_les_roles_stockes_sont_relus_en_ignorant_le_reste():
    assert account_roles([{"name": "Global Administrator", "template_id": ADMIN_GLOBAL.template_id},
                          {"name": "sans id"}, "texte", {"template_id": "abc"}]) == (
        ADMIN_GLOBAL, AccountRole("abc", "abc"),
    )
    assert account_roles(None) == ()


# ── Lecture des preuves de scan ───────────────────────────────────────────────

@pytest.mark.parametrize(
    ("plugin", "preuve", "ports"),
    [
        ("net.port.discovery.v2", "open_ports=[22, 88, 389]", {22, 88, 389}),
        ("net.port.discovery.v2", "open_ports=[80, 443] scan_type=external target=x", {80, 443}),
        ("net.port.discovery.v2", "open_ports=[]", set()),
        ("net.port.discovery.v2", "target_url=https://x implied_ports=[80, 443]", set()),
        ("ext.nmap", "NMAP SCAN RESULTS (2 open ports)\nTarget: x\n  22/tcp  open  OpenSSH\n  902/tcp  open", {22, 902}),
        ("ext.nmap", "port=22 service=ssh", set()),
        ("net.port.discovery.v2", None, set()),
    ],
)
def test_les_ports_ouverts_sont_lus_dans_la_preuve_du_scan(plugin, preuve, ports):
    assert open_ports_in(plugin, preuve) == frozenset(ports)


@pytest.mark.parametrize(("target", "un_hote"), [
    ("10.0.0.5", True), ("10.0.0.5/32", True), ("srv.corp.local", True), ("https://x.fr/", True),
    ("10.0.0.0/24", False), ("2001:db8::/64", False),
])
def test_seul_un_hote_recoit_une_suggestion(target, un_hote):
    assert is_single_host(target) is un_hote
