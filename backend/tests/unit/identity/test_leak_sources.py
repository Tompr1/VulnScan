"""
Leak providers: the domain model, XposedOrNot (fake HTTP) and h8mail (canned
runs; one real run when h8mail is installed, without any key so without
network).
"""
import os
from datetime import date, datetime, timezone

import httpx
import pytest

from app.identity.leaks.domain import ExposureKind, LeakExposure, monitored_domain
from app.identity.leaks.h8mail import H8mailLeakSource, H8mailRun, failed_providers, parse_results, run_h8mail
from app.identity.leaks.source import LeakSourceError
from app.identity.leaks.xposedornot import XposedOrNotClient, XposedOrNotLeakSource
from tests.unit.identity import leak_fixtures as fx

# ── Domain ────────────────────────────────────────────────────────────────────

def test_une_exposition_normalise_l_adresse_et_ses_listes():
    exposure = LeakExposure(" J.Martin@Contoso.COM ", "xposedornot", "Adobe", "", data_classes=("Passwords", "Email addresses", "Passwords"),
                            websites=("Netflix.com ", "", "netflix.com"))

    assert (exposure.email, exposure.title, exposure.domain) == ("j.martin@contoso.com", "Adobe", "contoso.com")
    assert (exposure.data_classes, exposure.websites) == (("Email addresses", "Passwords"), ("netflix.com",))
    assert exposure.key == ("xposedornot", "Adobe", "j.martin@contoso.com")


@pytest.mark.parametrize("values", [{"email": "pas-une-adresse"}, {"source": " "}, {"leak": ""},
                                    {"published_at": datetime(2026, 1, 1)}])
def test_une_exposition_invalide_ne_peut_pas_etre_creee(values):
    with pytest.raises(ValueError):
        LeakExposure(**{"email": "a@contoso.com", "source": "xposedornot", "leak": "Adobe", "title": "Adobe", **values})


@pytest.mark.parametrize(
    ("address", "domain"),
    [
        ("J.Martin@Contoso.com", "contoso.com"),
        ("admin@contoso.onmicrosoft.com", None),  # the tenant's technical domain
        ("ann_fabrikam.com#EXT#@contoso.onmicrosoft.com", None),
        ("ann_fabrikam.com#EXT#@contoso.com", None),  # a guest's rewritten UPN on a custom default domain
        ("x@contoso.com/../breaches", None),  # goes into URLs and command lines
        ("x@-contoso.com", None),
        ("x@localhost", None),
        (None, None),
    ],
)
def test_seuls_les_vrais_domaines_de_messagerie_sont_surveilles(address, domain):
    assert monitored_domain(address) == domain


# ── XposedOrNot ───────────────────────────────────────────────────────────────

def client_for(fake, sleeps=None):
    sleep = sleeps.append if sleeps is not None else (lambda seconds: None)
    return XposedOrNotClient("k" * 32, httpx.Client(transport=httpx.MockTransport(fake)), sleep=sleep)


def search(fake, domains=("contoso.com",), sleeps=None):
    return XposedOrNotLeakSource(client_for(fake, sleeps)).search_domains(list(domains))


def by_key(report):
    return {(e.leak, e.email): e for e in report.exposures}


def test_un_appel_donne_chaque_adresse_du_domaine_et_ses_fuites_datees():
    fake = fx.xposedornot()

    report = search(fake)

    adobe = by_key(report)["Adobe", "j.martin@contoso.com"]
    assert (adobe.source, adobe.title, adobe.kind) == ("xposedornot", "Adobe", ExposureKind.BREACH)
    assert (adobe.leaked_on, adobe.published_at) == (date(2013, 10, 4), datetime(2023, 1, 15, 10, 20, 30, tzinfo=timezone.utc))
    assert adobe.password_exposed is True and "Passwords" in adobe.data_classes
    assert by_key(report)["Newsletter", "admin@contoso.com"].password_exposed is False
    assert (len(report.exposures), report.unavailable) == (5, ())
    assert fake.paths() == ["/breaches", "/domain-breaches/"]


def test_un_corpus_d_infostealer_du_catalogue_est_une_exposition_infostealer():
    stolen = by_key(search(fx.xposedornot()))["AlienStealerLogs", "j.martin@contoso.com"]

    assert (stolen.kind, stolen.password_exposed, stolen.websites) == (ExposureKind.STEALER_LOG, True, ())


def test_un_stockage_de_mot_de_passe_connu_suffit_a_dire_qu_il_a_fuite():
    forgotten = {**fx.ADOBE, "passwordRisk": "plaintext", "exposedData": ["Email addresses"]}

    report = search(fx.xposedornot({"j.martin": ["Adobe"]}, catalog=[forgotten]))

    assert report.exposures[0].password_exposed is True


def test_une_fuite_absente_ou_invalide_dans_le_catalogue_garde_son_nom():
    fake = fx.xposedornot({"j.martin": ["BrandNew", "Adobe"]}, catalog=[{**fx.ADOBE, "breachedDate": "?"}])

    found = by_key(search(fake))

    for name in ("BrandNew", "Adobe"):
        unknown = found[name, "j.martin@contoso.com"]
        assert (unknown.title, unknown.leaked_on, unknown.password_exposed) == (name, None, None)


def test_les_domaines_des_autres_clients_du_meme_compte_sont_ecartes():
    answer = fx.domain_breaches({"contoso.com": {"j.martin": ["Adobe"]}, "fabrikam.com": {"x": ["Adobe"]}})

    report = search(fx.xposedornot(**{"/domain-breaches/": fx.ok(answer)}))

    assert [e.email for e in report.exposures] == ["j.martin@contoso.com"] and report.unavailable == ()


def test_un_domaine_non_verifie_est_signale_sans_arreter_les_autres():
    report = search(fx.xposedornot(), ("fabrikam.com", "contoso.com"))

    assert {e.domain for e in report.exposures} == {"contoso.com"}
    assert len(report.unavailable) == 1 and report.unavailable[0].startswith("fabrikam.com: not verified on the XposedOrNot account")


def test_un_domaine_verifie_sans_fuite_ne_donne_rien():
    report = search(fx.xposedornot({}))

    assert (report.exposures, report.unavailable) == ((), ())


def test_une_adresse_invalide_est_ignoree():
    answer = fx.domain_breaches({"contoso.com": {"j.martin": ["Adobe"]}})
    answer["metrics"]["Breaches_Details"] += [{"email": None, "breach": "Adobe"}, {"email": "x@contoso.com"}, "?"]

    assert len(search(fx.xposedornot(**{"/domain-breaches/": fx.ok(answer)})).exposures) == 1


def test_la_cle_n_est_envoyee_qu_aux_domaines_et_aucun_domaine_n_est_transmis():
    fake = fx.xposedornot()

    search(fake)

    catalog, domains = fake.requests
    assert (catalog.method, "x-api-key" in catalog.headers) == ("GET", False)
    assert (domains.method, domains.headers["x-api-key"], domains.headers["content-length"], domains.content) == ("POST", "k" * 32, "0", b"")
    assert {r.headers["user-agent"] for r in fake.requests} == {"v0cday-leak-monitor"}
    assert not any("contoso" in str(r.url) for r in fake.requests)


def test_une_cle_refusee_rend_xposedornot_inutilisable():
    refused = httpx.Response(401, json={"detail": "Invalid or missing API key"})

    with pytest.raises(LeakSourceError, match="refused the API key"):
        search(fx.xposedornot(**{"/domain-breaches/": refused}))


@pytest.mark.parametrize(("path", "answer"), [
    ("/breaches", fx.ok({"status": "success"})),
    ("/domain-breaches/", fx.ok({"status": "success"})),
    ("/domain-breaches/", fx.ok({"metrics": {"Domain_Summary": {"contoso.com": 0}}})),
    ("/domain-breaches/", httpx.Response(200, text="<html>")),
    ("/domain-breaches/", httpx.Response(503, text="down")),
    ("/domain-breaches/", httpx.Response(404, json={"Error": "Not found"})),
])
def test_une_reponse_inattendue_n_est_jamais_prise_pour_une_absence_de_fuite(path, answer):
    with pytest.raises(LeakSourceError):
        search(fx.xposedornot(**{path: answer}))


def test_la_limite_de_debit_est_respectee_puis_la_requete_rejouee():
    limited = httpx.Response(429, headers={"retry-after": "3"}, json={"message": "Rate limit"})
    answer = fx.ok(fx.domain_breaches({"contoso.com": fx.DOMAIN_SEARCH}))
    sleeps = []

    report = search(fx.xposedornot(**{"/domain-breaches/": [limited, answer]}), sleeps=sleeps)

    assert sleeps == [3.0] and report.exposures


@pytest.mark.parametrize(("retry_after", "waited"), [("1", [1.0] * 3), ("1800", [])])
def test_une_limite_persistante_finit_en_erreur_sans_attendre_le_quota_horaire(retry_after, waited):
    sleeps = []

    with pytest.raises(LeakSourceError, match="rate limit"):
        search(fx.xposedornot(**{"/domain-breaches/": httpx.Response(429, headers={"retry-after": retry_after})}), sleeps=sleeps)
    assert sleeps == waited


def test_un_xposedornot_injoignable_est_une_erreur_de_source():
    def down(request):
        raise httpx.ConnectError("no route to host")

    with pytest.raises(LeakSourceError, match="unreachable"):
        search(fx.xposedornot(**{"/breaches": down}))


def test_les_domaines_verifies_du_compte_sont_normalises():
    answer = fx.domain_breaches({"Contoso.com": {}, "fabrikam.fr": {"x": ["Adobe"]}})

    found = client_for(fx.xposedornot(**{"/domain-breaches/": fx.ok(answer)})).domain_breaches()

    assert found.verified_domains == {"contoso.com", "fabrikam.fr"}


# ── h8mail ────────────────────────────────────────────────────────────────────

def test_h8mail_donne_une_exposition_par_fournisseur_et_adresse_du_domaine():
    exposures = {(e.source, e.email): e for e in parse_results(fx.H8MAIL_RESULTS, "contoso.com")}

    assert set(exposures) == {
        ("snusbase", "j.martin@contoso.com"), ("snusbase", "a.durand@contoso.com"),
        ("leak-lookup", "old.user@contoso.com"), ("leak-lookup", "rh@contoso.com"),
    }, "an address of another domain is left out"
    jm = exposures["snusbase", "j.martin@contoso.com"]
    assert (jm.leak, jm.title, jm.password_exposed, jm.leaked_on) == ("snusbase", "Snusbase (canva_2019)", True, None)
    assert exposures["snusbase", "a.durand@contoso.com"].password_exposed is False


def test_un_secret_partage_par_plusieurs_adresses_n_est_attribue_a_aucune():
    exposures = {e.email: e for e in parse_results(fx.H8MAIL_RESULTS, "contoso.com") if e.source == "leak-lookup"}

    assert {e.password_exposed for e in exposures.values()} == {None}


def test_aucun_mot_de_passe_n_est_garde():
    exposures = parse_results(fx.H8MAIL_RESULTS, "contoso.com")

    assert not any("Winter2024!" in repr(e) or "secret" in repr(e) or "5f4dcc3b" in repr(e) for e in exposures)


def test_un_mot_de_passe_vu_une_fois_reste_expose():
    results = {"targets": [{"data": [
        ["DHASHD_RELATED:a@contoso.com", "DHASHD_SOURCE:x"],
        ["DHASHD_RELATED:a@contoso.com", "DHASHD_HASH:abc", "DHASHD_SOURCE:y"],
    ]}]}

    [exposure] = parse_results(results, "contoso.com")

    assert (exposure.source, exposure.password_exposed, exposure.title) == ("dehashed", True, "DeHashed (x, y)")


@pytest.mark.parametrize(
    ("stdout", "failed"),
    [
        ("[!] [snusbase]> Invalid token\n", ["snusbase"]),
        ("[!] Dehashed error: status code 401\n", ["dehashed"]),
        ("[!] Breachdirectory error with contoso.com\n", ["breachdirectory"]),
        ("[~] No breaches found for contoso.com using Leak-lookup (private)\n", []),
    ],
)
def test_les_erreurs_imprimees_par_h8mail_sont_reconnues(stdout, failed):
    assert failed_providers(stdout) == failed


class ScriptedH8mail:
    def __init__(self, *runs):
        self.runs = list(runs)
        self.calls = []

    def __call__(self, domain, keys):
        self.calls.append((domain, dict(keys)))
        run = self.runs.pop(0)
        if isinstance(run, Exception):
            raise run
        return run


def test_h8mail_cherche_chaque_domaine_avec_les_seules_cles_des_fournisseurs():
    runner = ScriptedH8mail(H8mailRun(0, "", fx.H8MAIL_RESULTS), H8mailRun(0, "", {"targets": []}))
    source = H8mailLeakSource({"snusbase_token": "t", "hibp": "ignored", "dehashed_key": ""}, run=runner)

    report = source.search_domains(["contoso.com", "fabrikam.com"])

    assert [domain for domain, _ in runner.calls] == ["contoso.com", "fabrikam.com"]
    assert runner.calls[0][1] == {"snusbase_token": "t"}
    assert (report.source, len(report.exposures), report.unavailable) == ("h8mail", 4, ())


def test_un_echec_de_h8mail_sur_un_domaine_est_signale_sans_arreter_les_autres():
    runner = ScriptedH8mail(LeakSourceError("h8mail did not finish"), H8mailRun(2, "boom", None),
                            H8mailRun(0, "[!] [snusbase]> Invalid token", {"targets": []}))
    source = H8mailLeakSource({"snusbase_token": "t"}, run=runner)

    report = source.search_domains(["a.example", "b.example", "c.example"])

    assert report.unavailable == (
        "a.example: h8mail failed (h8mail did not finish)",
        "b.example: h8mail wrote no result (exit code 2)",
        "c.example: Snusbase returned an error (through h8mail)",
    )


def test_l_erreur_d_un_fournisseur_non_configure_est_ignoree():
    runner = ScriptedH8mail(H8mailRun(0, "Dehashed error: status code 401", {"targets": []}))

    report = H8mailLeakSource({"snusbase_token": "t"}, run=runner).search_domains(["contoso.com"])

    assert report.unavailable == ()


def test_les_fournisseurs_actifs_dependent_des_cles_completes():
    source = H8mailLeakSource({"dehashed_email": "e", "breachdirectory_user": "u", "breachdirectory_pass": "p",
                               "leak-lookup_priv": "l"})

    assert source.providers == ("leak-lookup", "breachdirectory"), "dehashed needs its key as well as its e-mail"


def test_h8mail_sans_aucune_cle_de_fournisseur_est_refuse():
    with pytest.raises(ValueError):
        H8mailLeakSource({"hibp": "k"})


def test_h8mail_absent_est_une_erreur_de_source(tmp_path):
    with pytest.raises(LeakSourceError, match="not installed"):
        run_h8mail("contoso.com", {}, str(tmp_path))


@pytest.mark.skipif(not os.path.isdir(os.path.join(os.environ.get("H8MAIL_PATH", "/opt/h8mail"), "h8mail")),
                    reason="h8mail is not installed (H8MAIL_PATH)")
def test_le_vrai_h8mail_tourne_sans_cle_et_ecrit_son_json():
    run = run_h8mail("example.com", {})

    assert run.returncode == 0
    assert run.results == {"targets": [{"target": "example.com", "pwn_num": 0, "data": []}]}
    assert "api.github.com" not in run.stdout and "Not running latest" not in run.stdout


@pytest.mark.parametrize(("groups", "expected"), [
    ([["DHASHD_RELATED:a@contoso.com", "DHASHD_HASH:abc", "DHASHD_SOURCE:x"], ["DHASHD_RELATED:a@contoso.com", "DHASHD_SOURCE:y"]], True),
    ([["DHASHD_RELATED:a@contoso.com", "DHASHD_SOURCE:x"]], False),
    ([["LKLP_RELATED:a@contoso.com", "LKLP_RELATED:b@contoso.com", "LKLP_PASSWORD:p", "LKLP_SOURCE:x"],
      ["LKLP_RELATED:a@contoso.com", "LKLP_SOURCE:y"]], None),
])
def test_ce_qu_on_sait_du_mot_de_passe_ne_depend_pas_de_l_ordre_des_resultats(groups, expected):
    exposures = {e.email: e for e in parse_results({"targets": [{"data": groups}]}, "contoso.com")}

    assert exposures["a@contoso.com"].password_exposed is expected


def test_une_base_deja_citee_n_apparait_pas_comme_n_a():
    exposures = {e.email: e for e in parse_results(fx.H8MAIL_RESULTS, "contoso.com")}

    assert exposures["a.durand@contoso.com"].title == "Snusbase"
