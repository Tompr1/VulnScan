"""
Leak providers: the domain model, HIBP (fake HTTP) and h8mail (canned
runs; one real run when h8mail is installed, without any key so without
network).
"""
import os
from datetime import date, datetime, timezone

import httpx
import pytest

from app.identity.leaks.domain import ExposureKind, LeakExposure, monitored_domain
from app.identity.leaks.h8mail import H8mailLeakSource, H8mailRun, failed_providers, parse_results, run_h8mail
from app.identity.leaks.hibp import HibpClient, HibpLeakSource
from app.identity.leaks.source import LeakSourceError
from tests.unit.identity import leak_fixtures as fx

# ── Domain ────────────────────────────────────────────────────────────────────

def test_une_exposition_normalise_l_adresse_et_ses_listes():
    exposure = LeakExposure(" J.Martin@Contoso.COM ", "hibp", "Adobe", "", data_classes=("Passwords", "Email addresses", "Passwords"),
                            websites=("Netflix.com ", "", "netflix.com"))

    assert (exposure.email, exposure.title, exposure.domain) == ("j.martin@contoso.com", "Adobe", "contoso.com")
    assert (exposure.data_classes, exposure.websites) == (("Email addresses", "Passwords"), ("netflix.com",))
    assert exposure.key == ("hibp", "Adobe", "j.martin@contoso.com")


@pytest.mark.parametrize("values", [{"email": "pas-une-adresse"}, {"source": " "}, {"leak": ""},
                                    {"published_at": datetime(2026, 1, 1)}])
def test_une_exposition_invalide_ne_peut_pas_etre_creee(values):
    with pytest.raises(ValueError):
        LeakExposure(**{"email": "a@contoso.com", "source": "hibp", "leak": "Adobe", "title": "Adobe", **values})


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


# ── HIBP ──────────────────────────────────────────────────────────────────────

def search(fake, domains=("contoso.com",), sleeps=None):
    sleep = sleeps.append if sleeps is not None else (lambda seconds: None)
    client = HibpClient("k" * 32, httpx.Client(transport=httpx.MockTransport(fake)), sleep=sleep)
    return HibpLeakSource(client).search_domains(list(domains))


def by_key(report):
    return {(e.leak, e.email): e for e in report.exposures}


def test_une_recherche_par_domaine_donne_chaque_adresse_et_ses_fuites_datees():
    report = search(fx.hibp())

    adobe = by_key(report)["Adobe", "j.martin@contoso.com"]
    assert (adobe.source, adobe.title, adobe.kind) == ("hibp", "Adobe", ExposureKind.BREACH)
    assert (adobe.leaked_on, adobe.published_at) == (date(2013, 10, 4), datetime(2013, 12, 4, tzinfo=timezone.utc))
    assert adobe.password_exposed is True and "Passwords" in adobe.data_classes
    assert by_key(report)["Newsletter", "admin@contoso.com"].password_exposed is False
    assert report.unavailable == ()


def test_les_listes_de_spam_ne_sont_pas_des_fuites():
    assert ("SpamList", "j.martin@contoso.com") not in by_key(search(fx.hibp()))


def test_un_corpus_d_infostealer_du_catalogue_est_une_exposition_infostealer():
    assert by_key(search(fx.hibp()))["AlienStealerLogs", "admin@contoso.com"].kind is ExposureKind.STEALER_LOG


def test_les_journaux_d_infostealers_donnent_les_sites_captures():
    stolen = by_key(search(fx.hibp()))["stealer_logs", "j.martin@contoso.com"]

    assert (stolen.kind, stolen.password_exposed) == (ExposureKind.STEALER_LOG, True)
    assert stolen.websites == ("login.microsoftonline.com", "netflix.com")


def test_une_fuite_absente_du_catalogue_garde_son_nom():
    unknown = by_key(search(fx.hibp(domain_search={"j.martin": ["BrandNew"]})))["BrandNew", "j.martin@contoso.com"]

    assert (unknown.title, unknown.leaked_on, unknown.password_exposed) == ("BrandNew", None, None)


def test_la_cle_et_l_agent_utilisateur_sont_envoyes():
    fake = fx.hibp()

    search(fake)

    assert {r.headers["hibp-api-key"] for r in fake.requests} == {"k" * 32}
    assert {r.headers["user-agent"] for r in fake.requests} == {"v0cday-leak-monitor"}


def test_sans_abonnement_pro_les_infostealers_ne_sont_pas_demandes_et_c_est_dit():
    fake = fx.hibp(status=fx.BASIC)

    report = search(fake)

    assert not any("stealerLogs" in path for path in fake.paths())
    assert report.unavailable == ("Infostealer logs not checked: the HIBP Pwned 1 subscription does not include them (Pro and above).",)


def test_un_domaine_non_verifie_est_signale_sans_arreter_les_autres():
    refused = httpx.Response(403, json={"statusCode": 403, "message": "Domain not verified"})
    fake = fx.hibp(**{"/breachedDomain/fabrikam.com": refused})

    report = search(fake, ("fabrikam.com", "contoso.com"))

    assert {e.domain for e in report.exposures} == {"contoso.com"}
    assert len(report.unavailable) == 1 and report.unavailable[0].startswith("fabrikam.com: HIBP refused the domain search (Domain not verified)")
    assert "/stealerLogsByEmailDomain/fabrikam.com" not in fake.paths()


def test_un_domaine_sans_fuite_ne_donne_rien():
    fake = fx.hibp(**{"/breachedDomain/contoso.com": httpx.Response(404), "/stealerLogsByEmailDomain/contoso.com": httpx.Response(404)})

    assert search(fake).exposures == ()


def test_une_cle_refusee_rend_hibp_inutilisable():
    fake = fx.FakeHibp({"/breaches": httpx.Response(401, json={"statusCode": 401, "message": "Access denied"})})

    with pytest.raises(LeakSourceError, match="refused the API key"):
        search(fake)


def test_la_limite_de_debit_est_respectee_puis_la_requete_rejouee():
    limited = httpx.Response(429, headers={"retry-after": "3"}, json={"statusCode": 429, "message": "Rate limit"})
    fake = fx.hibp(**{"/breachedDomain/contoso.com": [limited, fx.ok(fx.DOMAIN_SEARCH)]})
    sleeps = []

    report = search(fake, sleeps=sleeps)

    assert sleeps == [3.0] and report.exposures


def test_une_limite_de_debit_persistante_finit_en_erreur():
    limited = httpx.Response(429, headers={"retry-after": "1000"})
    sleeps = []

    with pytest.raises(LeakSourceError, match="rate limit"):
        search(fx.hibp(**{"/breaches": limited}), sleeps=sleeps)
    assert sleeps == [60.0] * 3, "never waits more than a minute"


def test_un_hibp_injoignable_est_une_erreur_de_source():
    def down(request):
        raise httpx.ConnectError("no route to host")

    with pytest.raises(LeakSourceError, match="unreachable"):
        search(fx.FakeHibp({"/breaches": down}))


def test_un_statut_d_abonnement_illisible_n_empeche_pas_de_demander_les_infostealers():
    fake = fx.hibp(**{"/subscription/status": httpx.Response(503, text="down")})

    report = search(fake)

    assert ("stealer_logs", "j.martin@contoso.com") in by_key(report)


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


def test_un_statut_d_abonnement_qui_ne_dit_rien_des_infostealers_ne_les_exclut_pas():
    fake = fx.hibp(status={"SubscriptionName": "Pro 1"})

    search(fake)

    assert "/stealerLogsByEmailDomain/contoso.com" in fake.paths()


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


# ── HIBP account (Root check) ─────────────────────────────────────────────────

from app.identity.leaks.hibp import hibp_account  # noqa: E402

SUBSCRIBED = [{"DomainName": "Contoso.com", "PwnCount": 12, "PwnCountExcludingSpamLists": 10,
               "PwnCountExcludingSpamListsAtLastSubscriptionRenewal": 10, "NextSubscriptionRenewal": "2027-01-01T00:00:00Z"},
              {"DomainName": "fabrikam.fr", "PwnCount": None, "PwnCountExcludingSpamLists": None,
               "PwnCountExcludingSpamListsAtLastSubscriptionRenewal": None, "NextSubscriptionRenewal": None}]
PRO_STATUS = {"SubscriptionName": "Pro 1", "Description": "…", "SubscribedUntil": "2027-01-01T00:00:00",
              "Rpm": 50, "DomainSearchMaxBreachedAccounts": 2147483647, "IncludesStealerLogs": True}


def client_for(fake):
    return HibpClient("k" * 32, httpx.Client(transport=httpx.MockTransport(fake)), sleep=lambda s: None)


def test_le_compte_hibp_donne_son_offre_et_ses_domaines_verifies():
    fake = fx.FakeHibp({"/subscription/status": fx.ok(PRO_STATUS), "/subscribedDomains": fx.ok(SUBSCRIBED)})

    account = hibp_account(client_for(fake))

    assert (account.subscription, account.includes_stealer_logs, account.max_breached_accounts) == ("Pro 1", True, 2147483647)
    assert account.verified_domains == ("contoso.com", "fabrikam.fr")
    assert account.subscribed_until == "2027-01-01T00:00:00"


def test_un_compte_sans_domaine_verifie_n_en_donne_aucun():
    fake = fx.FakeHibp({"/subscription/status": fx.ok({"SubscriptionName": "Core 1", "IncludesStealerLogs": "?"}),
                        "/subscribedDomains": fx.ok([])})

    account = hibp_account(client_for(fake))

    assert (account.verified_domains, account.includes_stealer_logs, account.max_breached_accounts) == ((), None, None)


@pytest.mark.parametrize("response", [httpx.Response(401, text="Access denied due to invalid hibp-api-key."),
                                      httpx.Response(403, json={"message": "Your subscription does not include it"})])
def test_une_cle_refusee_est_une_erreur_lisible(response):
    with pytest.raises(LeakSourceError):
        hibp_account(client_for(fx.FakeHibp({"/subscription/status": response})))
