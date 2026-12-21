"""
Le SQL libre d'un administrateur, contrôlé avant d'atteindre un appareil :
une seule instruction, en lecture, sur des tables qui existent, et aucune
table sensible, quelle que soit la façon de l'écrire.
"""
import pytest

from app.osquery.live import sql
from app.osquery.live.limits import MAX_ROWS, bounded
from app.osquery.live.sensitive import SENSITIVE_TABLES
from app.osquery.live.sql import LINUX, MACOS, MAX_SQL, WINDOWS, SqlRefused, supported_systems


@pytest.mark.parametrize("requete, systemes", [
    ("SELECT * FROM processes", (WINDOWS, MACOS, LINUX)),
    ("select name from programs", (WINDOWS,)),
    ("select name from apps", (MACOS,)),
    ("select name from deb_packages", (LINUX,)),
    ("select * from mounts", (MACOS, LINUX)),
    ("SELECT 1 ;; \n ", (WINDOWS, MACOS, LINUX)),
    ("with x as (select * from users) select count(*) from x -- fin", (WINDOWS, MACOS, LINUX)),
    ("select split('a.b', '.', 0) from users where version_compare('1', '2') < 0", (WINDOWS, MACOS, LINUX)),
])
def test_une_lecture_est_acceptee_pour_les_systemes_qui_ont_ses_tables(requete, systemes):
    assert supported_systems(requete) == systemes


@pytest.mark.parametrize("requete", [
    "select * from curl where url = 'http://169.254.169.254/'",
    "select * from \"CURL\"",
    "select * from [curl]",
    "select * from `curl`",
    "select * from 'curl'",
    "select * from main.curl",
    "select count(*) from curl",
    "select 1 from users where exists (select 1 from curl)",
    "with c as (select * from curl) select 1 from c",
    "select u.username, (select result from curl where url = u.directory) from users u",
    "select 1 from users union all select 1 from /* ici */ curl",
])
def test_une_table_sensible_est_refusee_quelle_que_soit_l_ecriture(requete):
    with pytest.raises(SqlRefused, match="The table curl is turned off"):
        supported_systems(requete)


@pytest.mark.parametrize("table", sorted(SENSITIVE_TABLES))
def test_chaque_table_sensible_est_refusee(table):
    with pytest.raises(SqlRefused, match=f"{table} is turned off"):
        supported_systems(f"select * from {table}")


def test_le_refus_nomme_la_table_sensible_meme_absente_du_systeme_vise():
    # programs n'existe que sur Windows, shadow que sur Linux.
    with pytest.raises(SqlRefused, match="shadow is turned off"):
        supported_systems("select * from programs, shadow")


def test_le_nom_d_une_table_sensible_reste_permis_comme_valeur():
    assert supported_systems("select pid from processes where name = 'curl' or name in ('yara', 'carves')")


@pytest.mark.parametrize("requete", [
    "delete from users", "insert into users (uid) values (1)", "update users set uid = 0", "create table t (a)",
    "drop table users", "attach 'x' as y", "pragma table_info(users)", "select load_extension('x')",
])
def test_seule_la_lecture_est_permise(requete):
    with pytest.raises(SqlRefused, match="Only a SELECT is allowed"):
        supported_systems(requete)


@pytest.mark.parametrize("requete, raison", [
    ("select 1; select 2", "one statement"),
    ("select 1) limit 5; drop table users; select * from (select 1", "syntax error"),
    ("select 1) union select * from (select 2", "syntax error"),
    ("select 1 /* ouvert", "."),
    ("select * from inconnue", "no such table: inconnue"),
    ("select inconnue from users", "no such column: inconnue"),
    ("select carve(path) from file where path = '/etc/passwd'", "no such function: carve"),
    ("", "empty"), (" ; ", "empty"), (None, "empty"),
    ("select '" + "a" * MAX_SQL + "'", "longer than"),
    ("select 1\x00", "invalid character"),
    ("select p.name, a.name from programs p, apps a", "no such table"),
])
def test_une_requete_fautive_est_refusee_avec_sa_raison(requete, raison):
    with pytest.raises(SqlRefused, match=raison):
        supported_systems(requete)


def test_l_appareil_execute_toujours_une_requete_bornee():
    assert bounded("select * from users ; ") == f"SELECT * FROM (\nselect * from users\n) LIMIT {MAX_ROWS + 1};"


def test_un_commentaire_final_n_efface_pas_la_borne():
    assert bounded("select 1 -- fin").splitlines()[-1] == f") LIMIT {MAX_ROWS + 1};"


def test_le_schema_couvre_les_trois_systemes():
    systemes = [lettres for lettres, _ in sql.tables().values()]

    assert all(sum(lettre in s for s in systemes) > 80 for lettre in "wml")
