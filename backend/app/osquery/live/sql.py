"""
What an administrator's own SQL may say, checked before any device sees it.

The statement is prepared, never run, by SQLite (osquery's own engine) on an
empty copy of osquery's tables, with an authorizer: SQLite itself tells which
tables are read, whatever the quoting, so nothing here has to parse SQL. Only
reading is allowed, and none of the sensitive tables. The copy holds the
tables of one system, which also tells the systems the query can run on.

schema.json: {table: [systems (w, m, l), columns]}, from the schemas osquery
publishes for the versions offered (osquery-site, osquery_schema_versions).
"""
from __future__ import annotations

import json
import sqlite3
from functools import lru_cache
from importlib import resources

from app.osquery.live.limits import bare, bounded
from app.osquery.live.sensitive import SENSITIVE_TABLES

WINDOWS, MACOS, LINUX = "windows", "macos", "linux"
SYSTEMS = (WINDOWS, MACOS, LINUX)
_LETTER = {WINDOWS: "w", MACOS: "m", LINUX: "l"}

MAX_SQL = 4000

# SQL functions and collations osquery adds to SQLite.
_FUNCTIONS = (
    "split", "regex_split", "regex_match", "inet_aton", "sha1", "sha256", "md5", "to_base64", "from_base64",
    "conditional_to_base64", "community_id_v1", "concat", "concat_ws", "version_compare", "in_cidr_block",
    "sqrt", "log", "log10", "ceil", "ceiling", "floor", "power", "pi",
)
_COLLATIONS = ("VERSION", "VERSION_ARCH", "VERSION_DPKG", "VERSION_RHEL")
_ALLOWED_ACTIONS = frozenset({sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE})


class SqlRefused(ValueError):
    """The SQL cannot be sent; the message says why, in plain words."""


@lru_cache(maxsize=1)
def tables() -> dict[str, tuple[str, tuple[str, ...]]]:
    raw = json.loads(resources.files("app.osquery.live").joinpath("schema.json").read_text())
    return {name: (systems, tuple(columns.split())) for name, (systems, columns) in raw.items()}


def supported_systems(sql: str) -> tuple[str, ...]:
    """The systems that have every table and column the SQL names. Raises
    SqlRefused when it is not one reading statement, names a sensitive table,
    or runs on no system."""
    statement = bare(sql)
    if not statement:
        raise SqlRefused("The query is empty")
    if len(sql) > MAX_SQL:
        raise SqlRefused(f"The query is longer than {MAX_SQL} characters")
    if "\x00" in sql:
        raise SqlRefused("The query holds an invalid character")
    supported, reasons = [], {}
    for system in SYSTEMS:
        try:
            _prepare(system, statement)
            supported.append(system)
        except sqlite3.Error as exc:
            reasons[system] = str(exc)
    if not supported:
        raise SqlRefused("; ".join(dict.fromkeys(reasons.values())))
    return tuple(supported)


def _prepare(system: str, statement: str) -> None:
    db = _empty_copy(system)
    try:
        named: set[str] = set()

        def authorize(action, first, second, _database, _trigger):
            if action == sqlite3.SQLITE_READ and first and first.lower() in SENSITIVE_TABLES:
                named.add(first.lower())
                return sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_FUNCTION and (second or "").lower() == "load_extension":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK if action in _ALLOWED_ACTIONS else sqlite3.SQLITE_DENY

        db.set_authorizer(authorize)
        try:
            # Alone first: the whole text is one statement, before it is put in brackets.
            for text in (statement, bounded(statement)):
                db.execute(f"EXPLAIN {text}")
        except sqlite3.Error as exc:
            if named:
                raise SqlRefused(f"The table {', '.join(sorted(named))} is turned off on the clients' devices") from None
            if "not authorized" in str(exc):
                raise SqlRefused("Only a SELECT is allowed") from None
            if "one statement at a time" in str(exc):
                raise SqlRefused("Only one statement at a time") from None
            raise
    finally:
        db.close()


def _empty_copy(system: str) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    for name in _FUNCTIONS:
        db.create_function(name, -1, lambda *_: None)
    for name in _COLLATIONS:
        db.create_collation(name, lambda a, b: (a > b) - (a < b))
    # Sensitive tables are on every system here: "turned off" says more than "no such table".
    db.executescript("".join(
        f'CREATE TABLE "{name}" ({", ".join(chr(34) + c + chr(34) for c in columns)});'
        for name, (systems, columns) in _with_sensitive().items() if _LETTER[system] in systems or name in SENSITIVE_TABLES
    ))
    return db


@lru_cache(maxsize=1)
def _with_sensitive() -> dict[str, tuple[str, tuple[str, ...]]]:
    known = tables()
    return {**{name: ("", ("path",)) for name in SENSITIVE_TABLES}, **known}
