"""
The agent gateway's database role, and the row-level security that keeps it
inside one client at a time (PostgreSQL only; SQLite, used by the tests,
has neither roles nor policies and relies on the queries' own filters).

The role may read the few columns of osquery_settings needed to resolve a
client and check its secret (not the encrypted copy of the secret), and
read and write the osquery device tables, nothing else: no account, no
credential, no finding of any client. On those tables a policy shows it the
rows of the client named by the transaction setting ``v0cday.workspace_id``
and nothing when it is not set; it can neither read nor write another
client's rows, even by a wrong query. The main backend owns the tables and
is not subject to the policy.

The backend (re)creates the role and its rights at every start, so a
password changed in .env, a new table or a right removed here take effect
on the next deploy.
"""
from __future__ import annotations

import logging

from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

GATEWAY_ROLE = "v0cday_gateway"
SCOPE_SETTING = "v0cday.workspace_id"
POLICY = "client_scope"
# Namespace of the advisory locks taken per client (pg_advisory_xact_lock(key1, key2)).
_LOCK_NAMESPACE = 7731

# What the gateway may read of a client's settings.
READABLE_SETTINGS_COLUMNS = (
    "id", "workspace_id", "public_id", "enabled", "enroll_secret_hash", "previous_secret_hash",
    "previous_secret_expires_at", "require_approval", "max_devices", "osquery_version", "auto_update",
    "rollout_version", "rollout_open", "rollout_stopped_at",
)
# Tables of the clients' devices: rights, and kept to one client by RLS. Of a
# live query the gateway reads what it hands over, and never writes it: a
# device that takes the gateway over cannot make the others run anything.
ROW_SCOPED_TABLES = {
    "osquery_nodes": "SELECT, INSERT, UPDATE",
    "osquery_node_events": "SELECT, INSERT",
    "osquery_results": "SELECT, INSERT, UPDATE",
    "osquery_live_queries": "SELECT (id, workspace_id, statements_json, expires_at, cancelled_at)",
    "osquery_live_answers": "SELECT, UPDATE (status, attempts, sent_at, answered_at, rows_json, row_count, truncated, error)",
}


def is_postgres(db: Session) -> bool:
    return db.get_bind().dialect.name == "postgresql"


def scope_to_client(db: Session, workspace_id: int) -> None:
    """Until the end of the current transaction, the gateway's role sees the
    rows of this client only."""
    if is_postgres(db):
        db.execute(text("SELECT set_config(:name, :value, true)"), {"name": SCOPE_SETTING, "value": str(int(workspace_id))})


def lock_client(db: Session, settings_id: int) -> None:
    """Enrollments of one client one at a time, until the end of the
    transaction: the device count and the host identifiers stay exact."""
    if is_postgres(db):
        db.execute(text("SELECT pg_advisory_xact_lock(:namespace, :key)"), {"namespace": _LOCK_NAMESPACE, "key": int(settings_id)})


def _policy_condition() -> str:
    return f"workspace_id = NULLIF(current_setting('{SCOPE_SETTING}', true), '')::integer"


def gateway_role_statements() -> list[str]:
    """Statements run after the role exists and has its password. Rights are
    first taken back, then given again: the list here is the whole truth."""
    columns = ", ".join(READABLE_SETTINGS_COLUMNS)
    statements = [
        f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {GATEWAY_ROLE}",
        f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {GATEWAY_ROLE}",
        f"GRANT USAGE ON SCHEMA public TO {GATEWAY_ROLE}",
        f"GRANT SELECT ({columns}) ON osquery_settings TO {GATEWAY_ROLE}",
    ]
    for table, rights in ROW_SCOPED_TABLES.items():
        statements += [
            f"GRANT {rights} ON {table} TO {GATEWAY_ROLE}",
            *([f"GRANT USAGE ON SEQUENCE {table}_id_seq TO {GATEWAY_ROLE}"] if "INSERT" in rights else []),
            f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY",
            f"DROP POLICY IF EXISTS {POLICY} ON {table}",
            f"CREATE POLICY {POLICY} ON {table} TO {GATEWAY_ROLE} "
            f"USING ({_policy_condition()}) WITH CHECK ({_policy_condition()})",
        ]
    return statements


def ensure_gateway_role(db: Session, password: str) -> bool:
    """Create or update the gateway's role, its password and its rights.
    False (and nothing done) on SQLite or without a password."""
    if not is_postgres(db):
        return False
    if not password:
        logger.warning("OSQUERY_GATEWAY_DB_PASSWORD is not set: the osquery agent gateway cannot connect")
        return False
    db.execute(text(
        "DO $$ BEGIN "
        f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{GATEWAY_ROLE}') THEN CREATE ROLE {GATEWAY_ROLE} LOGIN; END IF; "
        "END $$"
    ))
    # DDL takes no bind parameter: let PostgreSQL quote the password itself.
    alter_role = db.execute(
        text(f"SELECT format('ALTER ROLE {GATEWAY_ROLE} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
             f"NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 40 PASSWORD %L', CAST(:password AS text))"),
        {"password": password},
    ).scalar_one()
    db.execute(text(alter_role))
    database = db.execute(text("SELECT current_database()")).scalar_one()
    db.execute(text(f'GRANT CONNECT ON DATABASE "{database}" TO {GATEWAY_ROLE}'))
    for statement in gateway_role_statements():
        db.execute(text(statement))
    db.commit()
    return True
