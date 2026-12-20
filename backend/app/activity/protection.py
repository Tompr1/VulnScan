"""
The activity log is append-only: PostgreSQL itself refuses to change or delete
a row, whatever code asks for it. Only the retention (app.activity.retention)
may delete, by saying so in its own transaction.

This stops a bug or an injected query of the application. It does not stop
someone who administers the database: they can drop the trigger.
"""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Session

_PERMISSION = "v0cday.activity_retention"

# Run at every start (app.main), like the other migrations.
APPEND_ONLY_SQL = (
    f"""
    CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger AS $$
    BEGIN
        IF TG_OP = 'DELETE' AND current_setting('{_PERMISSION}', true) = 'on' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'The activity log is append-only: % refused', TG_OP;
    END
    $$ LANGUAGE plpgsql;
    """,
    """
    DO $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_trigger
                       WHERE tgname = 'audit_logs_append_only' AND tgrelid = 'audit_logs'::regclass) THEN
            CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs
                FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only();
            CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs
                FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_append_only();
        END IF;
    END
    $$;
    """,
)


def allow_deletion(db: Session) -> None:
    """Until the end of the current transaction."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT set_config(:name, 'on', true)"), {"name": _PERMISSION})
