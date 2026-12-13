"""Explicit managed database startup: verify, never create or seed.

Local bootstrap behavior is unchanged unless managed mode is selected.
The production deployment must explicitly select managed mode.
"""
import os

from sqlalchemy import inspect, text
from sqlalchemy.engine import make_url


def configure_database_startup(app, environ=None):
    env = os.environ if environ is None else environ
    mode = env.get("UNITRACK_DATABASE_MODE", "bootstrap")
    if mode not in {"bootstrap", "managed"}:
        raise RuntimeError("Invalid UNITRACK_DATABASE_MODE")
    if mode == "bootstrap":
        return False
    try:
        url = make_url(app.config["SQLALCHEMY_DATABASE_URI"])
        valid = (url.get_backend_name() == "postgresql"
                 and url.get_driver_name() == "psycopg2"
                 and url.database == "postgres"
                 and url.username in {"unitrack_runtime", "unitrack_runtime.kpgbvrxapevayqcvgctj"}
                 and url.query.get("sslmode") == "verify-full"
                 and bool(url.query.get("sslrootcert")))
    except Exception:
        valid = False
    if not valid:
        raise RuntimeError("Managed database requires restricted PostgreSQL and verified TLS")
    if env.get("UNITRACK_INITIAL_ADMIN_PASSWORD"):
        raise RuntimeError("Managed database forbids automatic administrator seeding")
    options = dict(app.config.get("SQLALCHEMY_ENGINE_OPTIONS") or {})
    options["hide_parameters"] = True
    options["pool_pre_ping"] = True
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = options
    return True


def verify_managed_database(engine, metadata, optional_passkeys=False):
    """Verify connection identity, privileges and visible table/column inventory.

    Full schema parity is independently verified during provisioning.
    Never run application writes or DDL from this startup check.
    """
    try:
        with engine.connect() as conn:
            conn.execute(text("SET TRANSACTION READ ONLY"))
            identity = tuple(conn.execute(text(
                "SELECT current_database(), current_user, current_schema(), "
                "has_schema_privilege(current_user,'unitrack','CREATE'), "
                "pg_has_role(current_user,'unitrack_owner','MEMBER'), "
                "pg_has_role(current_user,'postgres','MEMBER'), "
                "pg_has_role(current_user,'service_role','MEMBER')"
            )).one())
            if identity != ("postgres", "unitrack_runtime", "unitrack", False, False, False, False):
                raise RuntimeError("Managed database identity or permissions mismatch")
            if not conn.connection.driver_connection.info.ssl_in_use:
                raise RuntimeError("Managed database TLS required")
            inspector = inspect(conn)
            actual = set(inspector.get_table_names(schema="unitrack"))
            expected = {table.name for table in metadata.sorted_tables}
            additions = {"admin_passkeys", "admin_passkey_challenges"}
            # Compatibility release can start before or after the additive migration.
            # Partial migrations and all unrelated inventory differences still fail.
            if actual != expected and not (
                optional_passkeys and additions <= expected and actual == expected - additions
            ):
                raise RuntimeError("Managed database table inventory differs")
            for table in metadata.sorted_tables:
                if table.name not in actual:
                    continue
                columns = {col["name"] for col in inspector.get_columns(table.name, schema="unitrack")}
                if columns != set(table.columns.keys()):
                    raise RuntimeError("Managed database column inventory differs")
            conn.rollback()
    except Exception:
        raise RuntimeError("Managed database verification failed; no bootstrap attempted") from None
