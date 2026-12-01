"""Privately rotate only the dedicated UniTrack runtime database password.

Run locally before production cutover. No recovery records, storage objects,
application keys or schema definitions are changed. Never print credentials.
"""
from pathlib import Path
import os
import psycopg2
from psycopg2.extensions import encrypt_password

from rehearse_supabase_storage import hidden

PROJECT = "kpgbvrxapevayqcvgctj"
HOST = "aws-0-us-east-2.pooler.supabase.com"
RUNTIME = "unitrack_runtime"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def main():
    admin = previous = runtime = None
    stage = "preflight"
    change_started = False
    try:
        require("DATABASE_URL" not in os.environ, "Refusing inherited DATABASE_URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                     or os.environ.get("RENDER", "").lower() == "true"
                     or os.environ.get("UNITRACK_ENV", "").lower() == "production"),
                "Refusing production execution")
        certificate = Path(input("Supabase SSL CA certificate file path: ").strip().strip('"')).expanduser().resolve()
        require(certificate.is_file(), "Certificate file missing")
        args = dict(host=HOST, port=5432, dbname="postgres", sslmode="verify-full",
                    sslrootcert=str(certificate), connect_timeout=15,
                    application_name="unitrack_runtime_rotation")
        admin_password = hidden("Existing UniTrack PostgreSQL database administrator password: ")
        require(bool(admin_password), "Administrator password required")
        admin = psycopg2.connect(user="postgres." + PROJECT, password=admin_password, **args)
        del admin_password
        with admin:
            with admin.cursor() as cur:
                cur.execute("SELECT current_database(), current_user")
                require(cur.fetchone() == ("postgres", "postgres") and admin.info.ssl_in_use,
                        "Unexpected database identity")
                cur.execute("""SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole,
                    rolreplication, rolbypassrls, pg_has_role(oid,'unitrack_owner','MEMBER'),
                    pg_has_role(oid,'postgres','MEMBER'), has_schema_privilege(oid,'unitrack','CREATE')
                    FROM pg_roles WHERE rolname='unitrack_runtime'""")
                require(cur.fetchone() == (True,False,False,False,False,False,False,False,False),
                        "Unexpected runtime permissions")
                cur.execute("SELECT count(*) FROM unitrack.users")
                require(cur.fetchone()[0] == 0, "Not an empty pre-cutover deployment")
        stage = "verify current runtime credential"
        old = hidden("Current unitrack_runtime password: ")
        require(bool(old), "Current runtime password required")
        previous = psycopg2.connect(user=RUNTIME + "." + PROJECT, password=old, **args)
        with previous.cursor() as cur:
            cur.execute("SELECT current_database(), current_user, current_schema()")
            require(cur.fetchone() == ("postgres", RUNTIME, "unitrack") and previous.info.ssl_in_use,
                    "Unexpected runtime identity")
        previous.close()
        previous = None
        print("PASS: dedicated cloud identity and current restricted runtime login", flush=True)
        stage = "password rotation"
        require(input("Type ROTATE UNITRACK RUNTIME to continue: ").strip() == "ROTATE UNITRACK RUNTIME",
                "Rotation cancelled")
        print("Generate and save a NEW random password privately in your password manager.")
        new = hidden("New unitrack_runtime password: ")
        require(len(new) >= 32 and new != old, "New unique password of at least 32 characters required")
        require(new == hidden("Repeat new unitrack_runtime password: "), "Passwords differ")
        verifier = encrypt_password(new, RUNTIME, scope=admin, algorithm="scram-sha-256")
        change_started = True
        with admin:
            with admin.cursor() as cur:
                cur.execute("ALTER ROLE unitrack_runtime PASSWORD %s", (verifier,))
        del verifier
        print("PASS: runtime password changed", flush=True)
        stage = "verify new runtime login"
        runtime = psycopg2.connect(user=RUNTIME + "." + PROJECT, password=new, **args)
        del new
        with runtime:
            with runtime.cursor() as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute("SELECT current_database(), current_user, current_schema()")
                require(cur.fetchone() == ("postgres", RUNTIME, "unitrack") and runtime.info.ssl_in_use,
                        "Unexpected new runtime connection identity")
                cur.execute("SELECT count(*) FROM users")
                require(cur.fetchone()[0] == 0, "Unexpected user rows")
        runtime.close()
        runtime = None
        print("PASS: new runtime credential works over verified TLS", flush=True)
        stage = "verify old credential rejection"
        try:
            previous = psycopg2.connect(user=RUNTIME + "." + PROJECT, password=old, **args)
        except psycopg2.OperationalError as error:
            # Some poolers do not provide a SQLSTATE for authentication failure.
            # Match authentication-specific errors without printing raw details.
            reason = str(error).lower()
            require(error.pgcode == "28P01" or "password authentication failed" in reason
                    or "wrong password" in reason or "invalid password" in reason
                    or "authentication failed" in reason,
                    "Old credential rejection could not be distinguished from a transport error")
        else:
            raise RuntimeError("Old credential still accepted; pooler authentication requires review")
        del old
        print("PASS: previous runtime credential rejected on a new connection", flush=True)
        print("Runtime password rotation: PASS", flush=True)
        return 0
    except (KeyboardInterrupt, EOFError):
        print("STOP:", stage, "cancelled")
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(private details suppressed)", flush=True)
    finally:
        for connection in (previous, runtime, admin):
            if connection is not None:
                connection.close()
    if change_started:
        print("REVIEW REQUIRED: password may already have changed. Do not restore the previous password.")
    print("Runtime password rotation: REVIEW REQUIRED", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
