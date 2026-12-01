"""Verify cloud schema against real ORM metadata; privately provision runtime login.

No recovery rows or photographs are read or transferred. Creates a new local
synthetic PostgreSQL database and compares catalogs with the dedicated cloud
schema before any login change. Uses certificate- and hostname-verified TLS.
"""
import importlib
import os
from pathlib import Path
import pkgutil
import re
import secrets
import sys
from contextlib import closing

import psycopg2
from psycopg2 import sql
from psycopg2.extensions import encrypt_password
from sqlalchemy import create_engine
from sqlalchemy.engine import URL

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from rehearse_recovery_migration import HOST, PORT, USER, CONTROL, OPTIONS, check_docker
from rehearse_supabase_storage import hidden

PROJECT = "kpgbvrxapevayqcvgctj"
RUNTIME = "unitrack_runtime"
SCHEMA = "unitrack"
EXPECTED_TABLES = 30
EXPECTED_SEQUENCES = 22


class VerificationError(RuntimeError):
    """Fixed non-sensitive error messages."""


def require(ok, message):
    if not ok:
        raise VerificationError(message)


def catalog(connection, schema, *, cloud=False):
    # Only structural metadata: never read a row value from application tables.
    with connection:
        with connection.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            if cloud:
                cur.execute("SET LOCAL ROLE unitrack_owner")
            cur.execute(sql.SQL("SET LOCAL search_path TO {}, pg_temp").format(sql.Identifier(schema)))
            queries = {
                "tables": """SELECT c.relname FROM pg_class c JOIN pg_namespace n
                    ON n.oid=c.relnamespace WHERE n.nspname=%s AND c.relkind='r' ORDER BY 1""",
                "columns": """SELECT c.relname,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),
                    a.attnotnull,pg_get_expr(d.adbin,d.adrelid),a.attidentity,a.attgenerated
                    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                    JOIN pg_attribute a ON a.attrelid=c.oid
                    LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
                    WHERE n.nspname=%s AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped
                    ORDER BY 1,2""",
                "constraints": """SELECT t.relname,c.conname,c.contype,pg_get_constraintdef(c.oid,true),
                    c.convalidated,c.condeferrable,c.condeferred
                    FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid
                    JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname=%s
                    ORDER BY 1,2""",
                "indexes": """SELECT t.relname,i.relname,pg_get_indexdef(x.indexrelid),
                    x.indisvalid,x.indisready
                    FROM pg_index x JOIN pg_class t ON t.oid=x.indrelid
                    JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_namespace n ON n.oid=t.relnamespace
                    WHERE n.nspname=%s AND t.relkind='r' ORDER BY 1,2""",
                "sequences": """SELECT sequencename,data_type::text,start_value,min_value,max_value,
                    increment_by,cycle,cache_size FROM pg_sequences WHERE schemaname=%s ORDER BY 1""",
                "sequence_dependencies": """SELECT s.relname,t.relname,a.attname,d.deptype
                    FROM pg_class s JOIN pg_namespace n ON n.oid=s.relnamespace
                    JOIN pg_depend d ON d.objid=s.oid AND d.classid='pg_class'::regclass
                        AND d.refclassid='pg_class'::regclass AND d.deptype IN ('a','i')
                    JOIN pg_class t ON t.oid=d.refobjid
                    JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=d.refobjsubid
                    WHERE n.nspname=%s AND s.relkind='S' ORDER BY 1,2,3""",
            }
            result = {}
            for key, query in queries.items():
                cur.execute(query, (schema,))
                rows = cur.fetchall()
                # PostgreSQL may qualify table/sequence names in deparsed SQL.
                # Normalize only the controlled schema identifier.
                result[key] = [
                    tuple(v.replace(schema + ".", "") if isinstance(v, str) else v
                          for v in row) for row in rows
                ]
            if cloud:
                for (table,) in result["tables"]:
                    cur.execute(sql.SQL("SELECT count(*) FROM {}.{}").format(
                        sql.Identifier(schema), sql.Identifier(table)))
                    require(cur.fetchone()[0] == 0, "Cloud application tables are not empty")
            return result


def main():
    stage = "local environment"
    engine = admin = runtime = None
    provisioned = False
    passed = False
    try:
        require("DATABASE_URL" not in os.environ, "Refusing existing DATABASE_URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                     or os.environ.get("RENDER", "").strip().lower() == "true"
                     or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"),
                "Refusing hosted/production execution")
        password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
        require(bool(password), "Existing local Docker test password required")
        check_docker()
        stage = "fresh local ORM reference schema"
        name = "unitrack_pg_cloudschema_" + secrets.token_hex(8)
        with closing(psycopg2.connect(host=HOST, port=PORT, user=USER, dbname=CONTROL,
                                      password=password, options=OPTIONS, connect_timeout=10)) as local:
            local.autocommit = True
            with local.cursor() as cur:
                cur.execute("SELECT current_database(),current_user,current_setting('server_version_num')")
                require(cur.fetchone() == (CONTROL, USER, "170012"), "Unexpected local PostgreSQL identity")
                cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        print("Synthetic local schema reference:", name, flush=True)
        from app.database import db
        import app.models as models
        for module in pkgutil.iter_modules(models.__path__):
            importlib.import_module("app.models." + module.name)
        require(len(db.metadata.tables) == EXPECTED_TABLES, "Unexpected ORM table count")
        engine = create_engine(URL.create(
            "postgresql+psycopg2", username=USER, password=password, host=HOST,
            port=PORT, database=name, query={"options": OPTIONS, "connect_timeout": "10"}),
            hide_parameters=True)
        with engine.begin() as conn:
            db.metadata.create_all(conn)
        with closing(psycopg2.connect(host=HOST, port=PORT, user=USER, dbname=name,
                                      password=password, options=OPTIONS, connect_timeout=10)) as local:
            reference = catalog(local, "public")
        require(len(reference["tables"]) == EXPECTED_TABLES and
                len(reference["sequences"]) == EXPECTED_SEQUENCES, "Unexpected local reference inventory")
        print("PASS: fresh 30-table ORM reference and 22 sequences", flush=True)

        stage = "verified TLS connection"
        print("Dedicated cloud project:", PROJECT, flush=True)
        host = input("UniTrack Session pooler hostname (no URL or password): ").strip()
        require(re.fullmatch(r"aws-[0-9]+-us-east-2\.pooler\.supabase\.com", host) is not None,
                "Expected dedicated region Session pooler hostname")
        cert = Path(input("Supabase SSL CA certificate file path: ").strip().strip('"')).expanduser().resolve()
        require(cert.is_file(), "Certificate file is missing")
        admin_password = hidden("Existing UniTrack PostgreSQL database password: ")
        require(bool(admin_password), "Administrative database password required")
        args = dict(host=host, port=5432, dbname="postgres", sslmode="verify-full",
                    sslrootcert=str(cert), connect_timeout=15, application_name="unitrack_schema_verification")
        admin = psycopg2.connect(user="postgres." + PROJECT, password=admin_password, **args)
        del admin_password
        with admin:
            with admin.cursor() as cur:
                cur.execute("SELECT current_database(),current_user,current_setting('server_version_num')")
                require(cur.fetchone() == ("postgres", "postgres", "170012"), "Unexpected cloud identity")
                require(admin.info.ssl_in_use, "Cloud TLS missing")
                cur.execute("""SELECT r.rolcanlogin, r.rolsuper, r.rolcreatedb, r.rolcreaterole,
                    r.rolreplication,r.rolbypassrls,
                    pg_has_role(r.oid,'unitrack_owner','MEMBER'),
                    has_schema_privilege(r.oid,'unitrack','USAGE'),
                    has_schema_privilege(r.oid,'unitrack','CREATE')
                    FROM pg_roles r WHERE rolname='unitrack_runtime'""")
                require(cur.fetchone() == (False,False,False,False,False,False,False,True,False),
                        "Unexpected runtime role state; refusing password or login changes")
                cur.execute("""SELECT count(*) FROM pg_tables
                    WHERE schemaname='unitrack' AND tableowner='unitrack_owner' AND rowsecurity""")
                require(cur.fetchone()[0] == EXPECTED_TABLES, "Cloud ownership/RLS verification failed")
                cur.execute("""SELECT count(*) FROM pg_policies WHERE schemaname='unitrack'
                    AND policyname='runtime_backend' AND roles=ARRAY['unitrack_runtime']::name[]
                    AND cmd='ALL' AND qual='true' AND with_check='true'""")
                require(cur.fetchone()[0] == EXPECTED_TABLES, "Unexpected runtime RLS policies")
                cur.execute("""SELECT count(*) FROM storage.objects WHERE bucket_id='unitrack-photos'""")
                require(cur.fetchone()[0] == 0, "Storage bucket must remain empty")
        print("PASS: cloud identity, verified TLS, NOLOGIN runtime and RLS preflight", flush=True)
        stage = "exact schema parity"
        cloud = catalog(admin, SCHEMA, cloud=True)
        different = [key for key in reference if reference[key] != cloud[key]]
        if different:
            print("Schema differences:", ", ".join(different), flush=True)
            for key in different:
                # Schema identifiers only, never application row values or connection data.
                left, right = set(reference[key]), set(cloud[key])
                print(key, "local-only:", len(left - right), "cloud-only:", len(right - left))
                print("Affected identifiers:", ", ".join(sorted({str(row[0]) for row in left ^ right})))
            raise VerificationError("Schema parity failed; do not migrate or enable login")
        print("PASS: table, column, constraint, index and sequence definitions match; all cloud tables empty",
              flush=True)

        stage = "private runtime credential provisioning"
        require(input("Type PROVISION UNITRACK RUNTIME to continue: ").strip() ==
                "PROVISION UNITRACK RUNTIME", "Credential provisioning cancelled")
        print("Use a unique password generated and saved in your password manager (at least 32 characters).")
        runtime_password = hidden("New unitrack_runtime password: ")
        require(len(runtime_password) >= 32, "Runtime password must be at least 32 characters")
        require(runtime_password == hidden("Repeat new unitrack_runtime password: "), "Passwords differ")
        # Generate SCRAM verifier locally; never send the plaintext as SQL text.
        verifier = encrypt_password(runtime_password, RUNTIME, scope=admin, algorithm="scram-sha-256")
        with admin:
            with admin.cursor() as cur:
                cur.execute("SELECT rolcanlogin FROM pg_roles WHERE rolname='unitrack_runtime'")
                require(cur.fetchone() == (False,), "Runtime role changed; stop")
                cur.execute("ALTER ROLE unitrack_runtime LOGIN PASSWORD %s", (verifier,))
        provisioned = True
        del verifier
        print("PASS: restricted runtime login provisioned", flush=True)

        stage = "independent authenticated runtime connection"
        runtime = psycopg2.connect(user=RUNTIME + "." + PROJECT, password=runtime_password, **args)
        del runtime_password
        require(runtime.info.ssl_in_use, "Runtime TLS missing")
        with runtime.cursor() as cur:
            cur.execute("SELECT current_database(),current_user,current_schema()")
            require(cur.fetchone() == ("postgres", RUNTIME, SCHEMA), "Unexpected runtime identity/search path")
            cur.execute("""SELECT pg_has_role(current_user,'unitrack_owner','MEMBER'),
                pg_has_role(current_user,'postgres','MEMBER'),
                pg_has_role(current_user,'service_role','MEMBER'),
                has_schema_privilege(current_user,'unitrack','CREATE'),
                has_database_privilege(current_user,current_database(),'CREATE'),
                has_schema_privilege(current_user,'public','CREATE')""")
            require(cur.fetchone() == (False,False,False,False,False,False), "Runtime privilege escalation path")
            for (table,) in cloud["tables"]:
                cur.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table)))
                require(cur.fetchone()[0] == 0, "Unexpected cloud rows or incorrect search path")
            print("PASS: real runtime login, private search path and all 30 table reads", flush=True)

            stage = "runtime transaction probe"
            # Explicit negative ID avoids advancing any persistent sequence.
            probe = "ut028_probe_" + secrets.token_hex(8)
            cur.execute("""INSERT INTO users
                (id,first_name,last_name,username,email,phone,language,password_hash,role,is_active_user)
                VALUES (-1,'Synthetic','Probe',%s,%s,'0000000000','en',
                        'not-a-real-password-hash','estudiante',false)""", (probe, probe+"@example.test"))
            cur.execute("SELECT username FROM users WHERE id=-1")
            require(cur.fetchone() == (probe,), "Runtime readback failed")
            cur.execute("UPDATE users SET last_name='Updated' WHERE id=-1")
            require(cur.rowcount == 1, "Runtime update failed")
            cur.execute("DELETE FROM users WHERE id=-1")
            require(cur.rowcount == 1, "Runtime delete failed")
            cur.execute("SAVEPOINT denied_ddl")
            denied = False
            try:
                cur.execute("CREATE TABLE unitrack.ut028_runtime_auth_probe (id integer)")
            except psycopg2.errors.InsufficientPrivilege:
                denied = True
            finally:
                cur.execute("ROLLBACK TO SAVEPOINT denied_ddl")
            require(denied, "Runtime unexpectedly permitted schema creation")
        runtime.rollback()
        with runtime:
            with runtime.cursor() as cur:
                cur.execute("SELECT count(*) FROM users")
                require(cur.fetchone()[0] == 0, "Synthetic rows remain")
        print("PASS: authenticated runtime CRUD, denied CREATE and rollback; no synthetic rows remain", flush=True)
        passed = True
    except (KeyboardInterrupt, EOFError):
        print("STOP:", stage, "cancelled")
    except VerificationError as error:
        print("FAIL:", stage, "-", error, flush=True)
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(private details suppressed)", flush=True)
    finally:
        if runtime is not None:
            runtime.close()
        if provisioned and not passed and admin is not None:
            try:
                admin.rollback()
                with admin:
                    with admin.cursor() as cur:
                        cur.execute("ALTER ROLE unitrack_runtime NOLOGIN")
                print("PASS: newly enabled runtime login disabled after failed verification")
            except Exception:
                print("REVIEW REQUIRED: check runtime login state through Supabase before retrying")
        if admin is not None:
            admin.close()
        if engine is not None:
            engine.dispose()
    print("Cloud ORM schema parity and runtime authentication:", "PASS" if passed else "REVIEW REQUIRED")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
