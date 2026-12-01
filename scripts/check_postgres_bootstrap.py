"""First PostgreSQL compatibility gate against the dedicated local Docker test DB.

Run from the repository root with UNITRACK_TEST_DB_PASSWORD already set.
This test intentionally leaves synthetic tables/records for inspection.
It refuses nonempty public schemas and never targets an arbitrary DATABASE_URL.
"""
import os
import secrets
import sys
from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import URL

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    if os.environ.get("DATABASE_URL"):
        raise SystemExit("Refusing to run with an existing DATABASE_URL.")
    if (os.environ.get("RENDER_SERVICE_ID")
            or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
            or os.environ.get("RENDER", "").strip().lower() == "true"
            or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"):
        raise SystemExit("Refusing to run in a hosted/production environment.")
    password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
    if not password:
        raise SystemExit("Set UNITRACK_TEST_DB_PASSWORD to the Docker test password.")
    url = URL.create(
        "postgresql+psycopg2", username="unitrack_test", password=password,
        host="127.0.0.1", port=55432, database="unitrack_test",
        query={"connect_timeout": "10"},
    )
    probe = create_engine(url)
    try:
        with probe.connect() as connection:
            actual = connection.execute(text(
                "SELECT current_database(), current_user"
            )).one()
            if tuple(actual) != ("unitrack_test", "unitrack_test"):
                raise SystemExit("Unexpected database or role; stopping.")
            if inspect(connection).get_table_names(schema="public"):
                raise SystemExit("Test database already contains tables; stopping without changes.")
            print("PASS: local PostgreSQL test target is empty", flush=True)
    finally:
        probe.dispose()

    # Only this Python process receives these settings. No local key is read or
    # replaced, no real accounts are copied, and no Supabase connection is used.
    os.environ["DATABASE_URL"] = url.render_as_string(hide_password=False)
    os.environ["SECRET_KEY"] = secrets.token_urlsafe(48)
    os.environ["UNITRACK_INITIAL_ADMIN_PASSWORD"] = secrets.token_urlsafe(24) + "Aa1!"
    os.environ["FLASK_DEBUG"] = "False"
    from app import create_app
    from app.database import db
    from app.models.user_model import User
    from app.services.admin_seed_service import seed_default_admin
    from app.utils.security import hash_password

    app = create_app()
    app.config["TESTING"] = True
    with app.app_context():
        try:
            if db.engine.dialect.name != "postgresql":
                raise AssertionError("Expected PostgreSQL dialect")
            tables = set(inspect(db.engine).get_table_names(schema="public"))
            expected = set(db.metadata.tables)
            if tables != expected or len(expected) != 30:
                raise AssertionError(f"Schema mismatch: expected {len(expected)}, actual {len(tables)}")
            print(f"PASS: Flask startup and schema creation ({len(tables)} tables)")
            admin = db.session.execute(db.select(User).where(User.username == "Admin")).scalar_one()
            assert admin.is_active_user and admin.must_change_password
            assert admin.role == "administrativo"
            uid = admin.id
            assert seed_default_admin() == uid
            assert db.session.execute(db.select(db.func.count(User.id))).scalar_one() == 1
            print("PASS: synthetic administrator seeding is idempotent")
            member = User(username="PgSyntheticMember", email="pg-member@example.test",
                          first_name="Synthetic", last_name="Member", phone="0000000000",
                          role="estudiante", language="es", is_active_user=True,
                          password_hash=hash_password(secrets.token_urlsafe(24)))
            db.session.add(member)
            db.session.commit()
            member_id = member.id
            db.session.remove()
            assert db.session.get(User, member_id).username == "PgSyntheticMember"
            print("PASS: ORM insert, commit and readback")
        finally:
            db.session.remove()
            db.engine.dispose()
    with app.test_client() as client:
        assert client.get("/").status_code == 200
        assert client.get("/auth/login-page").status_code == 200
        print("PASS: public landing and login page")
    print("PostgreSQL bootstrap gate: PASS (synthetic data only)")


if __name__ == "__main__":
    main()
