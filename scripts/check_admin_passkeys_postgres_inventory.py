"""Verify the CI-only PostgreSQL schema against current SQLAlchemy metadata."""
import os
from pathlib import Path
import sys

from sqlalchemy import create_engine, inspect, text

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_unitrack import UniTrackTests


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("UNITRACK_CI_DISPOSABLE_POSTGRES") != "true":
        raise SystemExit("Refusing outside dedicated disposable GitHub CI")
    if os.environ.get("DATABASE_URL"):
        raise SystemExit("Refusing inherited database URL")
    UniTrackTests.setUpClass()
    engine = None
    try:
        fixture = UniTrackTests()
        engine = create_engine("postgresql+psycopg2://postgres:disposable-ci-only@127.0.0.1:55432/postgres",
                               hide_parameters=True)
        with engine.connect() as conn:
            conn.execute(text("SET TRANSACTION READ ONLY"))
            inspector = inspect(conn)
            expected = {table.name: set(table.columns.keys()) for table in fixture.db.metadata.sorted_tables}
            assert len(expected) == 32
            assert set(inspector.get_table_names(schema="unitrack")) == set(expected)
            for name, columns in expected.items():
                assert {col["name"] for col in inspector.get_columns(name, schema="unitrack")} == columns, name
            conn.rollback()
        print("PASS: migrated 32-table PostgreSQL inventory matches current ORM metadata")
    finally:
        if engine:
            engine.dispose()
        UniTrackTests.tearDownClass()
        UniTrackTests.doClassCleanups()


if __name__ == "__main__":
    main()
