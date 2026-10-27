#!/usr/bin/env python3
"""Exercise data transfer across database schema versions, optionally using disposable PostgreSQL."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


source = Path(__file__).with_name("upgrade-tally-to-gate.sh").read_text()
definitions = source.split('\nif [ "$phase" = prepare ]; then', 1)[0]
fixture = r'''
compose_tally() {
    [ "$TEST_CASE" != source-query-failed ] || return 1
    printf '%s\n' "$TEST_SOURCE_HEAD"
}
check_migration_versions
'''


def run_fixture(root, case, source_head, gate_head, body, **extra_env):
    state = root / case / "gate-upgrade"
    state.mkdir(parents=True)
    gate = root / case / "gate"
    config = gate / "console-config"
    config.mkdir(parents=True)
    if gate_head is not None:
        (config / "tally-schema-head.txt").write_text(gate_head)
    (state / "gate_dir").write_text(str(gate))
    runner = root / "scripts/verify.sh"
    runner.write_text(definitions + body)
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("TALLY_", "PG"))}
    result = subprocess.run(
        ["bash", str(runner), "fixture"], capture_output=True, text=True,
        env={**environment, "TALLY_UPGRADE_STATE_DIR": str(state.parent),
             "TALLY_RUNTIME_MODE": "legacy", "TEST_CASE": case,
             "TEST_SOURCE_HEAD": source_head, **extra_env}, timeout=30,
    )
    return result, state


def check_versions():
    cases = [
        ("equal", "18", "18", False),
        ("inventory-target-too-old", "13", "12", True),
        ("older", "16", "18", True),
        ("newer", "18", "17", True),
        ("missing-head", "18", None, True),
        ("invalid-head", "18", "17; DROP TABLE findings", True),
        ("empty-source-head", "", "18", True),
        ("invalid-source-head", "unknown", "18", True),
        ("source-query-failed", "18", "17", True),
    ]
    with tempfile.TemporaryDirectory(prefix="tally-upgrade-migrations-") as directory:
        root = Path(directory)
        (root / "scripts").mkdir()
        for case, tally, gate, warning in cases:
            result, state = run_fixture(root, case, tally, gate, fixture)
            assert result.returncode == 0, result.stdout + result.stderr
            assert (state / "migration_warning").exists() == warning, case
            assert not (state / "failure_reason").exists(), case
            if warning:
                assert "Data transfer will continue." in (state / "migration_warning").read_text()
            print(f"PASS: {case}")


def check_restore(command, environment):
    def query(db, sql):
        return command("psql", "-U", db, "-d", db, "-AtX",
                       "-v", "ON_ERROR_STOP=1", input=sql)

    query("postgres", """
        DO $$ BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='tally') THEN CREATE ROLE tally LOGIN; END IF;
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='ggate') THEN CREATE ROLE ggate LOGIN SUPERUSER; END IF;
        END $$;
    """)
    with tempfile.TemporaryDirectory(prefix="tally-upgrade-restore-") as directory:
        root = Path(directory)
        (root / "scripts").mkdir()
        for case, source_head, gate_head in [
            ("equal", "18", "18"), ("newer", "18", "12"),
            ("older", "12", "18"), ("unknown", "18", None),
        ]:
            for db in ("tally", "ggate"):
                command("dropdb", "-U", "postgres", "--if-exists", db)
                command("createdb", "-U", "postgres", "-O", db, db)
            for db, head, checksum in [("tally", source_head, "ab"),
                                       ("ggate", gate_head or "12", "cd")]:
                query(db, f"""
                    CREATE TABLE _sqlx_migrations (
                        version BIGINT PRIMARY KEY, checksum TEXT NOT NULL, success BOOLEAN NOT NULL);
                    INSERT INTO _sqlx_migrations VALUES ({head}, '{checksum}', true);
                    CREATE TABLE schema_migrations (filename TEXT PRIMARY KEY);
                    INSERT INTO schema_migrations VALUES ('{db}-migration.sql');
                    CREATE TABLE compatible (id INT PRIMARY KEY, value TEXT);
                    CREATE TABLE extra_column (id INT PRIMARY KEY);
                    CREATE TABLE type_change (id INT PRIMARY KEY, value {'TEXT' if db == 'tally' else 'INT'});
                    CREATE TABLE constrained (id INT PRIMARY KEY CHECK (id > {0 if db == 'tally' else 1}));
                    CREATE TABLE seeded (id INT PRIMARY KEY, value TEXT);
                    CREATE TABLE sequenced (id SERIAL PRIMARY KEY);
                """)
            query("tally", """
                INSERT INTO compatible VALUES (1, 'preserved');
                ALTER TABLE extra_column ADD COLUMN new_field TEXT;
                INSERT INTO extra_column VALUES (1, 'newer schema');
                INSERT INTO type_change VALUES (1, 'incompatible');
                INSERT INTO constrained VALUES (1);
                INSERT INTO seeded VALUES (1, 'source default');
                INSERT INTO sequenced DEFAULT VALUES;
                CREATE TABLE unsupported (id INT);
                INSERT INTO unsupported VALUES (1);
                CREATE TABLE tally_upgrade_newer_migrations (version INT);
                INSERT INTO tally_upgrade_newer_migrations VALUES (999);
                CREATE TABLE tail_compatible (id INT PRIMARY KEY);
                INSERT INTO tail_compatible VALUES (42);
            """)
            query("ggate", "INSERT INTO seeded VALUES (1, 'Gate default'); CREATE TABLE tail_compatible (id INT PRIMARY KEY);")
            snapshot_sql = "SELECT row_to_json(m) FROM _sqlx_migrations m ORDER BY version;"
            original = query("tally", snapshot_sql)
            target_ledger = query("ggate", snapshot_sql)
            backup = root / f"{case}.dump"
            backup.write_bytes(command("pg_dump", "-U", "tally", "-d", "tally", "-Fc", "--no-owner", binary=True))
            body = fixture + r'''
compose_gate() {
    shift 3
    docker exec -i "$TEST_POSTGRES_CONTAINER" "$@"
}
restore_tally_data "$TEST_BACKUP"
'''
            result, state = run_fixture(root, case, source_head, gate_head, body,
                                        TEST_BACKUP=str(backup), **environment)
            assert result.returncode == 0, result.stdout + result.stderr
            assert not (state / "failure_reason").exists()
            assert "Some Tally data was not transferred" in (state / "migration_warning").read_text()
            log = (state / "data-import.log").read_text()
            assert 'relation "public.unsupported" does not exist' in log, log
            assert 'column "new_field"' in log, log
            assert 'invalid input syntax for type integer' in log, log
            assert 'violates check constraint' in log, log
            assert 'duplicate key value' in log, log
            assert query("tally", snapshot_sql) == original, "source ledger changed"
            assert query("ggate", snapshot_sql) == target_ledger, "Gate migration ledger changed"
            assert query("ggate", "SELECT filename FROM schema_migrations;") == "ggate-migration.sql"
            assert query("ggate", "SELECT to_regclass('tally_upgrade_newer_migrations') IS NULL;") == "t"
            assert query("ggate", "SELECT value FROM compatible WHERE id=1;") == "preserved"
            assert query("ggate", "SELECT id FROM tail_compatible;") == "42", "restore stopped after an earlier table failed"
            assert query("ggate", "INSERT INTO sequenced DEFAULT VALUES RETURNING id;").splitlines()[0] == "2", "sequence was not restored"
            assert query("ggate", "SELECT value FROM seeded WHERE id=1;") == "Gate default"
            assert query("ggate", "SELECT count(*) FROM extra_column;") == "0"
            assert query("ggate", "SELECT count(*) FROM type_change;") == "0"
            assert query("ggate", "SELECT count(*) FROM constrained;") == "0"
            print(f"PASS: PostgreSQL {case}: compatible data copied, incompatible data skipped, Gate schema and ledgers retained")


def check_container_postgres(container):
    def command(*args, input=None, binary=False):
        result = subprocess.run(["docker", "exec", "-i", container, *args], input=input,
                                capture_output=True, text=not binary, timeout=30)
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout if binary else result.stdout.strip()

    check_restore(command, {"TEST_POSTGRES_CONTAINER": container})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-container", help="an empty disposable PostgreSQL container (test databases are replaced)")
    args = parser.parse_args()
    check_versions()
    if args.postgres_container:
        check_container_postgres(args.postgres_container)
