#!/usr/bin/env python3
"""Exercise the upgrade's real verification function with fixture databases."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


script = Path(__file__).resolve().with_name("upgrade-tally-to-gate.sh")
definitions = script.read_text().split('\nif [ "$phase" = prepare ]; then', 1)[0]
fixture = r'''
tally_count() {
    if [ "$1" = tally_auth_users ]; then echo 1; else echo 2; fi
}
gate_count() {
    if [ "$1" = tally_auth_users ]; then echo 1
    elif [ "$TEST_CASE" = missing-table ] && [ "$1" = findings ]; then return 1
    elif [ "$TEST_CASE" = fewer-rows ]; then echo 1
    elif [ "$TEST_CASE" = growth ]; then echo 3
    else echo 2; fi
}
compose_tally() {
    if [ "$TEST_CASE" = tally-query-failed ]; then return 1; fi
    printf 'copied-b\ncopied-a\n'
}
compose_gate() {
    case "$TEST_CASE" in
        gate-query-failed) return 1 ;;
        replaced-row) printf 'copied-a\nnew-gate-row\n' ;;
        fewer-rows) printf 'copied-a\n' ;;
        growth) printf 'new-gate-row\ncopied-b\ncopied-a\n' ;;
        *) printf 'copied-a\ncopied-b\n' ;;
    esac
}
verify_users() { echo 'Verified user identities'; }
verify_registry() { echo 'Verified registry decisions'; }
verify_counts
'''


def check_verification():
    cases = [
        ("growth", None),
        ("equal", None),
        ("replaced-row", "installations is missing 1 copied Tally rows in Gate"),
        ("fewer-rows", "installations is missing 1 copied Tally rows in Gate"),
        ("tally-query-failed", "Could not read Tally installations primary keys"),
        ("gate-query-failed", "Could not read Gate installations primary keys"),
        ("missing-table", "findings is unavailable in Tally or Gate"),
    ]
    with tempfile.TemporaryDirectory(prefix="tally-upgrade-verification-") as directory:
        root = Path(directory)
        (root / "scripts").mkdir()
        runner = root / "scripts/verify.sh"
        runner.write_text(definitions + fixture)
        for case, error in cases:
            state = root / case
            result = subprocess.run(
                ["bash", str(runner), "fixture"], cwd=root, capture_output=True, text=True,
                env={**os.environ, "TALLY_UPGRADE_STATE_DIR": str(state), "TEST_CASE": case},
                timeout=10,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            assert "Verified user identities" in result.stdout
            assert "Verified registry decisions" in result.stdout
            assert not (state / "gate-upgrade/failure_reason").exists()
            if error is None:
                assert "Verified audit_log:" in result.stdout, result.stdout
                assert not (state / "gate-upgrade/migration_warning").exists()
            else:
                warnings = (state / "gate-upgrade/migration_warning").read_text()
                assert error in warnings, warnings
            assert not list(state.glob("gate-upgrade/verification-keys.*"))
            print(f"PASS: {case}")


def check_optional_imports():
    imports = r'''
tally_query() { printf 'fixture|t\n'; }
compose_gate() {
    [ "$TEST_CASE" != missing-schema ] || return 1
    case "$*" in
        *'password_hash IS NULL'*) if [ "$TEST_CASE" = passwordless ]; then echo 1; else echo 0; fi ;;
        *'LEFT JOIN users'*) echo 1 ;;
        *'JOIN users'*) echo 0 ;;
        *'SELECT count(*) FROM tally_auth_users'*) echo 1 ;;
        *'SELECT key,'*) printf 'fixture|f\n' ;;
        *'SELECT COALESCE(sanctioned'*) echo t ;;
        *'SELECT count(*) FROM ai_providers p JOIN'*) echo 0 ;;
        *'-v ON_ERROR_STOP=1 -q'*) cat > /dev/null; return 1 ;;
        *) echo "Unexpected query: $*" >&2; return 1 ;;
    esac
}
import_users
verify_users
reconcile_registry
verify_registry
'''
    for case in ["incomplete-accounts", "passwordless", "missing-schema"]:
        with tempfile.TemporaryDirectory(prefix="tally-import-checks-") as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            for name in ["import-tally-users-to-gate.sql", "import-tally-registry-to-gate.sql"]:
                shutil.copyfile(script.with_name(name), root / "scripts" / name)
            runner = root / "scripts/verify.sh"
            runner.write_text(definitions + imports)
            result = subprocess.run(
                ["bash", str(runner), "fixture"], capture_output=True, text=True,
                env={**os.environ, "TALLY_UPGRADE_STATE_DIR": str(root / "state"), "TEST_CASE": case}, timeout=10,
            )
            assert result.returncode == 0, result.stdout + result.stderr
            state = root / "state/gate-upgrade"
            assert not (state / "failure_reason").exists()
            warnings = (state / "migration_warning").read_text()
            assert "account" in warnings and "registry" in warnings, warnings
            assert len(warnings.splitlines()) >= 3, warnings
            print(f"PASS: optional imports {case}")


if __name__ == "__main__":
    check_verification()
    check_optional_imports()
