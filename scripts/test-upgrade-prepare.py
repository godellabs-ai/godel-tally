#!/usr/bin/env python3
"""Run the combined-runtime prepare branch with isolated database/installer fixtures."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

scripts = Path(__file__).resolve().parent
source = (scripts/'upgrade-tally-to-gate.sh').read_text()
definitions, phases = source.split('\nif [ "$phase" = prepare ]; then', 1)
fixture = r'''
docker() { printf 'docker %s\n' "$*" >> "$state_dir/events"; }
stage_certificate() { touch "$state_dir/staging.crt" "$state_dir/staging.key"; }
select_port() { printf '%s' "$1"; }
curl() {
    local output
    while [ "$#" -gt 0 ]; do if [ "$1" = -o ]; then output="$2"; break; fi; shift; done
    cp "$TEST_INSTALLER" "$output"
}
tally_query() {
    case "$1" in *max\(version\)*) printf '%s\n' "$TEST_SOURCE_HEAD" ;; *) printf '1\n' ;; esac
}
pause_combined_writers() {
    [ -f "$maintenance_dir/read-only" ] || exit 1
    [ "$TEST_CASE" != drain-failed ] || fail 'fixture drain timeout'
    printf 'drained\n' >> "$state_dir/events"
}
tally_dump() { grep -q '^drained$' "$state_dir/events" || exit 1; printf 'fixture-backup'; }
compose_gate() {
    printf 'gate %s\n' "$*" >> "$state_dir/events"
    case "$*" in
        *'pg_restore --list') cat > /dev/null; printf '1; 0 1 TABLE DATA public compatible tally\n' ;;
        *pg_restore*) cat > "$state_dir/restored"; [ "$TEST_CASE" != restore-failed ] ;;
        *'up '*worker)
            grep -qx 'GGATE_TALLY_MIGRATION_MODE=1' "$(read_record gate_dir)/.env" || exit 1
            [ ! -f "$maintenance_dir/read-only" ] || exit 1
            [ "$TEST_CASE" != schema-init-failed ] ;;
    esac
}
import_users() { :; }
reconcile_registry() { :; }
verify_url() { [ "$TEST_CASE" != health-failed ] || fail 'fixture health check failed'; }
verify_counts() { :; }
'''
installer = '''#!/bin/sh
while [ "$#" -gt 0 ]; do
    if [ "$1" = --dir ]; then gate="$2"; break; fi
    shift
done
mkdir -p "$gate"
printf 'JWT_SECRET=fixture-gate-key\n' > "$gate/.env"
mkdir -p "$gate/console-config"
if [ "$TEST_CASE" != unknown-version ]; then
    printf '%s' "$TEST_GATE_HEAD" > "$gate/console-config/tally-schema-head.txt"
fi
'''

success = {'success', 'newer-version', 'older-version', 'unknown-version', 'restore-failed'}
for case in [*sorted(success), 'drain-failed', 'rekey-failed', 'health-failed', 'schema-init-failed']:
    with tempfile.TemporaryDirectory(prefix='tally-prepare-fixture-') as temporary:
        root = Path(temporary)
        (root/'scripts').mkdir()
        shutil.copyfile(scripts/'runtime-common.sh', root/'scripts/runtime-common.sh')
        runner = root/'scripts/prepare.sh'
        runner.write_text(definitions + fixture + '\nif [ "$phase" = prepare ]; then' + phases)
        payload = root/'installer.sh'; payload.write_text(installer)
        checksum = hashlib.sha256(installer.encode()).hexdigest()
        binary = root/'tallyd'
        binary.write_text('''#!/bin/bash
set -eu
[ "$1" = rekey-for-gate ]
[ "$TALLY_IMPORT_PG_PORT" = 55432 ]
grep -qx 'TALLY_SECRET_KEY=fixture-source-key' "$TALLY_UPGRADE_SOURCE_ENV"
[ "$TEST_CASE" != rekey-failed ]
''')
        binary.chmod(0o700)
        key = root/'registration-key'; key.write_text('fixture-registration-secret')
        env = {k: v for k, v in os.environ.items() if not k.startswith(('TALLY_', 'TALLY_UPGRADE_'))}
        state = root/'state/gate-upgrade'
        maintenance = root/'maintenance'
        source_head, gate_head = ('13', '12') if case == 'newer-version' else ('12', '18') if case == 'older-version' else ('18', '18')
        env.update(TALLY_RUNTIME_MODE='combined', TALLY_POSTGRES_MODE='native', TALLY_BINARY=str(binary),
                   TALLY_SECRET_KEY='fixture-source-key', TALLY_UPGRADE_STATE_DIR=str(state.parent),
                   TALLY_MAINTENANCE_DIR=str(maintenance), TEST_INSTALLER=str(payload), TEST_CASE=case,
                   TEST_SOURCE_HEAD=source_head, TEST_GATE_HEAD=gate_head)
        result = subprocess.run(['bash', str(runner), 'prepare', '--console-url', 'https://gate.example:9443',
                                 '--registration-key-file', str(key), '--gate-dir', str(root/'gate'),
                                 '--release-version', '1.2.3', '--installer-sha256', checksum],
                                env=env, text=True, capture_output=True, timeout=10)
        output = result.stdout + result.stderr
        assert (result.returncode == 0) == (case in success), output
        assert (state/'mode').read_text() == 'combined', output
        assert (state/'tally.env').stat().st_mode & 0o777 == 0o600
        events = (state/'events').read_text()
        assert 'docker info' in events and 'docker compose version' in events
        assert 'stop postgres' not in events and ' down' not in events
        assert 'dropdb' not in events and 'createdb' not in events, events
        if case in success:
            assert (state/'status').read_text() == 'ready_for_cutover', output
            assert (maintenance/'read-only').exists() and (state/'writers-paused').exists()
            assert (state/'restored').read_bytes() == (state/'tally-before-gate.dump').read_bytes()
            assert events.index('gate stop worker') < events.index('drained') < events.index('pg_restore')
            assert not (state/'failure_reason').exists(), output
            assert (state/'migration_warning').exists() == (case != 'success'), output
        else:
            assert (state/'status').read_text() == 'failed', output
            assert not (maintenance/'read-only').exists() and not (state/'writers-paused').exists()
        print('PASS: combined prepare ' + case)
