#!/usr/bin/env bash
# Fails when internal operating notes, hostnames or personal data are tracked in the public tree.
# Usage: scripts/scrub-check.sh [repository-directory]
set -uo pipefail
cd "${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
status=0
# fail PATTERN DESCRIPTION [pathspec...]: report every tracked file matching the extended regex.
fail() {
    local pattern="$1" description="$2"; shift 2
    if git grep -nIE -e "$pattern" -- "${@:-.}" ":(exclude)scripts/scrub-check.sh" >/dev/null 2>&1; then
        echo "FAIL: $description"
        git grep -nIE -e "$pattern" -- "${@:-.}" ":(exclude)scripts/scrub-check.sh" | cut -d: -f1,2 | sed 's/^/    /'
        status=1
    fi
}
fail 'tally-handoff|handoff-runtime|Team validation and development handoff' \
    'README must not contain the internal team handoff section' README.md
# Patterns are assembled so that this script does not contain the values it looks for.
preview_ip='62\.169\.20\.1''85'
vm_name='vmi28''05702'
fail "$preview_ip|$vm_name" 'a live preview server address or its VM name is in the tree'
fail '[Rr]aman''an' 'a real person'"'"'s first name is used in a fixture'
fail 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' 'a private key file is tracked (generate test keys at test time)' \
    ':(glob)**/*.pem' ':(glob)**/*.key'
[ "$status" = 0 ] && echo "scrub-check: ok"
exit "$status"
