#!/usr/bin/env bash
# Waits for a local Tally to answer, then says so once, with the address and the next step.
# prod-run.sh hands the terminal to the server, so it cannot print anything after the server is up.
set -uo pipefail
url="${1:?usage: announce-ready.sh URL}"
command -v curl >/dev/null || exit 0
for _ in $(seq 1 180); do
    # The launcher became the server (exec), so this is gone as soon as the server stops.
    kill -0 "$PPID" 2>/dev/null || exit 0
    # -k: a local install uses its own certificate, which curl does not know.
    if curl -ksf --max-time 2 -o /dev/null "$url/api/v1/tally/health/ready"; then
        printf '\n  Gödel Tally is ready: %s\n' "$url"
        printf '  Open it in your browser. A new install starts by creating the first administrator.\n'
        printf '  Your browser will warn about the local certificate. That is expected here; continue past it.\n'
        printf '  Getting started: https://godel-labs.ai/docs/tally/installation\n'
        printf '  Community:       https://discord.com/invite/HGXeCxJ532\n\n'
        exit 0
    fi
    sleep 1
done
printf '\n  Gödel Tally has not answered at %s yet. Check the messages above.\n\n' "$url"
