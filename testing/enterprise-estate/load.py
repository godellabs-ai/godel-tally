#!/usr/bin/env python3
"""Sends a generated estate through Tally's import preview/commit API, one file per batch.

Usage: load.py ESTATE_DIR --env TALLY_ENV_FILE [--api https://127.0.0.1:2357] [--commit] [--only ADAPTER]

The collector-import credential is derived from TALLY_SECRET_KEY in the env file at run time and
is never printed or stored. Without --commit only the server-side preview runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path


def token(env_file: Path) -> str:
    for line in env_file.read_text().splitlines():
        if line.startswith("TALLY_SECRET_KEY="):
            key = bytes.fromhex(line.split("=", 1)[1].strip().strip('"'))
            return hashlib.sha256(b"tally/collector-import/v1\0" + key).hexdigest()
    raise SystemExit("TALLY_SECRET_KEY is not set in the env file")


def post(api: str, path: str, body: dict, credential: str) -> tuple[int, dict]:
    request = urllib.request.Request(f"{api}/api/v1/tally/{path}", data=json.dumps(body).encode(), method="POST",
                                     headers={"content-type": "application/json", "x-tally-collector-token": credential})
    # Loopback only; the preview's certificate names its public address.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(request, context=context, timeout=600) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        text = error.read().decode(errors="replace")
        try:
            return error.code, json.loads(text)
        except json.JSONDecodeError:
            return error.code, {"error": text[:500]}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("estate", type=Path)
    parser.add_argument("--env", type=Path, required=True)
    parser.add_argument("--api", default="https://127.0.0.1:2357")
    parser.add_argument("--commit", action="store_true")
    parser.add_argument("--only", action="append")
    args = parser.parse_args()
    if not args.api.startswith(("https://127.0.0.1", "http://127.0.0.1")):
        raise SystemExit("the loader only talks to a loopback Tally API")
    credential = token(args.env)
    manifest = json.loads((args.estate / "manifest.json").read_text())
    failed = 0
    for source in manifest["sources"]:
        if args.only and source["adapter"] not in args.only:
            continue
        for index, name in enumerate(source["files"]):
            preview = {
                "adapter": source["adapter"], "connector_instance_id": source["connector_instance_id"],
                "friendly_name": source["friendly_name"], "source_lineage_id": f"{manifest['estate']}_{source['adapter']}",
                "checkpoint": f"{manifest['estate']}-{manifest['generated_at']}-{index:03d}",
                "data": (args.estate / name).read_text(),
            }
            for key in ("observed_at", "cloud_scope", "casb_account_id"):
                if key in source:
                    preview[key] = source[key]
            status, result = post(args.api, "imports/preview", preview, credential)
            if status != 200:
                failed += 1
                print(f"PREVIEW {status} {source['adapter']} {name}: {json.dumps(result)[:600]}")
                continue
            line = f"{source['adapter']:<26} {name:<28} accepted={result.get('stats', {}).get('accepted', result.get('accepted'))} discarded={result.get('stats', {}).get('discarded', '?')}"
            if args.commit:
                status, receipt = post(args.api, "imports", {**preview, "confirm_canonical_digest": result["canonical_digest"]}, credential)
                if status != 200:
                    failed += 1
                    print(f"COMMIT {status} {source['adapter']} {name}: {json.dumps(receipt)[:600]}")
                    continue
                line += f" committed={receipt.get('accepted')} dedup={receipt.get('deduplicated')}"
            print(line, flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
