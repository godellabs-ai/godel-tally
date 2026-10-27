#!/usr/bin/env python3
"""Build Tally's reviewed metadata snapshot from Docker's published MCP catalog.

Usage: python3 scripts/update-mcp-catalog.py /path/to/catalog.yaml YYYY-MM-DD
Requires PyYAML. Network fetching and review are deliberately separate from generation.
Never use allowHosts: those are services a server calls, not MCP server endpoints.
"""
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml

raw = Path(sys.argv[1]).read_bytes()
registry = yaml.safe_load(raw)["registry"]
popular = sorted(
    ((key, value) for key, value in registry.items() if value.get("image")),
    key=lambda item: (-item[1].get("metadata", {}).get("pulls", 0), item[0]),
)[:100]
selected = dict(popular)
selected.update((key, value) for key, value in registry.items() if value.get("type") == "remote")
ranks = {key: rank for rank, (key, _) in enumerate(popular, 1)}
entries = []
for key, value in sorted(selected.items()):
    remote = value.get("remote", {}).get("url")
    endpoint = urlsplit(remote) if remote else None
    # Only fixed public endpoints without embedded credentials or interpolation.
    if endpoint and (endpoint.scheme != "https" or endpoint.username or endpoint.query
                     or endpoint.fragment or "${" in remote):
        continue
    image = value.get("image", "").split("@")[0]
    entries.append({
        "id": "mcp." + key,
        "name": value.get("title", key),
        "aliases": [key],
        "images": [image] if image else [],
        "endpoints": [{"host": endpoint.hostname, "path": endpoint.path or "/"}]
                     if endpoint else [],
        "source_url": value.get("source") or "https://github.com/docker/mcp-registry/tree/main/servers/" + key,
        "docker_pulls": value.get("metadata", {}).get("pulls", 0),
        "popularity_rank": ranks.get(key),
    })
snapshot = {
    "version": sys.argv[2],
    "source_url": "https://desktop.docker.com/mcp/catalog/v3/catalog.yaml",
    "source_sha256": hashlib.sha256(raw).hexdigest(),
    "popularity_basis": "Top 100 packaged servers by Docker catalog image pulls, plus published remote servers. Pulls are an adoption proxy, not global MCP usage.",
    "entries": entries,
}
destination = Path(__file__).resolve().parents[1] / "registry-data/mcp-catalog.json"
destination.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n")
print(f"Wrote {len(entries)} servers to {destination}")
