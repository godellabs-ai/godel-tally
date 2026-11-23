"""Regenerate connector-catalog.json from the web console's catalog, so the TUI shows the same
integration cards. Run from the repository root after editing apps/web/lib/connector-catalog.ts:

    python3 apps/tally-terminal/assets/extract_connector_catalog.py
"""
import json, re, pathlib

root = pathlib.Path(__file__).resolve().parents[3]
source = (root / "apps/web/lib/connector-catalog.ts").read_text()
categories = [
    {"id": m[0], "label": m[1], "description": m[2]}
    for m in re.findall(r'id: "([^"]+)",\s*label: "([^"]+)",\s*description:\s*"([^"]+)"', source)
]
def objects(text):
    """Top-level `{ ... }` literals in an array, skipping braces inside strings."""
    depth, start, quote, escape = 0, 0, None, False
    for i, c in enumerate(text):
        if quote:
            escape = c == "\\" and not escape
            if c == quote and not escape:
                quote = None
            continue
        if c in "\"'`":
            quote = c
        elif c == "{":
            depth += 1
            if depth == 1:
                start = i
        elif c == "}":
            depth -= 1
            if depth == 0:
                yield text[start:i + 1]
        elif c == "]" and depth == 0:
            return

catalog = source[source.index("export const CONNECTOR_CATALOG"):]
catalog = catalog[catalog.index("= [") + 3:]
items = []
for block in objects(catalog):
    def field(name):
        match = re.search(name + r':\s*"((?:[^"\\]|\\.)*)"', block)
        return json.loads('"' + match.group(1) + '"') if match else None
    types = re.search(r"connectorTypes:\s*\[([^\]]*)\]", block)
    items.append({
        "schema_id": field("schemaId"), "title": field("title"), "description": field("description"),
        "category": field("category"), "connector_types": re.findall(r'"([^"]+)"', types.group(1)) if types else [],
    })
out = pathlib.Path(__file__).with_name("connector-catalog.json")
out.write_text(json.dumps({"categories": categories, "items": items}, indent=1, ensure_ascii=False) + "\n")
print(f"{len(categories)} categories, {len(items)} connectors -> {out}")
