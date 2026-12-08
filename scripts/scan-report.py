#!/usr/bin/env python3
"""Lists everything a scan of this computer catches, and how Tally shows it.

Run on the scanned computer, signed in:  python3 scripts/scan-report.py
The scan is a dry run: nothing is sent. Raw files are kept in ~/tally-report/.

Each line is one thing the scan caught, the item it became on the page, its group, and a flag:
  NOT SHOWN    caught, but no item on the page
  TOO OLD      browser use older than the page's 30 days, so not shown (expected)
  WRONG GROUP  shown under a group it does not belong to
Then the page items that no record of this scan explains (other sources, or stale results).
"""
import datetime, json, os, shutil, subprocess, sys

TALLYD = shutil.which("tallyd") or os.path.expanduser("~/.godel-tally/app/tallyd")
OUT = os.path.expanduser("~/tally-report")
GROUP = {"coding": "Coding agents", "models": "Models", "browser": "Browsers", "framework": "Framework agents", "apps": "AI apps", "mcp": "MCP servers"}
# Where an installed app belongs, when it is not a general AI app.
CODING_APPS = {"codex", "cursor", "codeium", "antigravity", "kiro", "trae", "zed", "aider", "opencode", "cursor-agent", "claude-code",
               "gemini-cli", "github-copilot-cli", "goose", "qwen-code", "crush", "warp"}
MODEL_APPS = {"ollama", "lm-studio", "jan", "msty", "gpt4all", "anythingllm", "llama-cpp"}
BROWSER_APPS = {"chatgpt-atlas", "comet"}
EDITOR_HOSTS = {"vscode", "cursor", "windsurf", "antigravity", "kiro", "trae", "vscodium"}
HOST_LABEL = {"vscode": "VS Code", "vscodium": "VSCodium", "jetbrains": "JetBrains"}


def tallyd(*args):
    run = subprocess.run([TALLYD, "cli", *args, "--json"], capture_output=True, text=True)
    if run.returncode:
        sys.exit(f"`tallyd cli {' '.join(args)}` failed:\n{run.stderr.strip()}\n(Not signed in? Run: {TALLYD} cli login)")
    return json.loads(run.stdout)


def describe(r):
    """What was caught, where it should be shown, and the names and ids its page item may carry."""
    t = r["type"]
    if t == "browser_ai_use":
        return f'{r["product_id"]} used in {r["browser"]}', "browser", {r["product_id"]}
    if t == "installed_application":
        s = r["signature_id"]
        want = "coding" if s in CODING_APPS else "models" if s in MODEL_APPS else "browser" if s in BROWSER_APPS else "apps"
        return f'{r["name"]} (app)', want, {r["name"], s, f"software:{s}"}
    if t == "extension":
        s = r["signature_id"]
        return f'{s.removeprefix("extension.")} extension in {r["host"]}', "coding" if r["host"] in EDITOR_HOSTS else "browser", {s, f"software:{s}", r["extension_id"]}
    if t == "running_process":
        return f'{r["name"]} (running, {r["kind"]})', {"agent": "coding", "model_runtime": "models"}.get(r["kind"], "apps"), {r["name"]}
    if t == "model_server":
        return f'{r["fingerprint_id"]} model server on port {r["port"]}', "models", {r["fingerprint_id"], *r.get("models", [])}
    if t == "model_artifact":
        return f'{r["model"]} model in {r["store"]}', "models", {r["model"]}
    if t == "mcp_server":
        return f'{r["server_name"]} MCP server in {r["client"]}', "mcp", {r["server_name"], r.get("package") or "", r.get("remote_host") or ""}
    return t, "?", set()


def keys(item):
    found = {item["name"], *(item.get("ai_ids") or [])}
    if item.get("product"):
        found |= {item["product"], item["product"].removeprefix("software:")}
    return {k.lower() for k in found if k}


def main():
    os.makedirs(OUT, exist_ok=True)
    print("Scanning (dry run, nothing sent)...", file=sys.stderr)
    snap = tallyd("scan", "--dry-run", "-y")["snapshot"]
    items, cursor = [], None
    while True:
        page = tallyd("ai", "--limit", "100", *(["--cursor", cursor] if cursor else []))
        items += page.get("items", [])
        cursor = page.get("next_cursor")
        if not cursor:
            break
    json.dump(snap, open(f"{OUT}/scan.json", "w"), indent=1)
    json.dump(items, open(f"{OUT}/inventory.json", "w"), indent=1)

    used, rows, counts = set(), [], {"ok": 0, "NOT SHOWN": 0, "WRONG GROUP": 0, "TOO OLD": 0}
    for r in snap["records"]:
        what, want, names = describe(r)
        names = {n.lower() for n in names if n}
        found = [i for i in items if keys(i) & names]
        if r["type"] == "extension":  # one item per editor: "Claude Code (VS Code extension)"
            host = HOST_LABEL.get(r["host"], r["host"].title()).lower()
            found = [i for i in found if host in i["name"].lower()] or found
        match = found[0] if found else None
        old = r["type"] == "browser_ai_use" and (datetime.date.today() - datetime.date.fromisoformat(str(r["last_active_day"]))).days > 30
        if match is None and old:
            flag, shown, group = "TOO OLD", "-", "-"
        elif match is None:
            flag, shown, group = "NOT SHOWN", "-", "-"
        else:
            used.add(match["key"])
            shown, group = match["name"], match["category"]["value"]
            flag = "ok" if group == want else "WRONG GROUP"
        counts[flag] += 1
        note = "" if flag == "ok" else f"{flag}: should be {GROUP.get(want, want)}" if flag == "WRONG GROUP" else flag
        rows.append((flag not in ("ok", "TOO OLD"), what, shown, GROUP.get(group, group), note))

    print(f'\nCaught on this computer: {len(snap["records"])}   ok {counts["ok"]}   NOT SHOWN {counts["NOT SHOWN"]}   WRONG GROUP {counts["WRONG GROUP"]}   TOO OLD {counts["TOO OLD"]}\n')
    print(f'{"CAUGHT":<46} {"SHOWN AS":<26} {"GROUP":<16} PROBLEM')
    for _, what, shown, group, note in sorted(rows, key=lambda row: (not row[0], row[1].lower())):
        print(f"{what[:45]:<46} {shown[:25]:<26} {group:<16} {note}")

    blocked = [c for c in snap["collectors"] if c["status"] != "complete"]
    if blocked:
        print("\nCould not read (anything there is missing above):")
        for c in blocked:
            print(f'  {c["kind"]} {c.get("scope") or ""}: {c["status"]}')

    extra = [i for i in items if i["key"] not in used]
    if extra:
        print(f"\nOn the page but not from this scan ({len(extra)}): other sources, or left over from an earlier scan")
        for i in sorted(extra, key=lambda i: (i["category"]["value"], i["name"].lower())):
            src = ", ".join(s.get("name") or s["connector_type"] for s in i.get("sources", []))
            print(f'  {i["name"][:40]:<41} {GROUP.get(i["category"]["value"], ""):<16} from {src}')
    print(f"\nRaw files: {OUT}/scan.json and {OUT}/inventory.json")


if __name__ == "__main__":
    main()
