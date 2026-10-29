#!/usr/bin/env python3
"""Deterministic enterprise-shaped evaluation estate for Tally connectors.

Models a fictional ~5,000-person company ("Halcyon Freight", reserved `.example` domain) and
writes, for each connector, the source export Tally's own importers accept. Nothing here is
observed from a real network or tenant; every file is generated from the seeded model below.

Usage: generate.py OUT_DIR [--seed N] [--now ISO8601]
The loader (load.py) sends each file through Tally's import preview/commit API.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

DOMAIN = "halcyon.example"
NS = uuid.UUID("6c1b8a5e-6f0e-4b9a-9d43-0d1f1c2a7e55")

FIRST = """Aarav Abigail Adrian Aisha Alejandro Alex Alice Amara Amelia Ana Andre Angela Anika Anna Arjun Ava
Ben Bianca Brandon Camila Carlos Caroline Chen Chloe Chris Claire Daniel David Deepa Diego Dmitri Elena Eli Emily
Emma Ethan Fatima Felix Fiona Gabriel Grace Hannah Harper Hiro Ian Isabel Ivan Jack Jacob James Jasmine Javier
Jessica Jin John Jordan Jose Joseph Julia Kai Karan Kate Kenji Kevin Laura Leah Leo Liam Lily Lucas Luis Maya Meera
Mei Mia Michael Mohammed Nadia Naomi Nathan Neha Nina Noah Olivia Omar Owen Pablo Priya Rachel Rahul Raj Rebecca
Ryan Sakura Samuel Sara Sebastian Sofia Sophie Sunil Tara Thomas Tyler Valentina Victor Wei William Yara Yusuf Zoe""".split()
LAST = """Adams Agarwal Ahmed Alvarez Anderson Bailey Baker Banerjee Barnes Bell Bennett Brooks Brown Campbell Carter
Castillo Chan Chang Chen Clark Collins Cook Cooper Cruz Das Davies Davis Diaz Edwards Evans Fernandez Fischer Flores
Foster Garcia Gomez Gonzalez Gray Green Gupta Hall Harris Hernandez Hill Hoffmann Howard Hughes Iyer Jackson James
Jenkins Johnson Jones Kapoor Kelly Khan Kim King Kumar Lee Lewis Li Lin Lopez Martin Martinez Mehta Miller Mitchell
Moore Morales Morgan Morris Murphy Murray Nakamura Nelson Nguyen Novak Okafor Ortiz Park Patel Perez Peterson Phillips
Price Ramirez Reddy Reed Reyes Richardson Rivera Roberts Robinson Rodriguez Rogers Ross Russell Sanchez Sato Schmidt
Scott Shah Sharma Silva Singh Smith Stewart Sullivan Suzuki Tanaka Taylor Thomas Thompson Torres Turner Walker Wang
Ward Watson White Williams Wilson Wong Wright Wu Yamamoto Yang Young Zhang""".split()

# name, headcount, share of Macs, per-person AI propensities (multipliers on base rates)
DEPARTMENTS = [
    ("Engineering", 950, 0.62, {"dev": 1.0, "general": 1.2, "local": 1.0}),
    ("Data Science", 130, 0.70, {"dev": 0.8, "general": 1.3, "local": 1.6}),
    ("Product", 210, 0.55, {"dev": 0.15, "general": 1.4, "local": 0.1}),
    ("Design", 90, 0.95, {"dev": 0.05, "general": 1.2, "local": 0.05}),
    ("Sales", 880, 0.20, {"dev": 0.0, "general": 1.0, "local": 0.0}),
    ("Marketing", 310, 0.45, {"dev": 0.0, "general": 1.3, "local": 0.02}),
    ("Customer Support", 720, 0.05, {"dev": 0.0, "general": 0.7, "local": 0.0}),
    ("Finance", 240, 0.10, {"dev": 0.0, "general": 0.6, "local": 0.0}),
    ("Legal", 75, 0.15, {"dev": 0.0, "general": 0.5, "local": 0.0}),
    ("People", 140, 0.20, {"dev": 0.0, "general": 0.8, "local": 0.0}),
    ("Operations", 980, 0.05, {"dev": 0.0, "general": 0.5, "local": 0.0}),
    ("IT and Security", 160, 0.35, {"dev": 0.4, "general": 1.0, "local": 0.3}),
    ("Executive", 45, 0.60, {"dev": 0.0, "general": 1.5, "local": 0.0}),
]
# site, share, internal subnet, egress source of network evidence
SITES = [
    ("Chicago HQ", 0.38, "10.10", "zscaler"),
    ("Austin", 0.17, "10.20", "zscaler"),
    ("London", 0.14, "10.30", "palo_alto"),
    ("Bengaluru", 0.13, "10.40", "palo_alto"),
    ("Remote", 0.18, "10.90", "zscaler"),
]

# Desktop apps reported by MDM: (installed name, mac name, bundle id, publisher, base rate, propensity key)
DESKTOP_AI = [
    ("ChatGPT.exe", "ChatGPT.app", "com.openai.chat", "OpenAI", 0.22, "general"),
    ("Microsoft.Copilot", None, None, "Microsoft Corporation", 0.38, "general"),
    ("claude.exe", "Claude.app", "com.anthropic.claudefordesktop", "Anthropic PBC", 0.07, "general"),
    ("Cursor.exe", "Cursor.app", "com.todesktop.230313mzl4w4u92", "Anysphere Inc.", 0.38, "dev"),
    ("Windsurf.exe", "Windsurf.app", "com.codeium.windsurf", "Codeium", 0.05, "dev"),
    ("warp.exe", "Warp.app", "dev.warp.Warp-Stable", "Denver Technologies", 0.12, "dev"),
    ("ollama.exe", "Ollama.app", None, "Ollama", 0.10, "local"),
    ("LM Studio", "LM Studio.app", None, "Element Labs", 0.04, "local"),
    ("Grammarly.Desktop.exe", "Grammarly Desktop.app", "com.grammarly.ProjectLlama", "Grammarly Inc.", 0.18, "general"),
    ("Otter.exe", "Otter.app", "ai.otter.otter", "Otter.ai", 0.03, "general"),
    ("Notion.exe", "Notion.app", "notion.id", "Notion Labs", 0.14, "general"),
    ("Fireflies.exe", "Fireflies.app", None, "Fireflies.ai", 0.02, "general"),
    ("Perplexity", "Perplexity.app", "ai.perplexity.mac", "Perplexity AI", 0.03, "general"),
]
FILLER_APPS = [
    ("Google Chrome", "Google LLC"), ("Microsoft Teams", "Microsoft Corporation"), ("Slack", "Slack Technologies"),
    ("Zoom Workplace", "Zoom Video Communications"), ("Microsoft Office", "Microsoft Corporation"), ("1Password", "AgileBits"),
    ("Visual Studio Code", "Microsoft Corporation"), ("Docker Desktop", "Docker Inc."), ("Adobe Acrobat", "Adobe"),
    ("CrowdStrike Falcon Sensor", "CrowdStrike"), ("Zscaler Client Connector", "Zscaler"), ("Figma", "Figma"),
]

# Network destinations (all in Tally's catalog): host, base rate, propensity, blocked by policy
WEB_AI = [
    ("chatgpt.com", 0.42, "general", False),
    ("api.openai.com", 0.20, "dev", False),
    ("copilot-proxy.githubusercontent.com", 0.75, "dev", False),
    ("api.anthropic.com", 0.16, "dev", False),
    ("generativelanguage.googleapis.com", 0.06, "dev", False),
    ("chat.deepseek.com", 0.012, "general", True),
    ("api.deepseek.com", 0.02, "dev", True),
    ("api.perplexity.ai", 0.02, "general", False),
    ("openrouter.ai", 0.03, "dev", False),
    ("api.mistral.ai", 0.015, "dev", False),
    ("api.groq.com", 0.012, "dev", False),
    ("api.together.xyz", 0.01, "local", False),
    ("api.x.ai", 0.006, "general", False),
    ("chat.z.ai", 0.004, "general", True),
]


@dataclass
class Person:
    id: str
    name: str
    email: str
    department: str
    site: str
    oid: str


@dataclass
class Device:
    id: str
    hostname: str
    platform: str  # windows | mac
    owner: Person
    site: str
    ip: str
    apps: list = field(default_factory=list)


def uid(*parts: object) -> str:
    return str(uuid.uuid5(NS, ":".join(map(str, parts))))


def iso(at: datetime) -> str:
    return at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Estate:
    def __init__(self, seed: int, now: datetime):
        self.rng = random.Random(seed)
        self.now = now.replace(microsecond=0)
        self.people: list[Person] = []
        self.devices: list[Device] = []
        self._build()

    def chance(self, base: float, person: Person, key: str) -> bool:
        weights = dict((d[0], d[3]) for d in DEPARTMENTS)[person.department]
        return self.rng.random() < min(0.95, base * weights.get(key, 0))

    def when(self, days: int = 21) -> datetime:
        # Working hours, weekdays weighted, within the last `days` days.
        for _ in range(10):
            at = self.now - timedelta(days=self.rng.random() * days)
            at = at.replace(hour=self.rng.choice([8, 9, 10, 11, 13, 14, 15, 16, 17, 19]), minute=self.rng.randrange(60), second=self.rng.randrange(60))
            if at < self.now - timedelta(minutes=10) and (at.weekday() < 5 or self.rng.random() < 0.15):
                return at
        return self.now - timedelta(hours=self.rng.randrange(2, 48))

    def _build(self) -> None:
        used = set()
        n = 0
        for dept, headcount, mac_share, _ in DEPARTMENTS:
            for _ in range(headcount):
                first, last = self.rng.choice(FIRST), self.rng.choice(LAST)
                handle = f"{first}.{last}".lower()
                suffix = 2
                while handle in used:
                    handle = f"{first}.{last}{suffix}".lower()
                    suffix += 1
                used.add(handle)
                site = self.rng.choices([s[0] for s in SITES], [s[1] for s in SITES])[0]
                person = Person(id=f"E{10000 + n}", name=f"{first} {last}", email=f"{handle}@{DOMAIN}", department=dept, site=site, oid=uid("person", n))
                self.people.append(person)
                n += 1
                count = 2 if dept in ("Engineering", "Data Science") and self.rng.random() < 0.12 else 1
                for k in range(count):
                    mac = self.rng.random() < mac_share
                    serial = len(self.devices) + 1
                    hostname = f"HLC-MB-{serial:05d}" if mac else f"HLC-WL-{serial:05d}"
                    subnet = dict((s[0], s[2]) for s in SITES)[site]
                    device = Device(id=uid("device", serial), hostname=hostname, platform="mac" if mac else "windows", owner=person, site=site, ip=f"{subnet}.{(serial // 250) % 250 + 1}.{serial % 250 + 2}")
                    for win, macname, bundle, publisher, base, key in DESKTOP_AI:
                        if mac and macname is None:
                            continue
                        if self.chance(base * (0.6 if k else 1), person, key):
                            device.apps.append((macname if mac else win, bundle if mac else None, publisher))
                    self.devices.append(device)

    # ---- network ---------------------------------------------------------------------------
    def contacts(self):
        """(device, host, blocked, times) for each device that reached a catalogued AI destination."""
        out = []
        for device in self.devices:
            for host, base, key, blocked in WEB_AI:
                if self.chance(base, device.owner, key):
                    visits = 1 + int(self.rng.expovariate(0.45))
                    out.append((device, host, blocked, sorted(self.when() for _ in range(min(visits, 6)))))
        return out


def chunks(rows: list, size: int):
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


def write(out: Path, name: str, rows, ndjson: bool) -> Path:
    path = out / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as handle:
        if ndjson:
            for row in rows:
                handle.write(json.dumps(row, separators=(",", ":")) + "\n")
        else:
            json.dump(rows, handle, separators=(",", ":"))
    return path


def zscaler(e: Estate, contacts, out: Path):
    rows = []
    for device, host, blocked, times in contacts:
        if dict((s[0], s[3]) for s in SITES)[device.site] != "zscaler":
            continue
        for at in times:
            rows.append({
                "time": int(at.timestamp()), "record_id": uid("zia", device.hostname, host, at.isoformat()),
                "login": device.owner.email, "department": device.owner.department, "device_owner": device.owner.name,
                "device_hostname": device.hostname, "url": f"https://{host}/", "action": "Blocked" if blocked else "Allowed",
                "url_category": "AI and ML Applications", "protocol": "HTTPS", "client_ip": device.ip,
                "server_ip": f"203.0.113.{e.rng.randrange(1, 254)}", "server_port": 443,
                "request_size": e.rng.randrange(400, 9000), "response_size": 0 if blocked else e.rng.randrange(900, 90000),
            })
    rows.sort(key=lambda r: r["time"])
    return [write(out, f"zscaler/{i:02d}.ndjson", part, True) for i, part in enumerate(chunks(rows, 8000))]


def palo_alto(e: Estate, contacts, out: Path):
    rows = []
    for device, host, blocked, times in contacts:
        if dict((s[0], s[3]) for s in SITES)[device.site] != "palo_alto":
            continue
        firewall = "PA-LON-EDGE-01" if device.site == "London" else "PA-BLR-EDGE-01"
        for at in times:
            rows.append({
                "DeviceSN": firewall, "TimeGenerated": int(at.timestamp() * 1_000_000), "SequenceNumber": e.rng.randrange(10**15, 10**16),
                "Type": "url", "SourceAddress": device.ip, "DestinationAddress": f"198.51.100.{e.rng.randrange(1, 254)}", "DestinationPort": 443,
                "SourceUser": device.owner.email, "SourceDeviceHost": device.hostname, "URL": f"{host}/",
                "Application": "ssl", "URLCategory": "artificial-intelligence", "Protocol": "tcp", "Action": "block-url" if blocked else "allow",
                "BytesSent": e.rng.randrange(400, 9000), "BytesReceived": 0 if blocked else e.rng.randrange(900, 90000),
            })
    rows.sort(key=lambda r: r["TimeGenerated"])
    return [write(out, f"palo-alto/{i:02d}.ndjson", part, True) for i, part in enumerate(chunks(rows, 8000))]


# Production workloads calling model APIs from AWS (Route 53 Resolver query logs).
WORKLOADS = [
    ("i-0a1b2c3d4e5f60001", "vpc-0prod1a2b3c4d5e6", "us-east-1", "10.100.12.21", ["api.openai.com", "api.anthropic.com"]),
    ("i-0a1b2c3d4e5f60002", "vpc-0prod1a2b3c4d5e6", "us-east-1", "10.100.12.22", ["api.openai.com"]),
    ("i-0a1b2c3d4e5f60003", "vpc-0prod1a2b3c4d5e6", "us-east-1", "10.100.14.40", ["api.anthropic.com", "generativelanguage.googleapis.com"]),
    ("i-0a1b2c3d4e5f60004", "vpc-0data7a8b9c0d1e2", "us-west-2", "10.110.3.7", ["api.together.xyz", "api.mistral.ai"]),
    ("i-0a1b2c3d4e5f60005", "vpc-0data7a8b9c0d1e2", "us-west-2", "10.110.3.8", ["openrouter.ai"]),
    ("i-0a1b2c3d4e5f60006", "vpc-0stg3f4a5b6c7d8e", "us-east-1", "10.120.8.15", ["api.openai.com", "api.deepseek.com"]),
    ("i-0a1b2c3d4e5f60007", "vpc-0prod1a2b3c4d5e6", "us-east-1", "10.100.20.5", ["api.cohere.com"]),
    ("i-0a1b2c3d4e5f60008", "vpc-0eu9a8b7c6d5e4f3", "eu-west-1", "10.130.2.30", ["api.mistral.ai", "api.openai.com"]),
]


def route53(e: Estate, out: Path):
    rows = []
    for instance, vpc, region, ip, hosts in WORKLOADS:
        for host in hosts:
            for _ in range(e.rng.randrange(20, 60)):
                at = e.now - timedelta(seconds=e.rng.randrange(600, 20 * 86400))
                rows.append({
                    "version": "1.1", "account_id": "418295730164", "region": region, "vpc_id": vpc,
                    "query_timestamp": iso(at), "query_name": f"{host}.", "query_type": e.rng.choice(["A", "AAAA"]), "query_class": "IN",
                    "rcode": "NOERROR", "srcaddr": ip, "srcport": e.rng.randrange(1024, 65535), "transport": "UDP",
                    "srcids": {"instance": instance},
                })
    rows.sort(key=lambda r: r["query_timestamp"])
    return [write(out, "route53/00.ndjson", rows, True)]


def mdm(e: Estate, out: Path, platform: str, provider: str, tenant: str):
    devices = []
    for d in (x for x in e.devices if x.platform == platform):
        filler = e.rng.sample(FILLER_APPS, e.rng.randrange(5, len(FILLER_APPS)))
        apps = [{"id": uid(provider, d.id, name), "name": name, "version": f"{e.rng.randrange(1, 9)}.{e.rng.randrange(0, 30)}.{e.rng.randrange(0, 9)}",
                 "publisher": publisher, "bundle_id": bundle, "reported_at": iso(e.now - timedelta(hours=e.rng.randrange(1, 70)))}
                for name, bundle, publisher in d.apps]
        apps += [{"id": uid(provider, d.id, name), "name": name, "version": "1.0", "publisher": publisher, "bundle_id": None, "reported_at": iso(e.now - timedelta(hours=e.rng.randrange(1, 70)))} for name, publisher in filler]
        devices.append({
            "id": uid(provider, "device", d.id), "hostname": d.hostname, "display_name": d.hostname,
            "os": "macOS 15.6" if platform == "mac" else e.rng.choice(["Windows 11 Enterprise 24H2", "Windows 11 Enterprise 23H2", "Windows 10 Enterprise 22H2"]),
            "observed_at": iso(e.now - timedelta(hours=e.rng.randrange(1, 30))),
            "identifiers": [{"kind": "serial_number", "value": hashlib.sha256(d.id.encode()).hexdigest()[:12].upper()}],
            "addresses": [d.ip],
            "users": [{"id": d.owner.oid, "label": d.owner.name, "email": d.owner.email, "role": "primary_user"}],
            "software": {"status": "complete", "examined": len(apps), "applications": apps},
        })
    return [write(out, f"{provider}/00.json", {"provider": provider, "tenant": tenant, "observed_at": iso(e.now - timedelta(minutes=5)), "devices": devices}, False)]


# ---- identity providers ------------------------------------------------------------------------
# name, publisher, domains, adoption by department (share of people with a grant), permissions
OAUTH_APPS = [
    ("ChatGPT", "OpenAI", ["chatgpt.com"], {"*": 0.30, "Engineering": 0.5, "Marketing": 0.55, "Product": 0.6}, ["openid", "profile", "email", "User.Read"]),
    ("Claude", "Anthropic", ["claude.ai"], {"*": 0.04, "Engineering": 0.22, "Data Science": 0.3, "Legal": 0.1}, ["openid", "profile", "email", "User.Read"]),
    ("Microsoft Copilot", "Microsoft", ["copilot.microsoft.com"], {"*": 0.35, "Sales": 0.5, "Finance": 0.45}, ["User.Read", "Files.Read.All", "Mail.Read"]),
    ("Notion", "Notion Labs", ["notion.so"], {"*": 0.08, "Product": 0.5, "Design": 0.4, "Engineering": 0.2}, ["User.Read", "offline_access"]),
    ("Perplexity", "Perplexity AI", ["perplexity.ai"], {"*": 0.02, "Marketing": 0.08}, ["openid", "email", "profile"]),
    ("Cursor", "Anysphere", ["cursor.com"], {"*": 0.0, "Engineering": 0.35}, ["openid", "email", "profile"]),
    ("GitHub Copilot", "GitHub", ["copilot.github.com"], {"*": 0.0, "Engineering": 0.6, "Data Science": 0.4}, ["User.Read"]),
    ("Hugging Face", "Hugging Face", ["huggingface.co"], {"*": 0.0, "Data Science": 0.4, "Engineering": 0.04}, ["openid", "email"]),
    ("Replit", "Replit", ["replit.com"], {"*": 0.0, "Engineering": 0.02, "Product": 0.03}, ["openid", "email", "profile"]),
    ("LangSmith", "LangChain", ["smith.langchain.com"], {"*": 0.0, "Data Science": 0.15, "Engineering": 0.03}, ["openid", "email"]),
    ("Gemini", "Google", ["gemini.google.com"], {"*": 0.03, "Marketing": 0.1}, ["openid", "email"]),
    ("Salesforce", "Salesforce", ["salesforce.com"], {"*": 0.0, "Sales": 0.9}, ["openid", "profile"]),
    ("Workday", "Workday", ["workday.com"], {"*": 0.0}, ["openid"]),
]
GOOGLE_APPS = [("Gemini", 0.4), ("ChatGPT", 0.2), ("Notion", 0.15), ("Perplexity", 0.05), ("Claude", 0.06)]


def adopters(e: Estate, shares: dict) -> list:
    return [p for p in e.people if e.rng.random() < shares.get(p.department, shares.get("*", 0))]


def oauth_run(e: Estate, provider: str, tenant: str, pages: list, part: int = 0) -> dict:
    return {"provider": provider, "tenant_id": tenant, "observed_at": iso(e.now - timedelta(minutes=4)), "run_id": uid("oauth-run", provider, iso(e.now), part),
            "sequence": 0, "previous_digest": None, "status": "complete", "completed_traversals": [], "pages": pages}


def oauth_page(role: str, dataset: str, scope: str, records: list, examined: int | None = None) -> dict:
    return {"scope_role": role, "page_number": 0, "source_page_key": hashlib.sha256(f"{dataset}:{scope}".encode()).hexdigest(),
            "previous_digest": None, "final_page": True,
            "collection": {"dataset": dataset, "scope_id": scope, "status": "complete", "examined": max(examined or 0, len(records)), "records": records, "window_start": None, "window_end": None}}


def entra(e: Estate, out: Path, tenant: str):
    apps, grants = [], []
    for name, publisher, domains, shares, permissions in OAUTH_APPS:
        app = {"id": uid("entra-sp", name), "client_id": uid("entra-client", name), "protocol": "open_id_connect", "name": name, "publisher": publisher, "enabled": True, "domains": domains}
        apps.append({"type": "application", "app": app})
        users = adopters(e, shares)[:500]
        records = [{"type": "grant", "app": app, "grant": {"id": uid("entra-grant", name, p.id), "principal": {"kind": "user", "id": p.oid, "email": p.email},
                    "resource_id": uid("entra-resource", "graph"), "permissions": permissions, "revoked_at": None, "reported_status": "active"}} for p in users]
        if records:
            grants.append(oauth_page("application", "delegated_grants", app["id"], records))
    pages = [oauth_page("tenant", "service_principals", "tenant", apps, examined=1240)] + grants
    return [write(out, f"entra/{i:02d}.json", oauth_run(e, "entra", tenant, part, i), False) for i, part in enumerate(chunks(pages, 30))]


def okta(e: Estate, out: Path, origin: str):
    chosen = [a for a in OAUTH_APPS if a[0] in ("ChatGPT", "Notion", "Cursor", "Claude", "GitHub Copilot", "Salesforce", "Workday")]
    apps = [{"type": "application", "app": {"id": f"0oa{hashlib.sha256(a[0].encode()).hexdigest()[:17]}", "client_id": f"0oa{hashlib.sha256(('c' + a[0]).encode()).hexdigest()[:17]}",
             "protocol": "open_id_connect", "name": a[0], "publisher": a[1], "enabled": True, "domains": a[2]}} for a in chosen]
    return [write(out, "okta/00.json", oauth_run(e, "okta", origin, [oauth_page("tenant", "application_registrations", "tenant", apps, examined=310)]), False)]


def google(e: Estate, out: Path, customer: str):
    pages = []
    workspace = [p for p in e.people if p.department in ("Marketing", "Design", "Executive")]
    for p in workspace:
        records = []
        for name, share in GOOGLE_APPS:
            if e.rng.random() < share:
                client = f"{int(hashlib.sha256(name.encode()).hexdigest()[:10], 16)}.apps.googleusercontent.com"
                app = {"id": client, "client_id": client, "protocol": "oauth2", "name": name, "publisher": None, "enabled": True, "domains": []}
                records.append({"type": "grant", "app": app, "grant": {"id": uid("gws-grant", name, p.id), "principal": {"kind": "user", "id": p.oid, "email": p.email},
                                "resource_id": None, "permissions": ["openid", "https://www.googleapis.com/auth/userinfo.email"], "revoked_at": None, "reported_status": "active"}})
        if records:
            pages.append(oauth_page("principal", "user_grants", p.oid, records))
    return [write(out, f"google/{i:02d}.json", oauth_run(e, "google_workspace", customer, part, i), False) for i, part in enumerate(chunks(pages, 30))]


# ---- SaaS, agent platforms and cloud AI --------------------------------------------------------
def saas_run(e: Estate, provider: str, tenant: str, pages: list, part: int = 0) -> dict:
    return {"provider": provider, "tenant_id": tenant, "observed_at": iso(e.now - timedelta(minutes=3)), "run_id": uid("saas-run", provider, iso(e.now), part),
            "sequence": 0, "previous_digest": None, "status": "complete", "pages": pages, "completed_traversals": []}


def saas_page(dataset: str, kind: str, scope: str, records: list, examined: int | None = None) -> dict:
    return {"dataset": dataset, "scope_kind": kind, "scope_id": scope, "page_number": 0, "previous_digest": None,
            "source_page_key": hashlib.sha256(f"{dataset}:{kind}:{scope}".encode()).hexdigest(), "final_page": True, "status": "complete",
            "examined": max(examined or 0, len(records)), "records": records}


TEAMS = [("Sales North America", ["ChatGPT", "Microsoft Copilot"]), ("Sales EMEA", ["ChatGPT"]), ("Customer Support Tier 1", ["Microsoft Copilot"]),
         ("Customer Support Escalations", ["Microsoft Copilot", "Notion"]), ("Marketing Content", ["ChatGPT", "Perplexity", "Notion"]),
         ("Product Management", ["Notion", "ChatGPT"]), ("Platform Engineering", ["GitHub Copilot", "Claude"]), ("Data Science Guild", ["Claude", "ChatGPT"]),
         ("Finance Close", ["Microsoft Copilot"]), ("Legal Contracts", ["Claude"]), ("IT Service Desk", ["Microsoft Copilot", "ChatGPT"]), ("Executive Staff", ["ChatGPT"])]
TEAMS_APP_IDS = {"ChatGPT": "4a1c9e0b-2b7f-4f0e-9c2d-1f3e5a6b7c80", "Microsoft Copilot": "c1d2e3f4-0a1b-4c2d-8e3f-9a0b1c2d3e4f", "Notion": "0d9c8b7a-6f5e-4d3c-2b1a-0f9e8d7c6b5a",
                 "Perplexity": "a7b6c5d4-e3f2-4a1b-9c8d-7e6f5a4b3c2d", "GitHub Copilot": "5e4d3c2b-1a0f-4e9d-8c7b-6a5f4e3d2c1b", "Claude": "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"}


def teams(e: Estate, out: Path, tenant: str):
    pages = []
    for team, apps in TEAMS:
        group = uid("team", team)
        records = [{"type": "application_installation", "id": uid("teams-install", team, app), "app": {"id": TEAMS_APP_IDS[app], "name": app, "publisher": None, "version": "1.4.0", "domains": []},
                    "subject": {"kind": "group", "id": group, "email": None, "label": team}, "status": "installed",
                    "created_at": iso(e.now - timedelta(days=e.rng.randrange(20, 300))), "updated_at": iso(e.now - timedelta(days=e.rng.randrange(1, 20)))} for app in apps]
        pages.append(saas_page("applications", "group", group, records, examined=len(records) + e.rng.randrange(8, 30)))
    personal = [p for p in e.people if e.rng.random() < 0.03]
    for p in personal[:120]:
        app = e.rng.choice(["ChatGPT", "Perplexity", "Claude"])
        pages.append(saas_page("applications", "user", p.oid, [{"type": "application_installation", "id": uid("teams-personal", p.id, app), "app": {"id": TEAMS_APP_IDS[app], "name": app, "publisher": None, "version": "1.4.0", "domains": []},
                     "subject": {"kind": "user", "id": p.oid, "email": p.email, "label": p.name}, "status": "installed", "created_at": iso(e.now - timedelta(days=e.rng.randrange(5, 200))), "updated_at": None}], examined=e.rng.randrange(3, 12)))
    return [write(out, f"teams/{i:02d}.json", saas_run(e, "teams", tenant, part, i), False) for i, part in enumerate(chunks(pages, 30))]


def github(e: Estate, out: Path, org_id: str):
    engineers = [p for p in e.people if p.department in ("Engineering", "Data Science", "IT and Security")]
    seats = [{"type": "seat_assignment", "id": uid("gh-seat", p.id), "app": {"id": "copilot", "name": "GitHub Copilot", "publisher": "GitHub", "version": None, "domains": []},
              "subject": {"kind": "user", "id": str(4_100_000 + i), "email": p.email, "label": p.email.split("@")[0].replace(".", "-")}, "plan": "business", "status": "assigned",
              "assigned_at": iso(e.now - timedelta(days=e.rng.randrange(10, 400))), "pending_cancellation_date": None} for i, p in enumerate(engineers) if e.rng.random() < 0.6][:500]
    installs = [{"type": "application_installation", "id": str(51_000_000 + i), "app": {"id": slug, "name": name, "publisher": publisher, "version": None, "domains": []},
                 "subject": None, "status": "installed", "created_at": iso(e.now - timedelta(days=e.rng.randrange(30, 500))), "updated_at": iso(e.now - timedelta(days=e.rng.randrange(1, 30)))}
                for i, (slug, name, publisher) in enumerate([("coderabbitai", "CodeRabbit", "CodeRabbit"), ("sourcery-ai", "Sourcery AI", "Sourcery"),
                                                            ("chatgpt-codex-connector", "chatgpt-codex-connector", "OpenAI"), ("claude", "Claude", "Anthropic"),
                                                            ("cursor", "Cursor", "Anysphere"), ("dependabot", "Dependabot", "GitHub"), ("snyk", "Snyk", "Snyk")])]
    pages = [saas_page("applications", "tenant", "tenant", installs, examined=len(installs) + 31), saas_page("seats", "tenant", "tenant", seats, examined=len(seats))]
    return [write(out, "github/00.json", saas_run(e, "github", org_id, pages), False)]


def agentcore(e: Estate, out: Path, account: str):
    pages = []
    for region, names in [("us-east-1", ["support_triage_agent", "claims_intake_agent", "returns_assistant", "carrier_quote_agent"]), ("eu-west-1", ["eu_support_agent", "invoice_dispute_agent"])]:
        records = [{"type": "managed_agent", "id": f"arn:aws:bedrock-agentcore:{region}:{account}:runtime/{name}-{hashlib.sha256(name.encode()).hexdigest()[:10]}", "name": name,
                    "app": {"id": "amazon_bedrock_agentcore", "name": "Amazon Bedrock AgentCore", "publisher": None, "version": None, "domains": []},
                    "kind": "agent_runtime", "status": "configured", "configured_model": None, "updated_at": iso(e.now - timedelta(days=e.rng.randrange(1, 60)))} for name in names]
        pages.append(saas_page("managed_agents", "tenant", f"runtimes:{region}", records))
    return [write(out, "agentcore/00.json", saas_run(e, "aws_agent_core", account, pages), False)]


def vertex(e: Estate, out: Path, project: str):
    records = [{"type": "managed_agent", "id": f"projects/{project}/locations/us-central1/reasoningEngines/{rid}", "name": name,
                "app": {"id": "google_vertex_agent_engine", "name": "Google Vertex AI Agent Engine", "publisher": None, "version": None, "domains": []},
                "kind": "agent_runtime", "status": "configured", "configured_model": None, "updated_at": iso(e.now - timedelta(days=e.rng.randrange(1, 40)))}
               for rid, name in [("4471923301", "marketing-brief-writer"), ("4471923302", "route-planning-copilot"), ("4471923303", "fleet-maintenance-rag")]]
    return [write(out, "vertex/00.json", saas_run(e, "vertex_agent_engine", project, [saas_page("managed_agents", "tenant", "reasoning-engines:us-central1", records)]), False)]


def bedrock(e: Estate, out: Path):
    models = [("anthropic.claude-sonnet-4-5-20250929-v1:0", "Anthropic"), ("anthropic.claude-3-5-haiku-20241022-v1:0", "Anthropic"), ("amazon.titan-embed-text-v2:0", "Amazon"),
              ("meta.llama3-1-70b-instruct-v1:0", "Meta"), ("mistral.mistral-large-2407-v1:0", "Mistral AI"), ("cohere.embed-english-v3", "Cohere")]
    body = {"foundationModels": {"modelSummaries": [{"modelArn": f"arn:aws:bedrock:us-east-1::foundation-model/{m}", "modelId": m, "modelName": m.split(".")[1], "providerName": p,
                                                      "inputModalities": ["TEXT"], "outputModalities": ["EMBEDDING" if "embed" in m else "TEXT"], "responseStreamingSupported": "embed" not in m,
                                                      "customizationsSupported": [], "inferenceTypesSupported": ["ON_DEMAND"], "modelLifecycle": {"status": "ACTIVE"}} for m, p in models]},
            "provisionedModelThroughputs": {"provisionedModelSummaries": []},
            "agents": {"agentSummaries": [{"agentId": f"HLC{n:07d}", "agentName": name, "agentStatus": "PREPARED", "foundationModel": model, "latestAgentVersion": "4", "updatedAt": iso(e.now - timedelta(days=e.rng.randrange(2, 30)))}
                                          for n, (name, model) in enumerate([("Shipment exception triage", "anthropic.claude-sonnet-4-5-20250929-v1:0"), ("Carrier contract Q&A", "anthropic.claude-3-5-haiku-20241022-v1:0")])]},
            "sagemakerEndpoints": {"Endpoints": [{"EndpointArn": "arn:aws:sagemaker:us-east-1:418295730164:endpoint/demand-forecast-v7", "EndpointName": "demand-forecast-v7", "EndpointStatus": "InService",
                                                  "CreationTime": int((e.now - timedelta(days=200)).timestamp()), "LastModifiedTime": int((e.now - timedelta(days=9)).timestamp())}]},
            "sagemakerModels": {"Models": [{"ModelArn": "arn:aws:sagemaker:us-east-1:418295730164:model/demand-forecast-v7", "ModelName": "demand-forecast-v7", "CreationTime": int((e.now - timedelta(days=200)).timestamp())}]}}
    return [write(out, "bedrock/00.json", body, False)]


def azure_openai(e: Estate, out: Path, subscription: str):
    deployments = [("gpt-4o", "2024-11-20", "support-summarizer"), ("gpt-4.1", "2025-04-14", "contracts-review"), ("text-embedding-3-large", "1", "kb-embeddings"), ("gpt-4o-mini", "2024-07-18", "email-triage")]
    body = {"value": [{"id": f"/subscriptions/{subscription}/resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/accounts/halcyon-aoai-prod/deployments/{name}", "name": name,
                       "type": "Microsoft.CognitiveServices/accounts/deployments", "sku": {"name": "Standard", "capacity": e.rng.choice([10, 30, 50])},
                       "properties": {"model": {"format": "OpenAI", "name": model, "version": version}, "provisioningState": "Succeeded", "currentCapacity": 30}} for model, version, name in deployments]}
    return [write(out, "azure-openai/00.json", body, False)]


def gcp_vertex(e: Estate, out: Path, project: str):
    base = f"projects/{project}/locations/us-central1"
    endpoints = [{"name": f"{base}/endpoints/{eid}", "displayName": name, "createTime": iso(e.now - timedelta(days=90)), "updateTime": iso(e.now - timedelta(days=e.rng.randrange(1, 20))),
                  "deployedModels": [{"id": f"dm{eid}", "model": f"{base}/publishers/google/models/{model}" if "/" not in model else model, "displayName": name, "createTime": iso(e.now - timedelta(days=60))}]}
                 for eid, name, model in [("5550001", "eta-predictor", f"{base}/models/8812@3"), ("5550002", "doc-extraction", "gemini-2.5-flash"), ("5550003", "support-answers", "gemini-2.5-pro")]]
    models = [{"name": f"{base}/models/8812@3", "displayName": "eta-predictor", "versionId": "3", "createTime": iso(e.now - timedelta(days=120)), "updateTime": iso(e.now - timedelta(days=12))}]
    return [write(out, "gcp-vertex/00.json", {"endpoints": {"endpoints": endpoints}, "models": {"models": models}}, False)]


def litellm(e: Estate, out: Path):
    body = {"schema_version": "litellm_model_groups_projection_v1", "endpoint_ref": "https://llm-gateway.int.halcyon.example:4000", "observed_at": iso(e.now - timedelta(minutes=6)),
            "model_groups": [{"model_group": "default-chat", "providers": ["openai", "azure"]}, {"model_group": "claude-sonnet", "providers": ["anthropic", "bedrock"]},
                             {"model_group": "cheap-batch", "providers": ["groq", "together_ai"]}, {"model_group": "gemini-flash", "providers": ["gemini"]}]}
    return [write(out, "litellm/00.json", body, False)]


def kubernetes(e: Estate, out: Path):
    resources = []
    for ns, items in [("ns-ml-serving", [("vllm-llama3-8b", "vllm/vllm-openai:v0.9.2"), ("ollama-shared", "ollama/ollama:0.11.4")]),
                      ("ns-routing", [("route-optimizer", "registry.int.halcyon.example/route-optimizer:4.12.0")]), ("ns-support", [("triton-classifier", "nvcr.io/nvidia/tritonserver:25.06-py3")])]:
        for name, image in items:
            resources.append({"uid": uid("k8s", name), "namespace_uid": uid("k8s-ns", ns), "kind": "deployment", "images": [image], "name": name})
            for r in range(2):
                resources.append({"uid": uid("k8s-pod", name, r), "namespace_uid": uid("k8s-ns", ns), "kind": "pod", "images": [image], "hostname": f"ip-10-100-{30 + r}-{e.rng.randrange(2, 250)}.ec2.internal", "name": f"{name}-{r}"})
    body = {"schema_version": "kubernetes_api_discovery_projection_v1", "cluster_uid": "eks-prod-use1", "observed_at": iso(e.now - timedelta(minutes=7)), "resources": resources}
    return [write(out, "kubernetes/00.json", body, False)]


# ---- endpoint processes, agent platforms and MCP --------------------------------------------------
# executable, command line, base rate, propensity
PROCESSES = [
    ("claude.exe", "claude --continue", 0.16, "dev"), ("codex.exe", "codex", 0.06, "dev"), ("gemini.exe", "gemini", 0.03, "dev"),
    ("copilot.exe", "copilot", 0.08, "dev"), ("aider.exe", "aider --model sonnet", 0.01, "dev"),
    ("node.exe", "node C:/Users/dev/AppData/Roaming/npm/node_modules/@modelcontextprotocol/server-github/dist/index.js", 0.05, "dev"),
    ("python.exe", "python -m crewai run", 0.01, "local"),
]


def defender(e: Estate, out: Path, tenant: str):
    events = []
    for d in (x for x in e.devices if x.platform == "windows"):
        names = [a[0] for a in d.apps]
        starts = [(f, f"\"{f}\"") for f in ("Cursor.exe", "Windsurf.exe") if f in names]
        starts += [(f, c) for f, c, base, key in PROCESSES if e.chance(base, d.owner, key)]
        for file, command in starts:
            for _ in range(1 + int(e.rng.expovariate(0.6))):
                at = e.when(14)
                pid = str(e.rng.randrange(1000, 60000))
                events.append({"id": uid("mde", d.id, file, at.isoformat()), "observed_at": iso(at), "device_id": hashlib.sha1(d.id.encode()).hexdigest(), "hostname": d.hostname.lower() + ".corp.halcyon.example",
                               "user_id": d.owner.email, "action_type": "ProcessCreated", "file_name": file, "command_line": command, "parent_file_name": "explorer.exe",
                               "process_id": pid, "event_table": "DeviceProcessEvents", "os_platform": "Windows11", "process_started_at": iso(at), "process_unique_id": str(e.rng.randrange(10**15, 10**16))})
    events.sort(key=lambda r: r["observed_at"])
    return [write(out, f"defender/{i:02d}.json", {"schema_version": "microsoft_defender_projection_v1", "customer_ref": tenant, "observed_at": iso(e.now - timedelta(minutes=2)), "events": part}, False)
            for i, part in enumerate(chunks(events, 8000))]


def agents(e: Estate, out: Path, platform: str, origin: str, records: list, scope: str | None = None):
    body = {"platform": platform, "origin": origin, "observed_at": iso(e.now - timedelta(minutes=9)), "records": records}
    if scope:
        body["scope"] = scope
    return [write(out, f"agents-{platform}/00.json", body, False)]


COPILOT_STUDIO = ["HR Policy Assistant", "IT Helpdesk Bot", "Benefits Enrollment Helper", "Sales Proposal Drafter", "Freight Quote Assistant", "Onboarding Buddy",
                  "Expense Policy Q&A", "Customer Escalation Router", "Procurement Intake", "Facilities Request Bot", "Travel Desk Assistant", "Security Awareness Coach"]
SERVICENOW = ["Incident triage agent", "Change risk summarizer", "Knowledge article drafter", "Asset request agent", "Major incident communicator"]
OPENAI_ASSISTANTS = [("Pricing analyst", "gpt-4.1"), ("Contract clause finder", "gpt-4o"), ("Lane rate explainer", "gpt-4o-mini"), ("Board deck reviewer", "o3")]
CLAUDE_AGENTS = [("Code review helper", "claude-sonnet-4-5"), ("Customs docs checker", "claude-opus-4-1"), ("Driver policy Q&A", "claude-haiku-4-5")]
MCP_SERVERS = [("mcp.context7.com", "/mcp", ["resolve-library-id", "get-library-docs"], 0.5), ("mcp.atlassian.com", "/v1/mcp", ["searchJiraIssuesUsingJql", "getConfluencePage", "createJiraIssue"], 0.6),
               ("mcp.deepwiki.com", "/sse", ["ask_question", "read_wiki_structure"], 0.2), ("mcp.circleci.com", "/v1/mcp", ["get_build_failure_logs", "find_flaky_tests"], 0.15),
               ("mcp.asana.com", "/sse", ["asana_search_tasks", "asana_create_task"], 0.1), ("huggingface.co", "/mcp", ["model_search", "paper_search"], 0.08),
               ("mcp.brightdata.com", "/mcp", ["scrape_as_markdown"], 0.02)]


def kong_mcp(e: Estate, out: Path):
    rows = []
    devs = [p for p in e.people if p.department in ("Engineering", "Data Science")]
    for host, path, tools, share in MCP_SERVERS:
        server = uid("kong-mcp", host)
        for p in devs:
            if e.rng.random() >= share * 0.3:
                continue
            for _ in range(e.rng.randrange(1, 5)):
                at = e.when(14)
                rows.append({"started_at": int(at.timestamp() * 1000), "request": {"id": uid("kong-req", p.id, host, at.isoformat()), "url": f"https://{host}{path}"},
                             "consumer": {"username": p.email},
                             "ai": {"mcp": {"mcp_server_id": server, "rpc": [{"id": str(n), "method": "tools/call", "tool_name": e.rng.choice(tools)} for n in range(e.rng.randrange(1, 4))]}}})
    rows.sort(key=lambda r: r["started_at"])
    return [write(out, f"kong/{i:02d}.ndjson", part, True) for i, part in enumerate(chunks(rows, 8000))]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--seed", type=int, default=20261029)
    parser.add_argument("--now", default=None)
    args = parser.parse_args()
    now = datetime.fromisoformat(args.now) if args.now else datetime.now(timezone.utc)
    e = Estate(args.seed, now)
    out = args.out
    contacts = e.contacts()
    manifest = []

    def source(adapter: str, key: str, name: str, files, **extra):
        manifest.append({"adapter": adapter, "connector_instance_id": uid("source", key), "friendly_name": name, "files": [str(f.relative_to(out)) for f in files], **extra})

    source("intune_inventory", "intune", "Intune · Halcyon Windows fleet", mdm(e, out, "windows", "intune", "halcyon-intune"))
    source("jamf_inventory", "jamf", "Jamf Pro · Halcyon Mac fleet", mdm(e, out, "mac", "jamf", "halcyon-jamf"))
    source("zscaler", "zscaler", "Zscaler ZIA · US offices and remote", zscaler(e, contacts, out))
    source("palo_alto", "palo-alto", "Palo Alto NGFW · London and Bengaluru", palo_alto(e, contacts, out))
    source("route53_resolver", "route53", "Route 53 Resolver · AWS production", route53(e, out))
    source("entra_oauth", "entra", "Entra ID · halcyon.example", entra(e, out, "7f3c2a10-5b4e-4d8f-9a61-2c0e8b7d4f19"))
    source("okta_oauth", "okta", "Okta · halcyon.okta.com", okta(e, out, "https://halcyon.okta.com"))
    source("google_workspace_oauth", "google", "Google Workspace · Marketing and Design", google(e, out, "C03hlcfr7"))
    source("teams_inventory", "teams", "Microsoft Teams · halcyon.example", teams(e, out, "7f3c2a10-5b4e-4d8f-9a61-2c0e8b7d4f19"))
    source("github_inventory", "github", "GitHub · halcyon-freight org", github(e, out, "98765432"))
    source("aws_agentcore_inventory", "agentcore", "AgentCore · AWS production account", agentcore(e, out, "418295730164"))
    source("vertex_agent_inventory", "vertex", "Vertex AI Agent Engine · halcyon-ml", vertex(e, out, "731904218455"))
    source("aws_managed_ai", "bedrock", "Amazon Bedrock · production", bedrock(e, out), observed_at=iso(e.now - timedelta(minutes=8)), cloud_scope={"provider": "aws", "account_id": "418295730164", "region": "us-east-1"})
    source("azure_openai", "azure-openai", "Azure OpenAI · halcyon-aoai-prod", azure_openai(e, out, "3b9e0f5c-7a21-4c8e-b4d6-1e2f3a4b5c6d"), observed_at=iso(e.now - timedelta(minutes=8)),
           cloud_scope={"provider": "azure", "subscription_id": "3b9e0f5c-7a21-4c8e-b4d6-1e2f3a4b5c6d", "region": "eastus",
                         "account_resource_id": "/subscriptions/3b9e0f5c-7a21-4c8e-b4d6-1e2f3a4b5c6d/resourceGroups/rg-ai-prod/providers/Microsoft.CognitiveServices/accounts/halcyon-aoai-prod"})
    source("gcp_vertex_ai", "gcp-vertex", "Vertex AI · halcyon-ml", gcp_vertex(e, out, "halcyon-ml"), observed_at=iso(e.now - timedelta(minutes=8)), cloud_scope={"provider": "gcp", "project_id": "halcyon-ml", "location": "us-central1"})
    source("litellm", "litellm", "LiteLLM gateway · internal", litellm(e, out))
    source("kubernetes_api", "kubernetes", "EKS · prod-use1", kubernetes(e, out))
    source("microsoft_defender_api", "defender", "Microsoft Defender for Endpoint · Windows", defender(e, out, "7f3c2a10-5b4e-4d8f-9a61-2c0e8b7d4f19"))
    source("copilot_studio_agents", "copilot-studio", "Copilot Studio · Halcyon default environment",
           agents(e, out, "copilot_studio", "https://org7f3c2a10.crm.dynamics.com", [{"botid": uid("bot", n), "name": n, "statecode": 0 if i % 5 else 1} for i, n in enumerate(COPILOT_STUDIO)]))
    source("servicenow_agents", "servicenow", "ServiceNow AI Agents · halcyon",
           agents(e, out, "servicenow", "https://halcyonfreight.service-now.com", [{"sys_id": uid("sn", n).replace("-", ""), "name": n, "active": "true" if i % 4 else "false", "sys_created_by": "platform.admin"} for i, n in enumerate(SERVICENOW)]))
    source("openai_agents", "openai-agents", "OpenAI platform · Halcyon org",
           agents(e, out, "openai", "https://api.openai.com", [{"id": f"asst_{hashlib.sha256(n.encode()).hexdigest()[:24]}", "name": n, "model": m} for n, m in OPENAI_ASSISTANTS], scope="proj_halcyon_analytics"))
    source("claude_agents", "claude-agents", "Anthropic Console · Halcyon workspace",
           agents(e, out, "claude", "https://api.anthropic.com", [{"id": f"agent_{hashlib.sha256(n.encode()).hexdigest()[:20]}", "name": n, "model": {"id": m}} for n, m in CLAUDE_AGENTS], scope="wrkspc_halcyon_eng"))
    source("kong_mcp", "kong-mcp", "Kong AI Gateway · MCP", kong_mcp(e, out))
    (out / "manifest.json").write_text(json.dumps({"estate": "halcyon-freight", "generated_at": iso(e.now), "people": len(e.people), "devices": len(e.devices), "sources": manifest}, indent=1))
    print(json.dumps({"people": len(e.people), "devices": len(e.devices), "contacts": len(contacts), "sources": [(s["friendly_name"], len(s["files"])) for s in manifest]}, indent=1))


if __name__ == "__main__":
    main()
