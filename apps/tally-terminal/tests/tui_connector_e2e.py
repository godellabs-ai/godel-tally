"""End-to-end check that the terminal alone can run Tally: sign in (or create the first
administrator), connect a source from a file, see its evidence, then remove it.

It drives the real `tally` binary in a pseudo-terminal with keys and mouse clicks, against a
real Tally. Use a DISPOSABLE instance without a Corporate DNS connection: it registers an administrator
when none exists, imports three DNS records and deletes the connection afterwards (evidence
already collected stays, as it does in the web console).

    python3 -m venv /tmp/venv && /tmp/venv/bin/pip install -r requirements.txt
    TALLY_E2E_URL=https://localhost:2467 TALLY_E2E_CA=.local/tls/tally.crt \\
        /tmp/venv/bin/python apps/tally-terminal/tests/tui_connector_e2e.py target/release/tally
"""
import fcntl, os, pty, select, struct, sys, tempfile, termios, time

import pyte

BINARY = sys.argv[1] if len(sys.argv) > 1 else "target/release/tally"
URL = os.environ["TALLY_E2E_URL"]
CA = os.environ.get("TALLY_E2E_CA")
EMAIL = os.environ.get("TALLY_E2E_EMAIL", "ada@example.com")
PASSWORD = os.environ.get("TALLY_E2E_PASSWORD", "a-strong-password-1")
ROWS, COLS = 54, 200

RECORDS = "".join(
    '{"timestamp":"2026-11-22T17:0%d:00Z","producer":"resolver-office-a","event_id":"evt-%d",'
    '"query":"%s","query_type":"A","client_ip":"10.10.1.%d","response_code":"NOERROR",'
    '"network_scope":"office-a","device_id":"laptop-%d","hostname":"laptop-%d.example.test"}\n'
    % (i, i, host, 10 + i, i, i)
    for i, host in enumerate(["api.openai.com", "api.anthropic.com", "chatgpt.com"])
)

work = tempfile.mkdtemp(prefix="tally-tui-e2e-")
os.chmod(work, 0o700)
export = os.path.join(work, "dns.ndjson")
open(export, "w").write(RECORDS)
session = os.path.join(work, "session", "s.json")
os.makedirs(os.path.dirname(session), mode=0o700)

pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    args = [BINARY, "--url", URL, "--session-file", session] + (["--ca-cert", CA] if CA else []) + ["tui"]
    os.execv(BINARY, args)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
screen = pyte.Screen(COLS, ROWS)
stream = pyte.ByteStream(screen)


def pump(seconds=0.5):
    end = time.time() + seconds
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try:
                stream.feed(os.read(fd, 1 << 16))
            except OSError:
                return


def text():
    return "\n".join(line.rstrip() for line in screen.display)


def fail(message):
    print(text())
    sys.exit(f"FAILED: {message}")


def wait(needle, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        pump(0.2)
        if needle in text():
            return
    fail(f"never saw {needle!r}")


def send(data, settle=0.35):
    os.write(fd, data.encode())
    pump(settle)


KEYS = {"tab": "\t", "enter": "\r", "esc": "\x1b", "space": " "}


def key(name, settle=0.35):
    send(KEYS[name], settle)


def click(needle, dx=1):
    for y, line in enumerate(screen.display):
        x = line.find(needle)
        if x >= 0:
            x += dx
            os.write(fd, f"\x1b[<0;{x+1};{y+1}M\x1b[<0;{x+1};{y+1}m".encode())
            pump(0.5)
            return
    fail(f"cannot click {needle!r}: not on screen")


def step(message):
    print(f"ok  {message}", flush=True)


# 1. The intro, then create the first administrator or sign in.
wait("Quit")
if "Create account" in text():
    click("Create account")
    wait("Create the first Tally administrator")
    send("Ada"); key("tab"); send("Lovelace"); key("tab"); send(EMAIL); key("tab"); send(PASSWORD); key("tab")
    send(PASSWORD); key("enter", 2.0)
    step("created the first administrator")
else:
    click("Sign in")
    wait("Sign in to Tally")
    send(EMAIL); key("tab"); send(PASSWORD); key("enter", 2.0)
wait("Welcome, ", 20)
step("signed in and landed on Start")

# 2. Connectors: open the Corporate DNS logs card and import a file.
send("3", 1.0)
wait("Add and manage discovery sources.")
click("Internet access & security")
wait("Corporate DNS logs")
click("Corporate DNS logs", dx=3)
click("Corporate DNS logs", dx=3)
wait("Required access")
step("opened the setup form for Corporate DNS logs")
key("tab")
send(export, 0.4)
key("tab"); key("enter", 2.5)
wait("accepted: 3")
step("the server previewed the file (3 records accepted)")
key("space")                      # the cursor is on "Approve this batch"
key("tab"); key("enter", 3.0)
wait("Batch imported", 15)
pump(1.0)
if "1 configured" not in text():
    fail("the card does not show the new connection")
step("imported the approved batch; the card shows 1 configured")

# 3. The evidence is visible in Overview and Events.
send("2", 1.5)
wait("AI inventory")
pump(1.5)
# Evidence from earlier runs is kept when a connection is deleted, so only require ours.
for needle in ("OpenAI API", "Anthropic API", "ChatGPT", "Showing 1–"):
    if needle not in text():
        fail(f"Overview does not show {needle!r}")
step("Overview lists the AI items from the file")
click("Events", dx=2)
pump(1.5)
wait("Corporate DNS logs")
step("Events lists them with their connector")

# 4. Remove the connection again.
send("3", 1.0)
click("Internet access & security")
wait("Corporate DNS logs")
click("Corporate DNS logs", dx=3)
click("Corporate DNS logs", dx=3)
pump(1.0)
send("D", 0.8)
if "Delete Corporate DNS logs" not in text():
    fail("deleting did not ask for confirmation")
send("y", 2.5)
wait("Change accepted", 10)
key("esc")
pump(1.0)
if "1 configured" in text():
    fail("the connection is still configured")
step("deleted the connection after confirming")
print("PASS: the terminal alone connected a source, showed its evidence and removed it")
