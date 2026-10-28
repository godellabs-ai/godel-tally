"""Keyboard acceptance against an actual native Tally session. No fake TUI screen."""
import fcntl
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import time

import pyte

binary, origin, session, source_name, export = sys.argv[1:]
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 150, 0, 0))
before = termios.tcgetattr(slave)
process = subprocess.Popen(
    [binary, "--url", origin, "--session-file", session, "tui", "--refresh-seconds", "3600"],
    stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
    env={**os.environ, "TERM": "xterm-256color"},
)
screen = pyte.Screen(150, 40)
stream = pyte.ByteStream(screen)


def wait_for(text, timeout=35):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if select.select([master], [], [], 0.1)[0]:
            stream.feed(os.read(master, 65536))
        if text in "\n".join(screen.display):
            return
        if process.poll() is not None:
            raise AssertionError(f"TUI exited while waiting for {text}")
    raise AssertionError(f"TUI did not render {text}; screen: {screen.display!r}")


def send(keys):
    os.write(master, keys.encode())


try:
    wait_for("summary")
    send("\t")
    send("/" + source_name + "\r")
    wait_for("P1 terminal fixture")
    # Allow the API refresh to settle, then verify a cancelled mutation submits nothing.
    time.sleep(0.5)
    send("p")
    wait_for("Confirm change")
    send("n")
    wait_for("No change submitted")
    # Pause again is idempotent and exercises the shared schedule endpoint from the TUI.
    # The source begins paused, so resume then pause after its local credential failure.
    send("p")
    wait_for("Confirm change")
    send("y")
    wait_for("Change accepted")
    time.sleep(1.0)
    send("p")
    wait_for("Confirm change")
    send("y")
    wait_for("Change accepted")
    time.sleep(0.5)
    send("h")
    wait_for("Run history")
    time.sleep(0.5)
    send("\r")
    wait_for("error_code")
    send("\r")
    send("e" + export + "\r")
    wait_for("Exported current API page")
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    screen.resize(lines=24, columns=80)
    os.kill(process.pid, signal.SIGWINCH)
    send("?")
    wait_for("Terminal controls")
    send("xq")
    assert process.wait(timeout=10) == 0
    after = termios.tcgetattr(slave)
    for flag in (termios.ECHO, termios.ICANON, termios.ISIG):
        assert before[3] & flag == after[3] & flag, "Terminal mode was not restored"
    assert os.path.isfile(export)
    print("TUI keyboard navigation, filtering, confirmation, pause/resume, history, export, resize and terminal restore passed")
finally:
    if process.poll() is None:
        process.kill()
        process.wait()
    os.close(master)
    os.close(slave)
