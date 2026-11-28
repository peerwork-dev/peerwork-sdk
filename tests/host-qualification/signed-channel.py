"""Qualify signed Peerwork wake in one real Claude conversation across restart."""

import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import termios
import time
import uuid


def run(args, root, project, env, child, control, proxy):
    from run import stop_group

    def wait_for(path, seconds):
        deadline = time.monotonic() + seconds
        while child.poll() is None and time.monotonic() < deadline:
            if path.is_file():
                return
            time.sleep(.05)
        raise RuntimeError(f"Claude fixture did not reach {path.name}")

    installed = control / "installed.json"
    wait_for(installed, 35)
    server = json.loads(installed.read_text())["server"]
    assert re.fullmatch(r"peerwork-[a-f0-9]{16}", server)
    home = Path(env["HOME"])
    config = Path(env["CLAUDE_CONFIG_DIR"])
    state = {"hasCompletedOnboarding": True, "projects": {
        str(project): {"hasTrustDialogAccepted": True}}}
    for directory in (home, config):
        (directory / ".claude.json").write_text(json.dumps(state))
    env = dict(env, TERM="xterm-256color", HTTP_PROXY=proxy, HTTPS_PROXY=proxy,
               NO_PROXY="127.0.0.1,localhost")
    activation = root / "claude-model/claude-activation.json"
    session = str(uuid.uuid4())
    for round in (1, 2):
        prefix = f"launch-{round}"
        opened = control / f"{prefix}-allow-egress"
        opened.touch()
        wait_for(control / f"{opened.name}-ready", 3)
        for attempt in (1, 2, 3):
            previous = json.loads(activation.read_text()) if activation.exists() else 0
            master, terminal = pty.openpty()
            fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 45, 160, 0, 0))
            existing = any(config.glob(f"projects/*/{session}.jsonl"))
            selection = ["--resume" if round == 2 or existing else "--session-id", session]
            debug = root / f"{prefix}-attempt-{attempt}-claude.log"
            host = subprocess.Popen(
                [args.claude, *selection, "--debug-file", debug,
                 "--dangerously-load-development-channels", f"server:{server}"],
                cwd=project, env=env, stdin=terminal, stdout=terminal, stderr=terminal,
                start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
            )
            os.close(terminal)
            end = time.monotonic() + 22
            view = bytearray()
            prompted = set()
            close = control / f"{prefix}-close-egress"
            signed = control / f"signed-{round}"
            try:
                while host.poll() is None and not signed.is_file() and time.monotonic() < end:
                    if select.select([master], [], [], .1)[0]:
                        try:
                            view.extend(os.read(master, 8192))
                        except OSError:
                            break
                    plain = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]|\s+", b"", bytes(view)).lower()
                    selected = "❯1.iamusingthisforlocaldevelopment".encode() in plain
                    for prompt, key in ((b"usethisapikey", b"\x1b[A\r"),
                                        (b"iamusingthisforlocaldevelopment", b"\r" if selected else b"1\r")):
                        if prompt in plain and prompt not in prompted:
                            os.write(master, key)
                            prompted.add(prompt)
                    # Only a rendered model response to the current activation
                    # read opens the way for the signed challenge.
                    if not close.exists() and activation.exists():
                        current = json.loads(activation.read_text())
                        marker = f"syntheticqualification:claudeactivation{current}confirmed.".encode()
                        if current > previous and marker in plain:
                            if "Channel notifications registered" not in debug.read_text(errors="replace"):
                                raise RuntimeError("Claude did not register the installed Peerwork Channel")
                            close.touch()
                            end = time.monotonic() + 65
                if not signed.is_file() and (attempt != 3 and not close.exists()):
                    continue
                if not signed.is_file():
                    excerpt = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b" ", bytes(view)[-4000:])
                    print(excerpt.decode(errors="replace"), flush=True)
                    raise RuntimeError(f"Native signed Claude wake did not complete for round {round}")
                os.write(master, b"/exit\r")
                if host.wait(timeout=12):
                    raise RuntimeError("Claude did not exit the selected conversation normally")
                break
            finally:
                stop_group(host)
                os.close(master)
