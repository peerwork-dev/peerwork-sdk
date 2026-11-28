"""Test real Claude Channel admission and wake after cutting test-only egress."""

import contextlib
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pty
import re
import select
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time

import claude


MCP = r'''
import json, sys, threading, time
from pathlib import Path

def emit(value):
    print(json.dumps({"jsonrpc": "2.0", **value}), flush=True)

def notifications():
    def send(marker):
        emit({"method": "notifications/claude/channel", "params": {"content": marker}})
    send("PW_CHANNEL_BASELINE")
    for _ in range(500):
        if Path(sys.argv[1]).exists():
            send("PW_CHANNEL_BLOCKED_EGRESS")
            return
        time.sleep(.05)

for line in sys.stdin:
    request = json.loads(line)
    if request["method"] == "initialize":
        emit({"id": request["id"], "result": {"protocolVersion": "2025-06-18",
            "serverInfo": {"name": "fixture", "version": "1"},
            "capabilities": {"experimental": {"claude/channel": {}}}}})
    elif request["method"] == "notifications/initialized":
        threading.Timer(2, notifications).start()
    elif "id" in request:
        emit({"id": request["id"], "error": {"code": -32601, "message": "Method not found"}})
'''


def relay(left, right):
    try:
        while available := select.select([left, right], [], [], 15)[0]:
            for source in available:
                data = source.recv(65536)
                if not data:
                    return
                (right if source is left else left).sendall(data)
    except (OSError, ValueError):
        return


@contextlib.contextmanager
def egress_gate(root, rounds):
    live = set()
    lock = threading.Lock()
    disabled = threading.Event()
    sockets = 0
    completed = []

    class Connect(socketserver.BaseRequestHandler):
        def handle(self):
            nonlocal sockets
            with lock:
                if disabled.is_set():
                    self.request.sendall(b"N")
                    return
                try:
                    target = socket.create_connection(("api.anthropic.com", 443), timeout=8)
                except OSError:
                    self.request.sendall(b"N")
                    return
                live.add(target)
                sockets += 1
            with target:
                try:
                    self.request.sendall(b"Y")
                    relay(self.request, target)
                finally:
                    with lock:
                        live.discard(target)

    class Relay(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True

    stop = threading.Event()

    def await_file(name):
        while not (root / name).exists():
            if stop.wait(.05):
                return False
        return True

    def cut():
        for begin, close, observed in rounds:
            if begin and not await_file(begin):
                return
            with lock:
                before = sockets
                disabled.clear()
                if begin:
                    (root / f"{begin}-ready").touch()
            if not await_file(close):
                return
            with lock:
                disabled.set()
                for target in tuple(live):
                    try:
                        target.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    target.close()
                completed.append(sockets > before)
            (root / observed).touch()

    with Relay(str(root / "egress.sock"), Connect) as broker:
        disabled.set()
        watcher = threading.Thread(target=cut, daemon=True)
        watcher.start()
        threading.Thread(target=broker.serve_forever, daemon=True).start()
        try:
            yield completed
        finally:
            stop.set()
            watcher.join(2)
            broker.shutdown()


def outer(executable):
    with tempfile.TemporaryDirectory(prefix="pw-channel-qualification-") as directory:
        root = Path(directory)
        with egress_gate(root, [(None, "cut", "cut-observed")]) as completed:
            result = subprocess.run(["unshare", "-Urn", sys.executable, "-B", __file__,
                str(executable), str(root)], timeout=110, check=False).returncode
        if result == 0 and completed != [True]:
            raise RuntimeError("Channel test did not exercise and close Anthropic egress")
        return result


def local_proxy(root, stack):
    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_CONNECT(self):
            if self.path != "api.anthropic.com:443":
                self.send_error(403)
                return
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(12)
                connection.connect(str(root / "egress.sock"))
                if connection.recv(1) != b"Y":
                    self.send_error(502)
                    return
                self.send_response(200, "Connection Established")
                self.end_headers()
                relay(self.connection, connection)

    proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    stack.callback(proxy.server_close)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    stack.callback(proxy.shutdown)
    return f"http://127.0.0.1:{proxy.server_port}"


def inner(executable, root):
    from run import enable_loopback, stop_group
    enable_loopback()

    class Model:
        output = root
        requests = 0
        markers = set()

        def complete(self, request):
            self.requests += 1
            user = next(message["content"] for message in reversed(request["messages"])
                        if message["role"] == "user")
            for marker in ("PW_CHANNEL_BASELINE", "PW_CHANNEL_BLOCKED_EGRESS"):
                if marker in user:
                    self.markers.add(marker)
                    return None, f"{marker}_ANSWER"
            return None, "No fixture marker."

    model = Model()
    home = root / "home"
    home.mkdir()
    with contextlib.ExitStack() as stack:
        proxy_url = local_proxy(root, stack)
        env = {"HOME": str(home), "PATH": "/usr/local/bin:/usr/bin:/bin", "TERM": "xterm-256color",
               "LANG": "C.UTF-8", "HTTP_PROXY": proxy_url, "HTTPS_PROXY": proxy_url,
               "NO_PROXY": "127.0.0.1,localhost"}
        project = claude.prepare(root, env, stack, model)
        onboarding = {"hasCompletedOnboarding": True, "projects": {str(project): {"hasTrustDialogAccepted": True}}}
        for path in (home / ".claude.json", Path(env["CLAUDE_CONFIG_DIR"]) / ".claude.json"):
            path.write_text(json.dumps(onboarding))
        settings = project / ".claude/settings.local.json"
        settings.parent.mkdir()
        settings.write_text('{"enabledMcpjsonServers":["fixture"]}')
        fixture = root / "mcp.py"
        fixture.write_text(MCP)
        (project / ".mcp.json").write_text(json.dumps({"mcpServers": {
            "fixture": {"command": sys.executable, "args": [str(fixture), str(root / "cut-observed")]},
        }}))
        for attempt in (1, 2, 3):
            debug = root / f"startup-{attempt}.log"
            primary, terminal = pty.openpty()
            fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 44, 145, 0, 0))
            child = subprocess.Popen([executable, "--debug-file", str(debug),
                 "--dangerously-load-development-channels", "server:fixture"],
                cwd=project, env=env, stdin=terminal, stdout=terminal, stderr=terminal,
                start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
            os.close(terminal)
            seen = bytearray()
            approved = set()
            deadline = time.monotonic() + 22
            try:
                while child.poll() is None and time.monotonic() < deadline:
                    if select.select([primary], [], [], .1)[0]:
                        try:
                            seen.extend(os.read(primary, 8192))
                        except OSError:
                            break
                    plain = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]|\s+", b"", bytes(seen)).lower()
                    consent = "❯1.iamusingthisforlocaldevelopment".encode()
                    channel_key = b"\r" if consent in plain else b"1\r"
                    for prompt, key in ((b"usethisapikey", b"\x1b[A\r"),
                                        (b"iamusingthisforlocaldevelopment", channel_key)):
                        if prompt in plain and prompt not in approved:
                            os.write(primary, key)
                            approved.add(prompt)
                    if b"pw_channel_baseline_answer" in plain and not (root / "cut").exists():
                        registered = debug.exists() and "Channel notifications registered" in debug.read_text(errors="replace")
                        if not registered or "PW_CHANNEL_BASELINE" not in model.markers:
                            raise RuntimeError("Claude startup wake was not correlated")
                        (root / "cut").touch()
                        deadline = time.monotonic() + 20
                    if b"pw_channel_blocked_egress_answer" in plain and "PW_CHANNEL_BLOCKED_EGRESS" in model.markers:
                        print(json.dumps({"case": "claude-channel-smoke", "state": "CHANNEL_SMOKE_PASS",
                            "start_attempt": attempt, "same_running_session": True, "egress_closed": True,
                            "unsolicited_model_turns": 2}), flush=True)
                        return 0
            finally:
                stop_group(child)
                os.close(primary)
            if (root / "cut").exists():
                raise RuntimeError("Claude Channel did not wake after egress was closed")
    raise RuntimeError("Claude did not admit the local development Channel")


if __name__ == "__main__":
    exe = Path(sys.argv[1]).resolve(strict=True)
    raise SystemExit(outer(exe) if len(sys.argv) == 2 else inner(exe, Path(sys.argv[2])))
