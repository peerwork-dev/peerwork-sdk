"""Submit a local owner prompt through each installed caller's native API."""

from base64 import b64encode
import json
from pathlib import Path
import secrets
import subprocess
import time
from urllib.request import ProxyHandler, Request, build_opener

import agy
from caller_model import PROMPT


def run(args, harness, root, env, fixture, control):
    deadline = time.monotonic() + 50
    while not control.exists() and fixture.poll() is None and time.monotonic() < deadline:
        time.sleep(.05)
    if not control.is_file():
        raise RuntimeError("caller installation was not committed")
    installed = json.loads(control.read_text())
    project, server = Path(installed["project"]), installed["server"]
    log = root / "caller.log"
    if harness == "agy":
        prompt_agy(args.agy, project, server, env, log)
    elif harness == "opencode":
        prompt_opencode(project, env)
    else:
        if harness == "codex":
            config = Path(env["CODEX_HOME"]) / "config.toml"
            with config.open("a") as file:
                file.write(f'\n[projects.{json.dumps(str(project))}]\ntrust_level = "trusted"\n')
            command = [args.codex, "exec", "--skip-git-repo-check", "--json", PROMPT]
        else:
            config = project / ".mcp.json"
            entry = json.loads(config.read_text())
            entry["mcpServers"][server]["alwaysLoad"] = True
            config.write_text(json.dumps(entry))
            command = [args.claude, "--print", "--strict-mcp-config", "--mcp-config", config,
                       "--allowedTools", f"mcp__{server}__peerwork_session",
                       "--output-format", "stream-json", "--verbose", "--", PROMPT]
        with log.open("w") as stream:
            result = subprocess.run(command, cwd=project, env=env, stdin=subprocess.DEVNULL,
                                    stdout=stream, stderr=stream, timeout=85, check=False)
        if result.returncode:
            raise RuntimeError(f"{harness} fixture prompt failed with {result.returncode}")
    model = root / f"{harness}-model" if harness in {"agy", "claude"} else root
    deadline = time.monotonic() + (70 if harness == "opencode" else 3)
    while not (model / "caller-model-complete").is_file() and fixture.poll() is None and time.monotonic() < deadline:
        time.sleep(.05)
    if not (model / "caller-model-complete").is_file():
        raise RuntimeError(f"{harness} did not return a peerwork_session tool result")
    control.with_suffix(".complete").touch()


def prompt_agy(executable, project, server, env, log):
    config = json.loads((project / ".agents/mcp_config.json").read_text())["mcpServers"][server]
    selected = env["PEERWORK_TEST_AGY_CONVERSATION"]
    names = {f"mcp_{server}_peerwork_session", f"mcp_{server.replace('-', '_')}_peerwork_session"}

    def authorize(params):
        if params.get("sessionId") == selected and params.get("toolCall", {}).get("name") in names:
            return next((item["optionId"] for item in params["options"] if item["kind"] == "allow_once"), None)
        return None

    with agy.acp(executable, project, env, log) as request:
        resumed = request(2, "session/resume", {
            "sessionId": selected, "cwd": str(project),
            "mcpServers": [{"name": server, "command": config["command"], "args": config["args"], "env": []}],
        })
        if "error" in resumed:
            raise RuntimeError("AGY caller could not resume its fixture conversation")
        prompted = request(3, "session/prompt", {
            "sessionId": selected, "prompt": [{"type": "text", "text": PROMPT}],
        }, permission=authorize)
        if "error" in prompted:
            raise RuntimeError("AGY caller did not complete the prompt")


def prompt_opencode(project, env):
    registration = json.loads(Path(env["PEERWORK_TEST_OPENCODE_SERVICE"]).read_text())
    auth = b64encode(f'opencode:{registration["password"]}'.encode()).decode()
    opener = build_opener(ProxyHandler({}))

    def post(path, payload):
        request = Request(registration["url"].rstrip("/") + path, json.dumps(payload).encode(),
                          {"Authorization": "Basic " + auth, "Content-Type": "application/json"})
        with opener.open(request, timeout=20) as response:
            return json.load(response)["data"]

    selected = post("/api/session", {"location": {"directory": str(project)}, "title": "Peerwork caller fixture"})
    identifier = "msg_" + secrets.token_hex(32)
    accepted = post(f'/api/session/{selected["id"]}/prompt', {
        "id": identifier, "text": PROMPT, "delivery": "queue", "resume": True,
    })
    assert accepted["sessionID"] == selected["id"] and accepted["id"] == identifier
