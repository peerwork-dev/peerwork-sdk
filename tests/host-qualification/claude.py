"""Deterministic loopback Messages API for real Claude Code qualification."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import subprocess
import threading
from urllib.parse import urlsplit
import uuid


class Completion(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        try:
            path = urlsplit(self.path).path
            if path == "/v1/messages/count_tokens":
                self.send_body("application/json", b'{"input_tokens":10}')
                return
            if path != "/v1/messages":
                self.send_error(404)
                return
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            call, text = self.server.fixture.complete(self.chat_request(request))
            block = {"type": "text", "text": text} if call is None else {
                "type": "tool_use", "id": call["id"], "name": call["function"]["name"],
                "input": json.loads(call["function"]["arguments"]),
            }
            stop = "end_turn" if call is None else "tool_use"
            message = {"id": f"msg_fixture_{self.server.fixture.requests}", "type": "message",
                       "role": "assistant", "model": request["model"], "content": [],
                       "stop_reason": None, "stop_sequence": None,
                       "usage": {"input_tokens": 10, "output_tokens": 0}}
            if not request.get("stream"):
                message.update(content=[block], stop_reason=stop)
                self.send_body("application/json", json.dumps(message).encode())
                return
            start = dict(block)
            if call is None:
                start["text"] = ""
                delta = {"type": "text_delta", "text": text}
            else:
                start["input"] = {}
                delta = {"type": "input_json_delta", "partial_json": call["function"]["arguments"]}
            events = [
                ("message_start", {"message": message}),
                ("content_block_start", {"index": 0, "content_block": start}),
                ("content_block_delta", {"index": 0, "delta": delta}),
                ("content_block_stop", {"index": 0}),
                ("message_delta", {"delta": {"stop_reason": stop, "stop_sequence": None},
                                   "usage": {"output_tokens": 10}}),
                ("message_stop", {}),
            ]
            body = "".join("event: " + name + "\ndata: " + json.dumps({"type": name, **event}) + "\n\n"
                           for name, event in events).encode()
            self.send_body("text/event-stream", body)
        except (AssertionError, KeyError, ValueError) as error:
            (self.server.fixture.output / "model-error.txt").write_text(str(error))
            self.send_error(500, "SYNTHETIC_MODEL_FIXTURE_ERROR")

    def send_body(self, media, data):
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    @staticmethod
    def chat_request(request):
        tools = [{"function": tool} for tool in request.get("tools", []) if "name" in tool]
        messages = []
        for message in request["messages"]:
            role, content = message["role"], message["content"]
            for block in ([{"type": "text", "text": content}] if isinstance(content, str) else content):
                if block["type"] == "text":
                    messages.append({"role": role, "content": block["text"]})
                elif block["type"] == "tool_use":
                    messages.append({"role": "assistant", "tool_calls": [
                        {"id": block["id"], "function": {"name": block["name"]}},
                    ]})
                elif block["type"] == "tool_result":
                    messages.append({"role": "tool", "tool_call_id": block["tool_use_id"],
                                     "content": block["content"]})
        return {"tools": tools, "messages": messages}


def prepare(root, env, stack, model):
    project = root / "claude-project"
    project.mkdir()
    config = root / "claude-config"
    config.mkdir()
    gateway = ThreadingHTTPServer(("127.0.0.1", 0), Completion)
    gateway.fixture = model
    stack.callback(gateway.server_close)
    threading.Thread(target=gateway.serve_forever, daemon=True).start()
    stack.callback(gateway.shutdown)
    env.update(CLAUDE_CONFIG_DIR=str(config), ANTHROPIC_API_KEY="synthetic-no-paid-provider",
               ANTHROPIC_BASE_URL=f"http://127.0.0.1:{gateway.server_port}", DISABLE_AUTOUPDATER="1",
               CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL="1", DISABLE_ERROR_REPORTING="1")
    return project


def bootstrap(executable, project, env):
    session = str(uuid.uuid4())
    result = subprocess.run([executable, "-p", "--session-id", session,
        "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"],
        cwd=project, env=env, text=True, capture_output=True, timeout=20,
        input=json.dumps({"type": "user", "message": {"role": "user",
            "content": "Create a disposable session for synthetic Peerwork qualification."}}) + "\n")
    if result.returncode != 0 or not any(event.get("type") == "result" and not event.get("is_error")
            and event.get("session_id") == session for event in map(json.loads, result.stdout.splitlines())):
        raise RuntimeError("CLAUDE_FIXTURE_CONVERSATION_UNAVAILABLE")
    return session
