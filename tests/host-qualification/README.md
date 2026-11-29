# Installed host qualification

Run this suite in an isolated Linux TEST environment. It requires Python 3.11,
unprivileged network namespaces, PostgreSQL tools, Node, and a compiled product
fixture. Build the runtime test binary from the same SDK source as the installed
CLI being qualified (`cargo test --locked -p peerwork-runtime --lib --no-run`).
Provide exact versions of the host executables for the cases selected.

```sh
python3 -B tests/host-qualification/run.py \
  --sdk /path/to/installed/peerwork \
  --runner /path/to/peerwork_runtime-test \
  --product /path/to/compiled-product \
  --node /path/to/node \
  --postgres-bin /path/to/postgres/bin \
  --codex /path/to/codex \
  --opencode /path/to/opencode \
  --agy /path/to/agy \
  --claude /path/to/claude
```

The default runs the offline cases. Repeat `--case` to select specific cases and omit
unused hosts. Each case gets fresh harness state and its own result, even if an
earlier offline case fails. Keep host executables in their normal trusted
installation directories. Pass `--postgres-library-path` for a relocatable PostgreSQL
distribution, or both `--runner-loader` and `--runner-libraries` for a test runner
with its own compatible loader. When launched as root, PostgreSQL runs as the
specified unprivileged `--postgres-user` (default `nobody`).

The runner creates a disposable PostgreSQL cluster accessible over a private Unix
socket. The test process, Peerwork service and harnesses run in a network namespace
with loopback only. Each run uses fresh home and state paths and deterministic
local models. The Rust cases create their own signed test identities, verify the
specific replies emitted by the harnesses, and retain the same session or route as
required by the case. The JSON output identifies the executable digests, case and
verified signed replies. Logs and transient state are removed on exit.

The cases cover compact receiver reconnect, Codex handoff, relaunch of a
dedicated Codex App Server with its original thread, and a common
signed-message flow with managed Codex plus OpenCode V2, AGY ACP, or
Claude Code. The AGY runner provisions its own conversation through ACP and
points the Gemini provider at a deterministic loopback endpoint. The managed
Claude Code runner uses the supported print-mode stream and a loopback Messages
fixture. Always select the host version being qualified explicitly. An
installed service or live user inbox is never an input to these cases.

Four default cases also qualify each harness as the caller of
`peerwork_session`: `caller-codex-opencode`, `caller-opencode-agy`,
`caller-agy-claude` and `caller-claude-codex`. Each case uses a fresh space
and the caller's installed MCP entry. The test driver submits a local prompt
to the real caller. The caller's model invokes the tool and sees its result.
A separate Peer verifies the target's signed reply and observes consumption.
These four cases cover every harness as a caller and as a target.

The explicit `--case claude-channel-smoke` tests the real interactive Claude
Channel with a synthetic MCP server and the loopback Messages fixture. It
temporarily allows only `api.anthropic.com:443`, proves an unsolicited turn,
cuts existing and new egress, and verifies a second unsolicited turn in that
session. This case reports `CHANNEL_SMOKE_PASS`. It qualifies Channel transport
under the selected test conditions. The managed, signed Peerwork case reports
its own result independently.

Select `--case claude-channel-signed` to exercise the installed Peerwork
Channel against real Claude Code. It creates synthetic Peers in the product
fixture, starts a disposable Claude conversation, and then exits and resumes
the exact conversation. In each launch it waits for an unsolicited startup
check, closes Anthropic egress, and verifies an authenticated Peerwork reply
and consumption for a fresh message. The two launch checks must each exercise
the allowlisted connection. This is an internal compatibility check of the
selected Claude executable and its local fixture settings.
