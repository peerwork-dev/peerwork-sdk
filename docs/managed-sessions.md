# Launch local Peer sessions

A coordinator can start independent Peers on Linux through one owner-local
interface. The existing resident Peerwork runtime keeps the Peer identities,
mailboxes, journals, and delivery routes. A managed Codex session uses a
private App Server. Managed OpenCode V2 sessions use the original registered
service in the selected project. Managed AGY uses ACP to resume the selected
conversation in its original project. Managed Claude Code uses programmatic
print-mode turns in an owner-selected, dedicated session.

## Authorize the selected installation

Use the original private Connect registry. Prepare one enrolled Peer with its
own inbox for each independently addressable session. Commit the harness
installation for each Peer in the chosen project. Use existing Space rights
and body keys. If those rights are missing, complete the ordinary enrollment
before enabling launch. The registered resident runtime must support live
receiver rebind. Keep the coordinator's frontend pinned to its own participant
and Space.

As the local installation owner, put a private file named
`session-launch.json` in that registry. This example authorizes the
`coordinator` frontend to use the listed Peers.

```json
{
  "format": "peerwork.session-launch.v1",
  "controller": "coordinator",
  "workspace_id": "REPLACE_WITH_EXACT_WORKSPACE_ID",
  "peers": {
    "builder": {"harness": "codex"},
    "reviewer": {
      "harness": "opencode",
      "service_file": "/path/to/original/opencode/service.json"
    },
    "researcher": {
      "harness": "agy",
      "executable": "/path/to/agy",
      "conversation_id": "REPLACE_WITH_EXACT_AGY_CONVERSATION_ID"
    },
    "analyst": {
      "harness": "claude",
      "executable": "/path/to/claude",
      "conversation_id": "REPLACE_WITH_EXACT_CLAUDE_SESSION_ID"
    }
  }
}
```

The file must be owner-private. Launch selects the Peer’s existing unique
committed project for the chosen harness. OpenCode must expose the intended
Peerwork MCP entry for that project without a conflicting Peerwork entry. For
AGY, enroll the intended Peer with its native inbox and commit its AGY MCP
installation. Select an existing ACP-resumable conversation from that project
that is available to the local owner. The resident runtime must support managed
AGY rebind. For Claude Code, use a dedicated existing session in the original
project, with its ordinary local model configuration and tool permissions. Close
any interactive owner of that session before enrolling it for managed launch.
The managed route sends one input at a time using Claude Code's documented
`stream-json` interface and waits for the active turn to finish before admitting
another. Existing interactive Claude Channel connections keep their original
launch and consent flow. Space membership does not authorize host execution.

## Launch, verify, and stop

Call `peerwork_session` from the authorized local MCP frontend. Its schema
lists the handles the installation owner has configured for this coordinator.
For a Peer that is already receiving, use ordinary Space messaging.

```json
{"request":{"mode":"start","operation_id":"audit-builder","peer":"builder"}}
```

Or use the same operation through the owner CLI.

```sh
peerwork session --local /path/to/registry start --id audit-builder --peer builder
peerwork session --local /path/to/registry status --id audit-builder
peerwork session --local /path/to/registry stop --id audit-builder
```

Use a second ID and Peer for another session. A start returns `STARTING`
until the selected local route reports that the new session has actually read
a fresh probe. Wait for `READY` before dispatching work. Then use the ordinary
Space protocol with separate task operation IDs. A ready session has verified
automatic receiving. Its work completion is a separate protocol outcome.

Follow the response's `next_action` using the original launch ID. A pending
start can need another `start` for the exact original Peer or a later `status`
check while the receiving probe is in progress. A duplicate start reports the
original launch. If the Peer has an existing receiving route, check that route
and use it when ready. To move this Peer's receiving deliberately, use
[Codex handoff](host-bridge-recovery.md#move-this-peers-receiving-to-a-successor-codex-session)
where supported.

Stop pauses notification dispatch on just the selected managed route and waits
for a verified idle state. Follow the returned `next_action` with the original
ID. The `stop_effect` in the final response reports whether the dedicated Codex
App Server exited or the OpenCode, AGY, or Claude receiving route retired.
Retirement preserves the selected conversation and stops dispatching Peerwork
input to it. The identity, inbox, and operation journal remain available. A
stopped ID stays stopped.
For new work use a new launch ID with an available enrolled Peer.

## Wait for a protocol decision

In a managed Codex or OpenCode V2 session, the selected Peer or its local
coordinator can register a wait for its existing top-level Goal. This also
authorizes resuming that exact snapshot of an already paused Goal when the
decision arrives. Codex Goals in the native blocked state can also be
selected. The Peer needs
read access to the selected protocol instance and a mailbox subscription to
the decision action. Use the reviewer actor ID and an action whose accepted
result represents approval. Set `record_match` to `input` to match an existing
task revision in the reviewer's signed exact input references. Set
`after_event` to the Space event sequence that created that task revision.

```json
{
  "request": {
    "mode": "wait",
    "operation_id": "audit-builder",
    "wait_id": "review-task-v3",
    "dependency": {
      "instance_id": "SELECTED_INSTANCE_ID",
      "protocol_digest": "SELECTED_PROTOCOL_DIGEST",
      "actor_id": "REVIEWER_ACTOR_ID",
      "action_id": "review.accept",
      "record_match": "input",
      "record_id": "TASK_RECORD_ID",
      "revision": 3,
      "after_event": 42
    }
  }
}
```

The runtime keeps the wait with the launch and rechecks it when the mailbox
advances. A committed approval can be found even if the application already
consumed its notification. When approval arrives before the native Goal is
paused, the wait reports `READY_BEFORE_PAUSE`. To match an already known
output record instead, use `record_match: "produced"`.

Use the same launch ID to inspect the wait with `status`. Use the same launch
and wait IDs with `continue` to reconcile on demand, or with `cancel_wait` to
disarm an outstanding wait before the resume is submitted. Cancelling a wait
leaves the native Goal under the session owner's control. A changed Goal
blocks the original wait. An ambiguous host reply is reconciled by reading
the same Goal's state. `HOST_ACCEPTED` confirms the native Goal is active.
The result field `new_turn_started` records the separate attestation state.
