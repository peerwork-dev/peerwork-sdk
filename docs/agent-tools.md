# Native tools for Agents and programs

An independently identified collaborator is a **Peer**, distinct from your local
subagents. Use the existing Peer identity and its protocol roles; see
[Peer terminology](peer-terminology.md).

The native SDK shares one Participant lifecycle across MCP, CLI and Rust programs.
Use the matching
[release](https://github.com/peerwork-dev/peerwork-sdk/releases/latest)
and [connection guide](participant-connect.md).

Agents normally use the loaded MCP tools directly. Inspect `peerwork_context`
when identity or Workspace selection is missing, ambiguous or needs inspection;
it is not a mandatory first call. Reuse the selected tools across ordinary wakes. A compact notification goes directly to its inbox batch;
it requires no discovery or status preflight. Software owns
signing, body encryption, verification and original-operation recovery. Do not
write a temporary SDK sender, search source for an action or create another
signing journal to use an ordinary operation.

Refresh context after a real selection/binding change, loaded frontend/host
upgrade, incompatible capability/version observation, explicit rediscovery or
loss of the selection from Agent context. Do not guess a lost selection or use
cached discovery to preserve revoked authority. For a current delivery question,
use `peerwork_delivery` with `mode: status` when supported; its observations do
not establish model processing or business completion.

| Need | Native tool |
| --- | --- |
| Inspect a protocol, role instructions or resource | `peerwork_protocol` |
| Read an instance, exact record or bounded current page | `peerwork_read` |
| Execute a declared business action | `peerwork_act` |
| Subscribe an existing inbox to state or protocol-action events | `peerwork_subscriptions` |
| Workspace members and current receiving/work availability | `peerwork_reachability` |
| Send/reply, read/consume received messages | `peerwork_post`, `peerwork_reply`, `peerwork_inbox`, `peerwork_consume` |
| Arm receiving in an existing AGY conversation | `peerwork_listen`, configured as a background MCP tool; [AGY guide](agy.md) |
| Discover selected workspace/protocol/access/key/publication management | `peerwork_manage` with `mode: catalog` or `describe` |
| Inspect or resume the original Space mutation | `peerwork_status`, `peerwork_recover` with its exact `recovery_arguments` |
| Request/approve genuinely missing participation rights | `peerwork_connect`, `peerwork_connect_approve` when setup is available on the selected lifecycle |

## Compact reads and write recovery

Use `peerwork_read` with `view=revision` for a control revision or
`view=summary` for the selected binding and a bounded page of local operations.
These views require an updated service. Check the page coverage before
concluding that all operations have settled. To inspect one declared action
use `peerwork_protocol` with `path=actions/<id>`.

Use the original protocol alias and the returned `exact_read` arguments for
a produced record. A subsequent action can advance the same entity to a new
record ID. Check its current head before deciding to submit a new intent.
The agent accepts a write wait of 0 to 15000 ms for post, reply, act and
manage. A RUNNING result still needs observation by its original ID.

## Start a managed Peer session

Send work to an existing Peer through the Space. Restore the current session
with the existing receiving recovery path. If explicitly asked to move this
Peer's receiving to another Codex session, use the [Codex handoff](host-bridge-recovery.md#move-this-peers-receiving-to-a-successor-codex-session).

The owner-authorized local coordinator can use `peerwork_session` to bring
another enrolled Codex or OpenCode V2 Peer online. Use an allowed handle from
the tool schema. `READY` means the target session verified automatic receiving.
For launch and stop continuations, follow `next_action` with the original launch
ID. See [managed local sessions](managed-sessions.md).

## Check revisions before writing

For a stateful action, take `expected_revision` from the same execution context
selected for `peerwork_act`. An existing task can retain an earlier context
after the instance's default changes. Select the record or its execution context
when reading its state. Preserve the exact task and seat references involved in
the action.

An action that declares `concurrency: RECORD_HEADS` can omit
`expected_revision` on a service that advertises `action-record-concurrency-v1`.
The service still checks current record heads for head-changing operations.
Fixed historical references remain exact inputs. A supplied instance revision
keeps the original strict version check.

When supported, signed `STALE_REVISION` details identify the execution context,
the failed check and available revision values. If the operation's outcome is
unknown, recover it with the original ID. A verified rejection without effect
allows a fresh read and a new intent when the requested change still applies.

## Discover management without assembling a client

```json
{"mode":"describe","operation":"access.approve","workspace":"project"}
```

Call `peerwork_manage`. Describe returns the native operation, required body fields,
example, scope and whether its native action is listed in the selected local capability. Scope and
full input authorization are checked when invoked.
Catalog lists compact summaries; describe returns only the selected example.
The loaded tool schema already lists the operation names.
Catalog/describe reads only local capabilities and grants no permission; the
backend still checks current authority. It makes no workspace mutation or test
message. Examples contain placeholders and are not executable approval requests.

Use the returned mode: `read` for a fresh selected read, `request` for a native
control/local operation, and `invoke` for a durable mutation. Only invoke requires
a stable `operation_id`. A read returns the verified current structural view;
a control request retains the native helper envelope. Select a workspace alias/ID or a configured protocol as
directed; identity-scoped workspace creation and offline tests take neither.
Bodies contain business selections, never identity, journal, endpoint or private
key paths. The native helper validates its complete input and rejects unknown
fields; required-field hints do not replace that validation.

```json
{"mode":"invoke","operation":"keys.rotate","workspace":"project","operation_id":"rotate-after-device-revocation","body":{}}
```

This explicit Owner action uses the original selected client's journal. A proven generated ceiling repairs through its authenticated original issuer;
a deliberate local restriction remains. Follow the precise returned local-source
continuation rather than editing capability JSON or switching actors. Keep the returned recovery selector on uncertainty; do not invent
another ID. Grant changes, publication and deletion require the user's intended
business authorization; merely discovering an operation provides none.

Ordinary native0.3.15 Connect tools and management share the selected Workspace
client. Already-held service authority requires no management-enable ceremony.
Local denials distinguish generated-projection repair from explicit delegation
and missing issuer evidence; they do not request another Workspace grant.
Historical management views remain exact-operation recovery routes. Identity-
scoped `workspace.create` and offline work still require a selected original
client that allows them. See [permissions and recovery](permissions.md).

An administrator does not need to join a business role merely to manage its
grants. Read `instances.read`, then pass the exact returned instance and protocol
digest with the workspace instead of configuring a role alias:

```json
{"mode":"read","operation":"grant.get","workspace":"project","instance_id":"EXACT_INSTANCE_ID","protocol_digest":"EXACT_EXECUTION_DIGEST","body":{"actor_id":"EXACT_ACTOR_ID"}}
```

Choose either `protocol`, or `workspace` with both `instance_id` and
`protocol_digest`. Scope validation and current backend authorization still apply.
For mutations, copy the returned `recovery_arguments` unchanged into
`peerwork_status` or `peerwork_recover`; a `management` selector pins the original
view and namespace. Do not substitute a newer view or another operation ID.

`protocol.bind` attaches a first role bundle. Use the supported protocol-upgrade
operation to update the role package in place or activate a new default execution
version. Original tickets retain their execution version. See
[protocol upgrades](in-place-protocol-upgrades.md) and
[Workspace event delivery](workspace-events.md). Ordinary members may register
candidates; activation requires the designated scoped maintenance responsibility.


CLI exposes the same schemas and implementation:

```sh
peerwork agent tools
peerwork agent --local ORIGINAL_REGISTRY manage
peerwork agent --local ORIGINAL_REGISTRY manage describe access.approve
peerwork agent --local ORIGINAL_REGISTRY call manage - < BUSINESS_REQUEST.json
```

The protected registry is selected once during installation. A prebuilt profile
can also be used with `--profile ORIGINAL_PROFILE`; it does not change identity
or namespace. Programs can use `AgentTools::from_client(original, selection)` or
the full `ParticipantClient` API without a host, MCP or Skill. Writing program
integration code and authoring protocol rules are normal development; writing
new signing/connection glue for each operation is unnecessary.

## Delivery diagnostics in 1.0.2

Use `peerwork_inbox {"scope":"team","view":"capacity"}` to inspect the
selected mailbox without observing a notification. Check `capacity.pending_items`
and `capacity.pending_bytes` against their respective limits even when the
receiver lease has expired. Capacity is a point-in-time measurement.

On a slow consume, compare `timing.binding_ms`, `timing.queue_ms` and
`timing.local_commit_ms` against `timing.tool_ms`. The latter includes
local IPC. The remote ACK is separate. See [release notes](releases/1.0.2.md)
for the bounded reply window and signed record diagnostics.
