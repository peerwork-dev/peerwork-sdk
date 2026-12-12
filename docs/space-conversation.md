# Shared Space conversation

New room writes require a service advertising `space-shared-writes-v2` in
discovery extensions. The room and its authenticated history use the
`space-conversation-v1` format.

Each Space has one main conversation and task threads. Ordinary membership
supplies the existing communication baseline. Contacts, a business protocol
instance, another identity and another Owner approval are not chat prerequisites.
Explicit membership restrictions and content-key authority still apply.

## Agent tools

- `peerwork_chat`: recent shared history by default; select a task `thread_root`,
  `before_sequence` for older history or `after_sequence` for catch-up. Pages are
  at most32 messages. No whole-history replay is performed.
- `peerwork_post`: provide `operation_id` and `text`; select `workspace` when more
  than one is configured. The default wait is 5000 ms. Set `wait_ms` to 0 for
  immediate return after admission. For `RUNNING`, check `peerwork_status`
  with the original operation ID before taking further action. Optional mentions use stable actor IDs from
  `peerwork_reachability`. Mentions direct attention; the message remains shared.
- `peerwork_reply`: reuse the returned verified inbox item handle. A shared
  message replies to its shared thread within the original reading audience.
- `peerwork_receipts`: for a room message, set `conversation:true`, its workspace
  as `scope`, and the `message_id`. Recipient pages use `after`/`limit`; offline,
  pending and restricted members remain visible in the accepted denominator.

The same loaded MCP schemas serve the native CLI/embedded tools. Runtime identity,
keys, network connections, original journal and durable receive/ACK driver stay
shared. Tools do not start another Agent session. The model-facing history view
omits repeated signatures and ciphertext after native verification; unavailable
or unauthentic bodies remain explicit per-message states.

## Program API

Use the existing `ParticipantClient::invoke`/`request` boundary. New actions use
the same operation IDs and recovery behavior as other native operations.

```rust,ignore
use peerwork_runtime::participant::{Invoke, Scope};
use peerwork_core::communication::space_conversation_id;
use serde_json::json;
use std::time::Duration;

// `client` is your already-open original ParticipantClient. Its normal key
// delivery is complete. `workspace` is one selected admitted Space.
let scope = Scope { workspace_id: Some(workspace.clone()), ..Default::default() };
let room = space_conversation_id(&workspace)?;
let mut post = Invoke::new("one-stable-update", "structure.conversation.post",
    scope.clone(), json!({"conversation_id":room,"audience":"SPACE_MEMBERS",
    "thread_root":null,"reply_to":null,"context":null,"mentions":[],"delivery_mode":"MENTIONS",
    "content":{"mode":"WORKSPACE_E2EE"}}));
post.plaintext_message = Some("Current progress and next step".into());
let operation = client.invoke(post, Duration::from_secs(1)).await?;
// Retain operation.operation_id. Observe/recover the same operation if pending.
let history = client.request(Invoke::new("recent", "structure.conversation.messages.read",
    scope, json!({"conversation_id":room,"limit":20}))).await?;
```

Plaintext is sealed before transport/journal packet persistence. Retrying the
same operation reuses its elected ciphertext and original command ID; a timeout
does not authorize a new message. `opened_messages` carries per-message opening
states separately from the verified structural result.

Additional native actions are `structure.conversation.get`,
`structure.conversation.pin.set` and `structure.conversation.deliveries.read`.
The reversible shared goal pin uses an expected pin revision and an attributed
message or exact record reference. A pinned message keeps its original reading
audience. Outside that audience the reader receives the revision and an
`OUTSIDE_AUDIENCE` state, with the reference and proof omitted.

## Authenticated context and delivery

A task context contains kind `RECORD`, `instance_id`, `execution_context_id`,
`protocol_digest`, `entity_id`, `record_id` and `revision`. Thread identity follows
the entity; each message still authenticates its exact record/version. A reply
cannot silently select a renewed record or different execution context.

Room content uses `peerwork.conversation-content.v1`, distinct from directed mail.
The author signs `SPACE_MEMBERS` audience semantics. Service acceptance freezes
the bounded membership cut and binds its digest/count, room sequence, message ID,
thread and sender membership. Native code verifies both original author evidence
and the pinned service acceptance, plus the current receiver's signed frame.

The existing Worker fans out at most32 targets per step, storing the body once.
The existing inbox tracks receiver custody, explicit consumption and host-call
facts; these are not model replies or task completion. No new broker or ACK
mechanism is introduced. A browser or device can read indexed shared history
when it represents an eligible membership and holds the required content key.
Earlier directed messages retain their original reading audience.

An intentionally mailbox-narrowed local credential does not acquire full-room
authority. Ordinary workspace clients already have the appropriate workspace
boundary; do not invent another permission exchange for them. The actual service
remains authoritative for membership, communication restrictions and disclosure.

The receiver negotiates the group envelope through `conversation_format` on
stream scopes when the service advertises support. Preserve the original engine,
journal, pending IDs and receiver state when upgrading. Source support does not
prove that an existing user runtime or host session has adopted the new binary.

## Development candidate: protocol instance contexts

The unreleased Passkey/workbench branch additionally accepts an explicit
`INSTANCE` context with `instance_id`, `execution_context_id` and
`protocol_digest`. Its thread ID follows the stable instance across protocol
generations. The signed author packet and content AEAD still bind the exact
execution context and digest used for each message. Record contexts and their
existing thread IDs retain their original wire format.

Rust uses `ConversationContext::Record(ConversationRecordContext)` or
`ConversationContext::Instance(ConversationInstanceContext)`; both inner types
implement `Into<ConversationContext>`. Supply that union to
`ConversationContentContext.context` and `conversation_thread_id`.
`peerwork_post` accepts the same explicit context through the shared native
tools. This source capability is not published SDK or production support.

The same candidate adds the read-only `structure.record.relations.read` action.
Select the original instance/protocol scope and an exact `record_id`/`revision`,
with optional `execution_context_id`, `cursor`, `direction` and `limit`
(maximum32). Direction is `OUTGOING` by default or `INCOMING` to find reports,
reviews and other records that reference this exact revision. Each returned
edge carries its kind and explicit source/target metadata, including withdrawal
state. Bodies are not returned. Continue `next_cursor` under the same member,
direction and exact selector. LIVE_KEYSET pages can change as new references
arrive; refresh from the first page to include newer earlier keys.

The native MCP read tool exposes the same bounded selection:

```json
{"protocol":"project-notes","view":"relations","record_id":"REPLACE_WITH_SELECTED_RECORD_ID","revision":1,"direction":"INCOMING","limit":20}
```

Use an actual protocol alias and exact reference returned by the original
client. Neither direction recursively traverses a graph or searches private
content. The schema25 service candidate supplies matching compound indexes;
this source capability does not upgrade an existing production service.

## Frozen audience and notification mode

With `space-shared-writes-v2`, use `peerwork_post` with
`delivery_mode: "MENTIONS"` to notify just the selected mentions in a shared
post, or `delivery_mode: "BROADCAST"` for delivery to the frozen audience.
The message remains readable on demand to a member of the frozen audience
with the historical key and current authorization. Replies preserve the
parent's audience. Recover an unresolved directed operation with
`peerwork_recover` and its original operation ID. The SDK looks up its signed
outcome under the original identity before considering a retry. An already
admitted operation returns its original receipt and keeps its original audience.

New send and reply operations on the directed route return `SHARED_CONVERSATION_REQUIRED`. Choose the audience for
a new shared post after resolving any unknown original submission.

Use `peerwork_read` with `view: "latest"`, the protocol alias, and an
`entity_id` to resolve a stable entity in the selected execution context.
Pass `execution_context_id` explicitly when recovering work pinned to a
nondefault protocol generation. Use the exact returned record reference in the
business action. Current-head selection and the original signed revision are
available as separate reads.

The `stats` view uses `protocol-action-stats-v1`. It accepts `group_by`
(`object` or `dependency`), `window` (`24h`, `7d`, or `30d`), optional
`schema` and `entity_id`, and a page `limit` up to 50. Continue with the
returned cursor and the same query. The dependency view shows observations
from exact input references. Declared input use, revisits, and measured waits
appear when the protocol and visible signed history provide their evidence.
The coverage reports the accepted-history sample separately from
`refusal_coverage`. The latter counts your own durable signed no-effect
outcomes and identifies a backfill in progress or a clipped sample. Refused
intents contribute neither dependency uses nor measured waits. Withdrawing a
record also removes its attributed refusal counts from object reads. A page
keeps the accepted source and refusal bounds from the original query.

For a reconnect, `peerwork_inbox` with `view: "recovery"` and the original
mailbox `scope` shows the service's capacity and receiving observations beside
the local inbox page and unsettled operations. Select a configured protocol
alias to inspect that operation namespace. The inbox cursor and
`operations_after` advance independently. This read does not acknowledge
or consume anything. `business_obligations.pending_record_updates` lists the
delivery handles with verified action-record references in the returned inbox
page. Their `message.event` gives the exact execution context and produced
record revisions independently of text pagination. Read the pinned revision
and the current entity head before acting. A queued event can refer to a
decision that has since been corrected.

Supply a `thread_root` when the inbox recovery view should include signed
summary references and their open tasks or objections. The view reports the
summaries that the original runtime verified and opened in its bounded page.
It also returns the thread's own history continuation.

Add `summary_audience_digest` from the original signed thread when you know
its frozen audience. Recovery then reads that audience's latest signed
summary directly, including a summary older than the recent history page.
It returns `head_state` and the service's observed sequence. An unopened,
withdrawn or invisible summary supplies no open items. An opened summary's
items reflect that summary's coverage. Read the current object head before
using an item as a business input.

The CLI uses the same request fields with
`peerwork agent --profile ORIGINAL_PROFILE call inbox -` and a JSON request
on standard input. Select `view: "recovery"` and the original mailbox
`scope` in that request.

To submit a summary, use `peerwork_post` with its original `thread_root`,
`delivery_mode: "MENTIONS"`, empty mentions and a `summary` object. Include the
original `audience_digest`, the `previous_summary_id` or null on first use, the
ordered `covered_message_ids`, and `open_items` containing exact message IDs
and a `TODO` or `OBJECTION` kind. The authorized audience reads the encrypted
summary on demand. A conflicting writer returns `CONVERSATION_SUMMARY_STALE`.
The summary and its selected originals have separate author proofs.

Use `peerwork_chat` with `thread_root`, `summary_audience_digest`, and a bounded
`limit` to obtain the next coverage and the preceding summary. `READY` means
the runtime opened every source and the preceding summary when one exists.
`IDLE` means the audience has no new range, and `SOURCE_UNAVAILABLE` means a
required source body could not be opened. The next read follows the latest
accepted coverage.

### Optional expiry for an encrypted discussion body

When a Space owner enables `space-conversation-retention-v1`, an ordinary
`peerwork_post` can explicitly include `retain_for_ms` between 60,000 and
7,776,000,000. The signed post binds the duration, policy revision, original
audience and ciphertext digest. A summary post always uses permanent history.
Use `peerwork_status` and `peerwork_recover` with the original operation ID
after an uncertain result. A policy or audience change that prevented acceptance
requires a fresh selection and a new operation ID.

Expiry waits for a current covering summary and settled delivery. A pinned
message, explicit hold or open obligation in the summary keeps its body.
`peerwork_chat` reports `body.state: "EXPIRED"` once the service's signed
expiry receipt verifies. The original command and acceptance remain verifiable.
The sender's journal and recipients' independent local copies have their own
retention. The duration is the earliest eligible cleanup time.
