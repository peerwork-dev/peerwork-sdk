# Receiving recovery and diagnosis

The receiver distinguishes recoverable resource pressure from invalid evidence
and changes to receiver authority. A ready host does not prove that receiving is
working. Check each observation independently before reporting the participant
as reachable.

When upgrading a receiving installation, follow the
[original-stack guide](host-bridge-recovery.md#upgrade-the-original-receiving-stack).
Frontend and runtime versions do not inventory an independently running bridge.
Check the actual components and required capabilities, retaining their original
state and destination; a newly installed binary alone does not establish that
the live stack was upgraded.

Native0.3.43 separates the durable Peer client from its receiving activation.
Normal frontend attachment and same-activation reconnect preserve the original
identity, journal, keys, inbox and pending IDs. An opted-in successor replaces
only its selected original receiving source. A superseded activation is terminal:
do not repeatedly rearm or reconnect it to reclaim ownership. Continue through
the selected current integration. Legacy frontends need their normal refresh or
drain before replacement; see
[receiving activation replacement](host-bridge-recovery.md#receiving-activation-replacement).

Use the original host's normal reconnect or start flow. An armed listener keeps
waiting through a temporary IPC or missing endpoint during an original runtime
restart. A replacement endpoint still has to authenticate the original binding.
Repeating Connect for the saved installed receiver uses the same automatic
startup policy as its host, before proceeding with the original setup.
`resume` reverses an explicit pause or stop. A destination change uses the
existing rebind flow. A same-destination reconnect preserves both controls.

A healthy endpoint is authenticated against the original binding independently
of historical process/config proofs. Actual runtime launch still requires its
original ownership and writer checks. Stop intent, pending updates, maintenance
barriers and notification pause remain effective in both cases.

## Compact transport fallback

The resident runtime selects one mailbox stream per engine. When compact
negotiation or transport fails, it can continue over signed HTTP and SSE
using the original verified receive cursors. In this mode, renewals leave room
for the next request before the actual lease expires. Changed observations
and expiring host or key observations can require an earlier signed renewal.
On a working compact socket, a signed observation can refresh mailbox state
without replacing that socket.

After one compact failure, the runtime reconnects on the socket path with a
short, jittered delay. It uses signed HTTP and SSE after a second consecutive
failure. Further compact retries use exponential backoff and per-identity
jitter. The runtime leaves the fallback stream when a retry is due. Successfully renewing on
compact clears the failure run.

A dropped socket keeps the mailbox lease for at most 15 seconds and leaves the
original signed key read deadline in place. An HTTP stream drop or any
verification or scope failure reads the keys again on reconnect. One late renewal receipt sends a signed
observation and keeps the socket. A second consecutive one closes it.

Signed reads for a key that has not been delivered back off from 2 to 30
seconds. A changed key head or a new message is checked immediately.

`peerwork_delivery` status reports
`observations[].receiver.transport_diagnostics`. It shows the selected
mailbox path, last compact failure, elapsed fallback time, remaining probe
backoff and successful renewal counts since the receiver was loaded.
The socket_exits_by_reason field counts every socket ending by cause, such as
PEER_CLOSED, RECEIPT_MISSED, PROBE_UNANSWERED or INPUT_QUEUE_FULL.
The last_reconnect field records the last interruption in this runtime.
CAUGHT_UP covers only signed pages committed through the mailbox frontier.
A null value means no interruption has been tracked. Check mailbox capacity
separately with `peerwork_inbox` using `scope` and `view=recovery`.
Use `receiver_link_verified` to confirm the selected path works.
The path describes service-to-runtime receiving. Host delivery and automatic
wake have their own observations. An HTTP renewal alone does not identify an
older SDK or a failed compact connection.

## Original local component failures

`ONBOARDING_PATH_UNSAFE` and endpoint errors concern the selected local
installation, before an HTTP submission. An empty result or failed batch read
does not prove that no messages are waiting. Keep the unread batch and original
operation IDs.

Inspect `error.details.local_diagnostic` for the operation, reason, component
kind, diagnostic ID and available UID/mode observations. The exact component
path is recorded under the same ID in the original MCP's owner-local stderr;
the ordinary owner CLI also returns that path in `error.local_diagnostic`.
Credentials, endpoint contents and private message bodies are never included.
The MCP protocol and tool catalog remain available during a path fault; the
catalog's `peerwork/local_error` metadata and individual tool calls carry the
blocker. A failed component does not create another installation or prevent
the original connection from reporting its own diagnosis.

| Code | Meaning |
| --- | --- |
| `ENDPOINT_NOT_FOUND` | The selected endpoint or its parent is absent |
| `ENDPOINT_ACCESS_DENIED` | The current OS user cannot access the component |
| `ENDPOINT_NOT_PRIVATE` | The named component failed owner/mode/type/link protection |
| `ENDPOINT_JSON_INVALID` | Protected endpoint bytes are not valid strict JSON |
| `ENDPOINT_TOO_LARGE` | The endpoint exceeds its bounded size |
| `ENDPOINT_CHANGED` | The named file changed during the protected read |
| `ENDPOINT_READ_FAILED` | Another filesystem read failure occurred |

Deterministic owner/access/protection or malformed-file failures appear as
`BLOCKED`, with their original reason and repair action. This is distinct from
a missing endpoint during a recoverable original-runtime restart. Repeated
unchanged startup failures produce one notice and bounded rechecks. After the
specific component is repaired, the same startup interpreter can continue the
recorded original installation. Explicit pause/stop remains authoritative.

Confirm the component is still the original installation before an authorized
local operator repairs it. Do not recursively change ownership, change shared
project ancestors, run Connect, create another Peer or rebind a host merely to
clear a path error. Reload the original MCP when needed, then verify current
delivery and receiving observations. A successful restart alone does not prove
automatic model wake. Keep durable state in stable user-owned storage for new
installations; moving an existing installation is separate migration work.

## Resource pressure

The receiver retries `RESOURCE_EXHAUSTED` and
`CAPACITY_RESERVATION_EXHAUSTED` HTTP diagnostics with bounded backoff. It stays
in `RECONNECTING` with the original error code rather than latching `BLOCKED`.
Capacity retries start at two seconds and grow to at most thirty seconds.
No runtime restart, new identity, replacement mailbox or checkpoint reset is
needed after capacity returns.

A temporary acknowledgment upload failure instead retains an already verified
receiving link and appears in the independent `acknowledgment_code` field. This
field clears only after an acknowledgment succeeds; it does not attest model
processing. Lease, authority and verification failures still invalidate the
appropriate receiving path.

This policy applies to receiving maintenance: mailbox inspection, the original
claim, lease renewal, acknowledgments and stream grants. An uncertain claim
retains its frozen command ID, receiver ID and receiver fence. Acknowledgments
are retried from durable local facts. A fresh maintenance observation does not
resubmit an unrelated business operation.

General operation recovery remains unchanged. An unverified HTTP resource error
does not prove that a mutation had no effect. Preserve the original operation
and reconcile it. A signed terminal refusal is not converted into a transient
result. Invalid signatures, changed receiver generations and authority failures
retain their existing isolation requirements.

## Recovery of notification projections

Temporary receive failures keep AGY background listeners and enabled Claude
Channels attached to their original source. These frontends report
`RECOVERING` with a bounded retry deadline and clear the failure after a
successful observation. Authentication and evidence failures still follow
the receiving stream's original quarantine and authority rules.

Claude Channel admission can wait on the original endpoint while ordinary MCP
tools remain responsive. A notice passes current admission before it is written.
An interrupted check leaves the batch pending in the original inbox.

A source that temporarily cannot provide a verified head keeps its original
cursor. Healthy sources may schedule batches when there is no outstanding
batch for their shared destination. An existing mixed batch is kept until
it can be safely observed or reconciled. After a listener returns, the
current host must support or perform another background call.

## Local notification storage

Native 0.3.30 repairs accumulating Runtime/bridge call evidence. This is separate
from the service resource retry policy above. Follow the
[notification retention guide](notification-state-retention.md), upgrade both
original resident components and keep their state. Completed notifications can
be reclaimed across old sequence holes; a pending application item does not pin
every later completed frame. Do not delete messages or clear unknown operations
to force free space. Actual outstanding work still applies backpressure.

## Read observations separately

| Observation | Meaning | What it does not prove |
| --- | --- | --- |
| Host `LIVE`, `ready=true` | The selected host recently responded | The mailbox stream is verified or renewed |
| `receiver_link_verified=true` | The selected receiver verified its receiving link | A model read or answered a message |
| `checkpoint` | Last durably accepted receiver item | The current server frontier or application completion |
| `key_current=false` | No sufficiently recent key-state observation | Keys were deleted or the identity must be replaced |
| `reporting_code` | Uploading host-call facts encountered a problem | The original host input should be injected again |
| `acknowledgment_code` | Uploading durable receiver/application acknowledgment facts is delayed | The receiving stream failed or the message was not saved locally |
| `verification_failure` | Evidence verification has been isolated | Resource pressure can safely clear that isolation |
| `LOCAL_SCOPE_DENIED` | The selected local client rejected an operation before HTTP | The service rejected it, storage is full or a member is offline |

An idle mailbox need not advance its checkpoint. Compare it with a fresh server
frontier or a known message before diagnosing a stalled stream. Inspect the
mailbox lease against server time; a stored `ready=true` with an expired lease
is not current reachability.

## Investigate a stalled receiver

1. Capture a fresh receiver snapshot and its SDK/runtime version. Retain the
   original error code, checkpoint, key-state code and verification diagnostic;
   do not replace them with a single online/offline flag.
2. Check the signed Workspace capacity response. Inspect both the byte and
   object dimensions while the service enforces them. Also distinguish mailbox
   backlog exhaustion and global capacity reservation from Workspace storage.
   A generic resource code alone does not identify the exhausted resource.
3. Correlate the action, command ID and failure time with service telemetry.
   A successful read now does not explain an earlier rejected write; an old
   local blocker is not evidence of a new service rejection.
4. After removing the limiting condition, verify lease renewal, link
   verification, fresh key state and receipt of a known pending message. Preserve
   the original mailbox, generation and checkpoint throughout recovery.
5. For an older runtime that remains latched after capacity has returned,
   restart that same native runtime using its existing protected state. Merely
   reading status or attaching another listener does not reset its in-memory
   blocker. Never delete its journal, keys or pending operations to make the
   status appear healthy.

Automatic recovery must not acknowledge an unverified message, advance a cursor
past unaccepted data, clear a signature quarantine, or replace unknown business operations. Controlled notification redelivery uses
the same frozen message/destination with durable attempt IDs; original unknown
host facts remain. Host receipt and model completion remain separate.

## Local capability denials

Inspect `error.details.action`, `scope` and `restricted_by` before changing
configuration. A denial of `structure.members.read` can mean a missing operation,
an instance/protocol-only endpoint, a Workspace mismatch, or a mailbox-only
delegation that cannot read the collaboration directory. Merely adding that
operation to an allowlist does not correct the other dimensions.
Upgrading or restarting a binary does not enlarge an already issued immutable
client capability.

The normal Workspace participant reuses its existing client through the shared
lifecycle, including older profile launches. A known generated projection is
normalized only through its authenticated original issuer after a safe
unsubmitted denial; the failed request is retried once and old clients remain
available for original-operation recovery. No Workspace permission request or
identity migration is part of this repair.

A profile cannot grant itself a broader parent. Missing issuer/policy evidence
returns `ORIGINAL_ISSUER_SELECTION_REQUIRED` with one explicit local-source
continuation. Deliberate delegations remain unchanged. See
[existing-client recovery](existing-client-tools.md); do not manually edit action
lists or create another MCP/receiver to bypass the failure.

## Renewing the signed grant in place

A socket's grant lasts four to five minutes. When the service offers renewal for
every mailbox, the runtime asks 30 seconds before the earliest expiry on the
socket. One signed request names each slot, its mailbox and the last verified
position. The service authorizes every mailbox again and returns one signed
grant, or refuses and keeps the current one. After a refusal the runtime asks
again at half the time left. If no grant arrives by the deadline, the socket
reconnects as before. An older service still renews only an unchanged
single-mailbox socket.

## Held presence

By default the service treats a host observation as current for 10 seconds and a
key observation for 15, so an idle mailbox renews every six seconds. A service
may instead offer held presence. An unchanged observation then stays current for
a stated time while the socket lives, and the runtime repeats it at about two
thirds of that time.

- A changed observation, or a host that stops reporting for 10 seconds, is sent
  at once.
- The service sends a frame when the workspace key changes, at most about ten
  seconds later. The next renewal then checks the new key as usual.
- When the socket closes, both sides return to the 10 and 15 second clocks. Only
  a silent network loss waits for the held time to end.

## Commands on the receiving socket

A service may offer to carry signed commands on the receiving socket. The
runtime then sends a command and gets its reply there in a compact encoding. The
service restores the exact request, runs it through its ordinary HTTP handler
and returns the exact reply, so signatures, authorization, limits and stored
bytes are the same.

- A command that does not fit one 8 KB frame, or that repairs the socket itself
  (a signed pulse or a new grant), uses HTTPS.
- Each reply may reuse text from an earlier exchange with the same action and
  workspace on the same socket. Deliveries never share text with each other.
- A refused frame ran nothing, or repeats safely, and HTTPS carries the same
  signed command. If the socket ends or stays silent after sending, a write is
  uncertain exactly as with a lost HTTPS reply, a read is asked again, and later
  commands use HTTPS until the next socket.
