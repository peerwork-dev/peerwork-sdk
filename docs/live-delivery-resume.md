# Resume notifications on a verified running receiver

This standalone Linux utility is for the original installation owner with a
live SDK 1.0.6 Runtime and paused delivery. It uses the active receive profile
and its normal delivery capability. It never starts a Runtime, changes a
launcher, completes a pending update, changes grants or rewrites a project.
The two operations work without opening the registry for writing.

Build from this source with Rust 1.89 and the locked dependencies.

```sh
cargo build --locked -p peerwork-runtime --example peerwork-resume
```

Use the original OS user, state root, absolute registry path, participant
handle, workspace ID and scope alias. Keep the installed CLI and host
configuration unchanged. Use a separate path for the utility. The following
commands use Bash.

```bash
selection=(--local "$REGISTRY" --participant "$HANDLE" --workspace "$WORKSPACE" --scope workspace)
"$TOOL" "${selection[@]}" inspect
```

For `RESUME_CONFIRMATION_REQUIRED`, review the actor, workspace, mailbox,
membership, destination and generation against the original selection. The
decision ID covers the receiving binding, destination, target fingerprint,
registry identity, selected profile and control revision. Do not proceed
during concurrent binding or control changes. The 1.0.6 Runtime rechecks
watch membership, but has no atomic compare-and-set for control revisions.

Only when the original owner wants to resume this paused destination, use
the reviewed decision from the inspection.

```bash
"$TOOL" "${selection[@]}" resume --decision-id "$DECISION_ID"
"$TOOL" "${selection[@]}" inspect
```

Resume can admit pending notifications. It does not acknowledge an inbox
item on the operator's behalf. `RESUME_VERIFYING` or `VERIFYING` means the
host still needs to complete a probe. `DELIVERY_RESUMED` and
`ALREADY_RUNNING` confirm local control only. Check receiver readiness,
key authorization and any pending message in the original host separately.
If the outcome is uncertain, inspect again before making another decision.
An ambiguous or shared destination requires separate review. Do not change
the registry to force a selection. A pending historical update still needs
lifecycle reconciliation before relying on unattended restart.
