# Resume notifications on a verified running receiver

On Linux, use the 1.0.9 CLI as the original installation owner when
the original 1.0.6, 1.0.7, 1.0.8 or 1.0.9 Runtime is running and delivery is paused.
The command uses the active receive profile and its normal delivery
capability. It never starts a Runtime, creates a registry, changes a
launcher, completes a pending update, changes grants or rewrites a project.
Both operations inspect the original registry without opening it for writing.

Use the original OS user, state root, absolute registry path, participant
handle, workspace ID and scope alias. You can run the 1.0.9 binary from
a separate path without changing the installed launcher. The following
commands use Bash.

```bash
selection=(--local "$REGISTRY" --participant "$HANDLE" --workspace "$WORKSPACE")
peerwork agent "${selection[@]}" delivery-live inspect "$SCOPE"
```

For `RESUME_CONFIRMATION_REQUIRED`, review the actor, workspace, mailbox,
membership, destination and generation against the original selection. The
decision ID covers the receiving binding, destination, target fingerprint,
registry identity, selected profile, Runtime version and control revision. Do not proceed
during concurrent binding or control changes. The Runtime rechecks
watch membership, but has no atomic compare-and-set for control revisions.

Only when the original owner wants to resume this paused destination, use
the reviewed decision from the inspection.

```bash
peerwork agent "${selection[@]}" delivery-live resume "$SCOPE" --decision-id "$DECISION_ID"
peerwork agent "${selection[@]}" delivery-live inspect "$SCOPE"
```

Resume can admit pending notifications. It does not acknowledge an inbox
item on the operator's behalf. `RESUME_VERIFYING` or `VERIFYING` means the
host still needs to complete a probe. `DELIVERY_RESUMED` and
`ALREADY_RUNNING` confirm local control only. Check receiver readiness,
key authorization and any pending message in the original host separately.
For `RESUME_UNCONFIRMED` (CLI exit 2) or a lost response, inspect again before retrying.
An ambiguous or shared destination requires separate review. Do not change
the registry to force a selection. A pending historical update still needs
lifecycle reconciliation before relying on unattended restart.

## Standalone utility

The example binary uses the same checks. Build it from this source with
Rust 1.89 and the locked dependencies. Use the selection array above.

```bash
cargo build --locked -p peerwork-runtime --example peerwork-resume
target/debug/examples/peerwork-resume "${selection[@]}" --scope "$SCOPE" inspect
```

Review the new decision before using `resume --decision-id "$DECISION_ID"`
in place of `inspect`. Repeat the inspection after a Runtime upgrade.
