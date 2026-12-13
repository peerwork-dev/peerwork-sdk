# Review and restore an OpenCode command path

Use this local recovery procedure when project inspection reports
`PROJECT_RECOVERY_EVIDENCE_CHANGED` with `failed_check: SERVER_EXECUTABLE`.
The original protected installation is the source of the registered path.
A changed path alone does not establish which executable is correct.

Keep the original Runtime available. Run the recovery CLI separately under
the same OS user and state root. Select the original absolute project and
registry paths, participant handle and workspace.

```bash
selection=(--local "$REGISTRY" --project "$PROJECT" --participant "$HANDLE" --workspace "$WORKSPACE")
"$CLI" connect "${selection[@]}" --project-recovery inspect-executable
```

For `EXECUTABLE_CONFIRMATION_REQUIRED`, verify the actor, workspace, server
name, configured and registered paths. Verify the registered executable's
SHA-256 against the trusted distribution or installation record. The digest
in this preview is an observation of the file now at that path. It cannot
establish its provenance or version. If the registered path is obsolete or
the digest is unexpected, stop. If the original executable is unavailable,
restore the verified installation from its trusted source before inspecting
again. Do not redirect a project to a missing or unverified binary.

After review, use the decision ID from this exact selection.

```bash
"$CLI" connect "${selection[@]}" --project-recovery restore-executable --decision-id "$PATH_DECISION"
"$CLI" connect "${selection[@]}" --project-recovery inspect
```

The restore step replaces only the first string in the registered server's
command array. Other command arguments, Skill and ownership evidence must
match. It does not execute a project command, change registration or grant
access. If interrupted, inspect again. `EXECUTABLE_CURRENT` means the command
path matches. Directory identity is a separate decision.

If inspection returns `PROJECT_CONFIRMATION_REQUIRED`, independently verify
the remount and review both directory identities. Only then apply the new
directory decision.

```bash
"$CLI" connect "${selection[@]}" --project-recovery apply --decision-id "$DIRECTORY_DECISION"
"$CLI" connect "${selection[@]}" --project-recovery inspect
```

Confirm `PROJECT_IDENTITY_CURRENT` and resume the original integration.
For missing key authorization use an existing-recipient-only access request
and ask the Owner to review the signed request and rotation scope. Preserve
pending deliveries until the recipient has read the original message and
the sender has verified the receipt.

## Keep a verified upgrade

If the configured executable is the intended upgrade and the protected
registration is obsolete, use a recovery CLI supporting `inspect-upgrade`.
Keep the original Runtime available. Use the same selection above. The
registry and executable must be outside the selected project. Do not select
an entire home directory containing either of them as a substitute project.

Obtain the absolute installed path and the SHA-256 of the **extracted
executable** independently from a trusted distribution or deployment
record. A checksum computed only from the project command is insufficient.

```bash
artifact=(--verified-executable "$INSTALLED_CLI" --verified-sha256 "$BINARY_SHA256")
"$CLI" connect "${selection[@]}" "${artifact[@]}" --project-recovery inspect-upgrade
```

For `UPGRADE_CONFIRMATION_REQUIRED`, review the actor, workspace, both
paths and the executable and Skill digests. The configured command must
match the selected path. Other server fields must match the registration.
The Skill must match the installation or the exact Skill bundled with the
recovery CLI. Investigate any other difference before proceeding.

```bash
"$CLI" connect "${selection[@]}" "${artifact[@]}" --project-recovery adopt-upgrade --decision-id "$UPGRADE_DECISION"
"$CLI" connect "${selection[@]}" --project-recovery inspect
```

Adoption records the verified installation in protected state and leaves
project files unchanged. It does not start the executable. If interrupted,
repeat the upgrade inspection. After `INSTALLED_UPGRADE_ADOPTED` or
`INSTALLATION_CURRENT`, review any directory change separately as above.
