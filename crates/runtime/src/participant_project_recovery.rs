//! Explicit local review of a remounted OpenCode project. The original
//! protected registry selects the installation. Project files supply no paths
//! or runtime authority. No host is launched or session changed.
use super::*;
use crate::onboarding_project::Directory;

pub(crate) fn changed(check: &'static str) -> ParticipantError {
    let mut error = local("PROJECT_RECOVERY_EVIDENCE_CHANGED");
    error.details = Some(json!({"failed_check":check,"remote_effect":"NONE"}));
    error.recovery = match check {
        "SERVER_NAME" | "SERVER_ENTRY" | "SERVER_COMMAND" | "SERVER_EXECUTABLE"
        | "SERVER_COUNT" | "CONFIG_FILE" | "CONFIG_JSON" | "SERVER_MAP" => {
            "VERIFY_ORIGINAL_OPENCODE_CONFIGURATION"
        }
        "SKILL_FILE" | "SKILL_HASH" => "VERIFY_ORIGINAL_INSTALLED_SKILL",
        "DECISION" => "REINSPECT_AND_REVIEW_CURRENT_EVIDENCE",
        "INDEX_TARGET" | "INDEX_BINDING" | "INDEX_IDENTITY" => "VERIFY_ORIGINAL_PROJECT_INDEX",
        _ => "VERIFY_ORIGINAL_INSTALLATION_RECORDS",
    }
    .into();
    error
}

// Preserve all bytes outside the first command string, including unrelated
// numbers, whitespace and escaped names. Strict parsing has rejected duplicate keys.
fn replace_command_path(raw: &[u8], installed: &Installed) -> Result<Vec<u8>> {
    use serde_json::value::RawValue;
    let invalid = || changed("SERVER_COMMAND");
    let mut object = raw;
    for field in ["mcp", "servers", installed.name.as_str(), "command"] {
        let entries: BTreeMap<String, &RawValue> =
            serde_json::from_slice(object).map_err(|_| invalid())?;
        let field_value: &RawValue = *entries.get(field).ok_or_else(invalid)?;
        object = field_value.get().as_bytes();
    }
    let args: Vec<&RawValue> = serde_json::from_slice(object).map_err(|_| invalid())?;
    let token = args.first().ok_or_else(invalid)?.get();
    let start = token.as_ptr() as usize - raw.as_ptr() as usize;
    let mut result = raw.to_vec();
    result.splice(
        start..start + token.len(),
        serde_json::to_vec(&installed.spec.executable).map_err(|_| invalid())?,
    );
    if result.len() > 256 * 1024 {
        return Err(changed("CONFIG_FILE"));
    }
    Ok(result)
}

#[derive(PartialEq)]
struct Evidence {
    raw: Vec<u8>,
    configured: Option<String>,
    skill_hash: String,
}

fn checked_files(
    root: &Directory,
    installed: &Installed,
    repair: bool,
    upgrade: bool,
) -> Result<Evidence> {
    let dir = root
        .child(".opencode", false, false)?
        .ok_or_else(|| changed("PROJECT_FILES"))?;
    let raw = dir
        .read("opencode.json", 256 * 1024, false)?
        .ok_or_else(|| changed("CONFIG_FILE"))?;
    let config =
        peerwork_core::strict_json::parse_strict_json(&raw).map_err(|_| changed("CONFIG_JSON"))?;
    let servers = config["mcp"]["servers"]
        .as_object()
        .ok_or_else(|| changed("SERVER_MAP"))?;
    let server = servers
        .get(&installed.name)
        .ok_or_else(|| changed("SERVER_NAME"))?;
    let mut configured = None;
    if server != &installed.entry {
        let mut compared = server.clone();
        if server["command"][0] != installed.entry["command"][0] {
            if !repair {
                return Err(changed("SERVER_EXECUTABLE"));
            }
            let actual = server["command"]
                .as_array()
                .and_then(|v| v.first())
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty() && !p.contains(char::is_control))
                .ok_or_else(|| changed("SERVER_COMMAND"))?;
            configured = Some(actual.to_owned());
            compared["command"][0] = installed.entry["command"][0].clone();
        }
        if compared["command"] != installed.entry["command"] {
            return Err(changed("SERVER_COMMAND"));
        }
        if compared != installed.entry {
            return Err(changed("SERVER_ENTRY"));
        }
    }
    if servers
        .keys()
        .any(|name| name.starts_with("peerwork-") && name != &installed.name)
    {
        return Err(changed("SERVER_COUNT"));
    }
    let marker = dir
        .read(".peerwork-installation", 65536, false)?
        .ok_or_else(|| changed("MARKER_FILE"))?;
    if peerwork_core::strict_json::parse_strict_json(&marker).ok()
        != Some(json!({
            "format":"peerwork.user-installation.v1",
            "project_key":sha256_hex(root.path().to_string_lossy().as_bytes())
        }))
    {
        return Err(changed("MARKER_CONTENT"));
    }
    let skill = read_skill(&dir)?;
    let skill_hash = sha256_hex(&skill);
    if skill_hash != installed.skill_hash && !(upgrade && skill == SKILL.as_bytes()) {
        return Err(changed("SKILL_HASH"));
    }
    root.verify()?;
    Ok(Evidence {
        raw,
        configured,
        skill_hash,
    })
}

fn read_skill(dir: &Directory) -> Result<Vec<u8>> {
    dir.child("skills", false, false)?
        .ok_or_else(|| changed("SKILL_FILE"))?
        .child("peerwork", false, false)?
        .ok_or_else(|| changed("SKILL_FILE"))?
        .read("SKILL.md", 65536, false)?
        .ok_or_else(|| changed("SKILL_FILE"))
}

// Local inventory reports drift even when Runtime versions match. Never
// resolve or execute a command obtained from the project during inventory.
pub(super) fn inventory(record: &Installed) -> Value {
    let Ok(root) = Directory::open(&record.spec.project) else {
        return json!({"directory":"UNAVAILABLE","files":"UNCHECKED"});
    };
    let directory = match (record.project_identity.as_ref(), root.identity()) {
        (Some(expected), Ok(current)) if expected == &current => "CURRENT",
        (Some(_), Ok(_)) => "CHANGED",
        _ => "UNKNOWN",
    };
    match checked_files(&root, record, false, false) {
        Ok(_) => json!({"directory":directory,"files":"MATCH"}),
        Err(e) => {
            // Report Skill drift even when an earlier command check failed.
            let skill = match root
                .child(".opencode", false, false)
                .ok()
                .flatten()
                .and_then(|dir| read_skill(&dir).ok())
            {
                Some(bytes) if sha256_hex(&bytes) == record.skill_hash => "REGISTERED",
                Some(bytes) if bytes == SKILL.as_bytes() => "BUNDLED",
                Some(_) => "CHANGED",
                None => "UNAVAILABLE",
            };
            json!({"directory":directory,"files":"REVIEW_REQUIRED","skill":skill,
                "failed_check": e.details.as_ref().and_then(|v|v.get("failed_check"))})
        }
    }
}

fn checked_launcher(target: &Path) -> Result<crate::runtime_startup::Launcher> {
    let unavailable = || changed("UPGRADE_EXECUTABLE_UNAVAILABLE");
    let meta = std::fs::symlink_metadata(target).map_err(|_| unavailable())?;
    if !meta.is_file()
        || meta.len() == 0
        || meta.len() > 256 * 1024 * 1024
        || persistent_executable(target).map_err(|_| unavailable())? != target
    {
        return Err(unavailable());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(unavailable());
        }
    }
    let artifact =
        crate::runtime_startup::Launcher::capture(target.to_owned()).map_err(|_| unavailable())?;
    Ok(artifact)
}

pub(crate) fn cli(values: &BTreeMap<String, String>) -> Result<Value> {
    let invalid = || local("PROJECT_RECOVERY_REQUIRES_EXACT_ORIGINAL_SELECTION");
    let get = |name: &str| values.get(name).map(String::as_str).ok_or_else(invalid);
    let action = get("--project-recovery")?;
    let decision = match action {
        "inspect-upgrade" if values.len() == 7 => None,
        "adopt-upgrade" if values.len() == 8 => Some(get("--decision-id")?),
        "inspect" | "inspect-executable" if values.len() == 5 => None,
        "apply" | "restore-executable" if values.len() == 6 => Some(get("--decision-id")?),
        _ => return Err(invalid()),
    };
    let directory = Path::new(get("--local")?);
    let project = Path::new(get("--project")?);
    let participant = get("--participant")?;
    let workspace = get("--workspace")?;
    if !directory.is_absolute()
        || !project.is_absolute()
        || directory.starts_with(project)
        || !identifier(participant)
        || !token(workspace)
    {
        return Err(invalid());
    }
    let upgrade = if matches!(action, "inspect-upgrade" | "adopt-upgrade") {
        let target = Path::new(get("--verified-executable")?);
        let digest = get("--verified-sha256")?;
        if !target.is_absolute()
            || target.starts_with(project)
            || digest.len() != 64
            || !digest.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
        Some((target, digest))
    } else {
        None
    };
    Connect::inspect(directory)?;
    let mut original = Connect::open(directory)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| local("EXECUTOR_FAILED"))?;
    runtime.block_on(async {
        let client = original.original_client(participant).await?;
        original.verify_registered(participant, &client).await
    })?;
    review_selection(
        &mut original,
        project,
        participant,
        workspace,
        decision,
        matches!(action, "inspect-executable" | "restore-executable"),
        upgrade,
    )
}

#[cfg(all(test, target_os = "linux"))]
fn review(
    original: &mut Connect,
    project: &Path,
    participant: &str,
    workspace: &str,
    decision: Option<&str>,
) -> Result<Value> {
    review_selection(
        original,
        project,
        participant,
        workspace,
        decision,
        false,
        None,
    )
}

fn review_selection(
    original: &mut Connect,
    project: &Path,
    participant: &str,
    workspace: &str,
    decision: Option<&str>,
    repair: bool,
    upgrade: Option<(&Path, &str)>,
) -> Result<Value> {
    original.require_writer()?;
    let root = Directory::open(project)?;
    let current = root.identity()?;
    let mut records = original
        .registry
        .installations
        .iter()
        .filter(|(_, entry)| entry.spec.project == project);
    let (key, installed) = records
        .next()
        .ok_or_else(|| changed("INSTALLATION_RECORD"))?;
    if records.next().is_some()
        || installed.spec.host != "opencode"
        || !installed.committed
        || !installed.entry_owned
        || installed.participant != participant
        || installed.workspace_id != workspace
        || *key != id(participant, workspace, &installed.spec)
        || installed.entry != entry(&original.directory, participant, workspace, &installed.spec)
        || installed.spec.executable.starts_with(project)
        || original.registry.project_target.is_some()
    {
        return Err(local(
            "PROJECT_RECOVERY_REQUIRES_SINGLE_OWNED_OPENCODE_INSTALLATION",
        ));
    }
    let old = installed
        .project_identity
        .as_ref()
        .ok_or_else(|| changed("INSTALLATION_IDENTITY"))?;
    if old["path"] != current["path"]
        || old["device"].as_u64().is_none()
        || old["inode"].as_u64().is_none()
    {
        return Err(changed("PROJECT_PATH"));
    }
    let registration = original
        .registry
        .participants
        .get(participant)
        .ok_or_else(|| changed("REGISTRATION"))?;
    let binding = original
        .registry
        .verified_bindings
        .get(participant)
        .ok_or_else(|| changed("BINDING"))?;
    let evidence = checked_files(
        &root,
        installed,
        repair || upgrade.is_some(),
        upgrade.is_some(),
    )?;
    let digest = sha256_hex(&evidence.raw);
    let decision_id = sha256_hex(
        json!([
            "peerwork.project-review.v1",
            original.directory,
            key,
            old,
            current,
            registration,
            binding,
            digest,
            installed.skill_hash
        ])
        .to_string()
        .as_bytes(),
    );
    let path = crate::onboarding_state::project(project, "opencode-installations", false)?
        .ok_or_else(|| changed("OWNER_DIRECTORY"))?
        .join("ownership.state");
    let store = SecureStateStore::open(&path)
        .map_err(|_| local("HOST_INSTALLATION_ALREADY_OWNED_OR_UNSAFE"))?;
    let bytes = store
        .read_exact_secret()
        .map_err(|_| changed("OWNER_READ"))?
        .ok_or_else(|| changed("OWNER_STATE"))?;
    let mut ownership: ProjectOwnership = serde_json::from_value(
        peerwork_core::strict_json::parse_strict_json(&bytes).map_err(|_| changed("OWNER_JSON"))?,
    )
    .map_err(|_| changed("OWNER_FORMAT"))?;
    let consistent = |value: &Value| value == old || value == &current;
    if ownership.references.len() != 1 {
        return Err(changed("OWNER_REFERENCE_COUNT"));
    }
    if !ownership
        .references
        .contains(&reference(&original.directory, key))
    {
        return Err(changed("OWNER_REFERENCE"));
    }
    if ownership.pending_skill_hash.is_some() {
        return Err(changed("OWNER_PENDING_SKILL"));
    }
    if !ownership.project_identity.as_ref().is_some_and(consistent) {
        return Err(changed("OWNER_IDENTITY"));
    }
    if original
        .registry
        .project_identity
        .as_ref()
        .is_some_and(|v| !consistent(v))
    {
        return Err(changed("REGISTRY_IDENTITY"));
    }
    if original
        .registry
        .trusted_project_identities
        .get(project)
        .is_some_and(|v| !consistent(v))
    {
        return Err(changed("TRUSTED_IDENTITY"));
    }
    let mut index = discovery::recovery_index(project, original, participant, old, &current)?;
    if let Some((target, expected_hash)) = upgrade {
        // Only an operator-selected artifact can be adopted. Never open a
        // command path supplied solely by a project or run a candidate.
        let configured = evidence
            .configured
            .as_deref()
            .unwrap_or_else(|| installed.entry["command"][0].as_str().unwrap_or_default());
        if target.to_str() != Some(configured) || target.starts_with(project) {
            return Err(changed("UPGRADE_EXECUTABLE_PATH"));
        }
        let artifact = checked_launcher(target)?;
        if artifact.sha256 != expected_hash {
            return Err(changed("UPGRADE_EXECUTABLE_DIGEST"));
        }
        if ownership.skill_owned
            && !ownership
                .skill_hash
                .as_ref()
                .is_some_and(|hash| hash == &installed.skill_hash || hash == &evidence.skill_hash)
        {
            return Err(changed("OWNER_SKILL_HASH"));
        }
        if evidence.configured.is_none() && evidence.skill_hash == installed.skill_hash {
            return Ok(
                json!({"state":"INSTALLATION_CURRENT","remote_effect":"NONE","next_action":"INSPECT_PROJECT_IDENTITY"}),
            );
        }
        let mut next = installed.clone();
        if evidence.configured.is_some() {
            next.previous_entry = Some(installed.entry.clone());
            next.spec.executable = target.to_owned();
            next.entry = entry(&original.directory, participant, workspace, &next.spec);
        }
        if evidence.skill_hash != installed.skill_hash {
            next.previous_skill_hash = Some(installed.skill_hash.clone());
            next.skill_hash = evidence.skill_hash.clone();
        }
        let proposal = sha256_hex(
            json!([
                "peerwork.adopt-installed-upgrade.v1",
                decision_id,
                installed,
                &next,
                artifact,
                sha256_hex(&bytes)
            ])
            .to_string()
            .as_bytes(),
        );
        if decision.is_none() {
            return Ok(
                json!({"state":"UPGRADE_CONFIRMATION_REQUIRED","decision_id":proposal,"actor_id":registration.actor_id,
                "workspace_id":workspace,"previous_executable":installed.spec.executable,"verified_executable":target,
                "sha256":artifact.sha256,"skill_changed":installed.skill_hash!=evidence.skill_hash,"skill_sha256":evidence.skill_hash,
                "project_files_changed":false,"remote_effect":"NONE","next_action":"REVIEW_INSTALLED_UPGRADE"}),
            );
        }
        if decision != Some(proposal.as_str()) {
            return Err(changed("DECISION"));
        }
        if checked_files(&root, &next, false, false)?
            != (Evidence {
                raw: evidence.raw,
                configured: None,
                skill_hash: evidence.skill_hash,
            })
        {
            return Err(changed("CONFIG_RECHECK"));
        }
        // A retry after a partial commit accepts only the prior or the
        // verified new Skill digest, and needs a fresh review of changed state.
        let key = key.clone();
        if ownership.skill_owned && ownership.skill_hash.as_ref() != Some(&next.skill_hash) {
            ownership.skill_hash = Some(next.skill_hash.clone());
            root.verify()?;
            ProjectFiles {
                store: OwnershipStore::Protected(store),
                ownership,
            }
            .save()?;
        }
        root.verify()?;
        original.registry.installations.insert(key, next);
        original.save()?;
        return Ok(
            json!({"state":"INSTALLED_UPGRADE_ADOPTED","project_files_changed":false,"remote_effect":"NONE","next_action":"INSPECT_PROJECT_IDENTITY"}),
        );
    }
    if repair {
        let Some(configured) = &evidence.configured else {
            return Ok(
                json!({"state":"EXECUTABLE_CURRENT","remote_effect":"NONE","next_action":"INSPECT_PROJECT_IDENTITY"}),
            );
        };
        let target = &installed.spec.executable;
        let unavailable = || {
            let mut error = changed("REGISTERED_EXECUTABLE_UNAVAILABLE");
            error.details = Some(
                json!({"failed_check":"REGISTERED_EXECUTABLE_UNAVAILABLE","registered_executable":target,"remote_effect":"NONE"}),
            );
            error.recovery = "VERIFY_AND_RESTORE_ORIGINAL_EXECUTABLE".into();
            error
        };
        let artifact = checked_launcher(target).map_err(|_| unavailable())?;
        let replacement = replace_command_path(&evidence.raw, installed)?;
        let restore_id = sha256_hex(
            json!([
                "peerwork.restore-executable.v1",
                decision_id,
                artifact,
                sha256_hex(&replacement),
                sha256_hex(&bytes)
            ])
            .to_string()
            .as_bytes(),
        );
        if decision.is_none() {
            return Ok(
                json!({"state":"EXECUTABLE_CONFIRMATION_REQUIRED","decision_id":restore_id,
                "actor_id":registration.actor_id,"workspace_id":workspace,"server_name":installed.name,
                "configured_executable":configured,"registered_executable":target,"registered_sha256":artifact.sha256,
                "next_action":"VERIFY_REGISTERED_BINARY_AND_CONFIRM_PATH_RESTORE","remote_effect":"NONE"}),
            );
        }
        if decision != Some(restore_id.as_str()) {
            return Err(changed("DECISION"));
        }
        let dir = root
            .child(".opencode", false, false)?
            .ok_or_else(|| changed("PROJECT_FILES"))?;
        if checked_files(&root, installed, true, false)? != evidence {
            return Err(changed("CONFIG_RECHECK"));
        }
        dir.replace("opencode.json", Some(&evidence.raw), &replacement)?;
        if checked_files(&root, installed, false, false)?.raw != replacement {
            return Err(changed("CONFIG_RECHECK"));
        }
        return Ok(
            json!({"state":"EXECUTABLE_RESTORED","remote_effect":"NONE","next_action":"INSPECT_PROJECT_IDENTITY"}),
        );
    }
    if old == &current {
        return Ok(json!({"state":"PROJECT_IDENTITY_CURRENT","remote_effect":"NONE"}));
    }
    if decision.is_none() {
        return Ok(
            json!({"state":"PROJECT_CONFIRMATION_REQUIRED","decision_id":decision_id,
            "actor_id":registration.actor_id,"workspace_id":workspace,"previous":old,"current":current,
            "next_action":"VERIFY_REMOUNT_AND_CONFIRM_EXACT_DECISION","remote_effect":"NONE"}),
        );
    }
    if decision != Some(decision_id.as_str()) {
        return Err(changed("DECISION"));
    }
    if checked_files(&root, installed, false, false)? != evidence {
        return Err(changed("CONFIG_RECHECK"));
    }
    // Keep the original record until last. A crash between atomic stores can
    // resume the same decision with either old or new auxiliary pins.
    let key = key.clone();
    ownership.project_identity = Some(current.clone());
    root.verify()?;
    ProjectFiles {
        store: OwnershipStore::Protected(store),
        ownership,
    }
    .save()?;
    if let Some(index) = &mut index {
        root.verify()?;
        index.registry.project_identity = Some(current.clone());
        index.save()?;
    }
    root.verify()?;
    if original.registry.project_identity.is_some() {
        original.registry.project_identity = Some(current.clone());
    }
    if let Some(pin) = original
        .registry
        .trusted_project_identities
        .get_mut(project)
    {
        *pin = current.clone();
    }
    original
        .registry
        .installations
        .get_mut(&key)
        .ok_or_else(|| changed("INSTALLATION_RECORD"))?
        .project_identity = Some(current);
    original.save()?;
    Ok(json!({"state":"PROJECT_RECONFIRMED","remote_effect":"NONE",
        "next_action":"RESUME_ORIGINAL_CONNECT_SETUP"}))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn adopt_verified_upgrade_without_reverting_the_project_or_changing_identity() {
        let tmp = crate::test_support::protected_test_dir();
        let project = tmp.path().join("project");
        let original = tmp.path().join("original");
        files::directory(&project, false).unwrap();
        let mut c = Connect::open(&tmp.path().join("local")).unwrap();
        let ws = "W".repeat(43);
        c.registry.participants.insert(
            "worker".into(),
            Registration {
                origin: "https://example.invalid/".into(),
                actor_id: "A".repeat(43),
                endpoint_path: c.directory.join("selected.json"),
            },
        );
        c.registry
            .verified_bindings
            .insert("worker".into(), json!({"client_generation":2}));
        // The test runner can exceed the size limit for an installed CLI.
        // Use an isolated, never launched fixture alongside the test runner.
        use std::os::unix::fs::PermissionsExt;
        let runner = std::env::current_exe().unwrap();
        let bin = tempfile::tempdir_in(runner.parent().unwrap()).unwrap();
        let executable = bin.path().join("peerwork");
        let create_fixture = || {
            std::fs::write(&executable, b"original fixture").unwrap();
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        create_fixture();
        let spec = Installation {
            host: "opencode".into(),
            project: project.clone(),
            executable: executable.clone(),
        };
        c.install("worker", &ws, spec.clone()).unwrap();
        assert!(
            crate::onboarding_state::project(&project, "projects", false)
                .unwrap()
                .is_none()
        );
        assert!(!project.join(".peerwork/connect").exists());

        let old_key = id("worker", &ws, &spec);
        // SHA-256 of skills/peerwork/SKILL.md at v0.3.37.
        let old_skill =
            "fb1f295b4afe607ae4292fc98d489088a66f61bb37ad66e32af4afbad7120910".to_owned();
        c.registry
            .installations
            .get_mut(&old_key)
            .unwrap()
            .skill_hash = old_skill.clone();
        c.save().unwrap();
        let owner_path =
            crate::onboarding_state::project(&project, "opencode-installations", false)
                .unwrap()
                .unwrap()
                .join("ownership.state");
        let store = SecureStateStore::open(&owner_path).unwrap();
        let mut owner: ProjectOwnership =
            serde_json::from_slice(&store.read_exact_secret().unwrap().unwrap()).unwrap();
        owner.skill_hash = Some(old_skill);
        store
            .write_exact(&serde_json::to_vec(&owner).unwrap())
            .unwrap();
        drop(store);
        let target = bin.path().join("upgraded");
        std::fs::rename(&executable, &target).unwrap();
        std::fs::rename(&project, &original).unwrap();
        files::directory(&project, false).unwrap();
        std::fs::rename(original.join(".opencode"), project.join(".opencode")).unwrap();
        let path = project.join(".opencode/opencode.json");
        let mut json: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        json["mcp"]["servers"][&c.registry.installations[&old_key].name]["command"][0] =
            json!(target);
        let config = serde_json::to_vec(&json).unwrap();
        files::replace(&path, &config).unwrap();
        let skill = project.join(".opencode/skills/peerwork/SKILL.md");
        let before = std::fs::read(c.directory.join("connect.state")).unwrap();
        let digest = sha256_hex(b"original fixture");
        assert_eq!(
            review(&mut c, &project, "worker", &ws, None)
                .unwrap_err()
                .details
                .unwrap()["failed_check"],
            "SERVER_EXECUTABLE"
        );
        assert_eq!(
            review_selection(&mut c, &project, "worker", &ws, None, true, None)
                .unwrap_err()
                .details
                .unwrap()["failed_check"],
            "SKILL_HASH"
        );
        let adopt = |c: &mut Connect, id: Option<&str>| {
            review_selection(
                c,
                &project,
                "worker",
                &ws,
                id,
                false,
                Some((&target, &digest)),
            )
        };
        let drift = inventory(&c.registry.installations[&old_key]);
        assert_eq!(drift["directory"], "CHANGED");
        assert_eq!(drift["skill"], "BUNDLED");
        assert_eq!(drift["failed_check"], "SERVER_EXECUTABLE");
        let plan = adopt(&mut c, None).unwrap();
        assert_eq!(plan["state"], "UPGRADE_CONFIRMATION_REQUIRED");
        assert_eq!(plan["skill_changed"], true);
        let decision = plan["decision_id"].as_str().unwrap();
        files::replace(&skill, b"unknown skill").unwrap();
        assert_eq!(
            adopt(&mut c, Some(decision)).unwrap_err().details.unwrap()["failed_check"],
            "SKILL_HASH"
        );
        files::replace(&skill, SKILL.as_bytes()).unwrap();
        std::fs::write(&target, b"changed").unwrap();
        assert_eq!(
            adopt(&mut c, Some(decision)).unwrap_err().details.unwrap()["failed_check"],
            "UPGRADE_EXECUTABLE_DIGEST"
        );
        std::fs::write(&target, b"original fixture").unwrap();
        assert!(adopt(&mut c, Some("stale")).is_err());
        assert_eq!(
            std::fs::read(c.directory.join("connect.state")).unwrap(),
            before
        );
        assert_eq!(
            adopt(&mut c, Some(decision)).unwrap()["state"],
            "INSTALLED_UPGRADE_ADOPTED"
        );
        assert_eq!(
            adopt(&mut c, None).unwrap()["state"],
            "INSTALLATION_CURRENT"
        );
        let pin = review(&mut c, &project, "worker", &ws, None).unwrap();
        assert_eq!(pin["state"], "PROJECT_CONFIRMATION_REQUIRED");
        assert_eq!(
            review(&mut c, &project, "worker", &ws, pin["decision_id"].as_str()).unwrap()["state"],
            "PROJECT_RECONFIRMED"
        );
        assert_eq!(std::fs::read(&path).unwrap(), config);
        assert_eq!(std::fs::read(&skill).unwrap(), SKILL.as_bytes());
        assert_eq!(
            c.registry.verified_bindings["worker"]["client_generation"],
            2
        );
        assert_eq!(c.registry.installations[&old_key].spec.executable, target);
        assert!(!executable.exists());
        assert_eq!(
            inventory(&c.registry.installations[&old_key]),
            json!({"directory":"CURRENT","files":"MATCH"})
        );
    }

    #[test]
    fn remount_requires_exact_review_and_preserves_registration() {
        let tmp = crate::test_support::protected_test_dir();
        let project = tmp.path().join("project");
        let original = tmp.path().join("original");
        files::directory(&project, false).unwrap();
        let mut c = Connect::open(&tmp.path().join("local")).unwrap();
        let ws = "W".repeat(43);
        c.registry.participants.insert(
            "worker".into(),
            Registration {
                origin: "https://example.invalid/".into(),
                actor_id: "A".repeat(43),
                endpoint_path: c.directory.join("selected.json"),
            },
        );
        c.registry
            .verified_bindings
            .insert("worker".into(), json!({"client_generation":2}));
        // The test runner can exceed the size limit for an installed CLI.
        // Use an isolated, never launched fixture alongside the test runner.
        use std::os::unix::fs::PermissionsExt;
        let runner = std::env::current_exe().unwrap();
        let bin = tempfile::tempdir_in(runner.parent().unwrap()).unwrap();
        let executable = bin.path().join("peerwork");
        let create_fixture = || {
            std::fs::write(&executable, b"original fixture").unwrap();
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        create_fixture();
        let spec = Installation {
            host: "opencode".into(),
            project: project.clone(),
            executable: executable.clone(),
        };
        c.install("worker", &ws, spec.clone()).unwrap();
        assert!(
            crate::onboarding_state::project(&project, "projects", false)
                .unwrap()
                .is_none()
        );
        assert!(!project.join(".peerwork/connect").exists());
        let before = std::fs::read(c.directory.join("connect.state")).unwrap();
        let registration = serde_json::to_value(&c.registry.participants).unwrap();
        std::fs::rename(&project, &original).unwrap();
        files::directory(&project, false).unwrap();
        assert!(review(&mut c, &project, "worker", &ws, None).is_err());
        std::fs::rename(original.join(".opencode"), project.join(".opencode")).unwrap();
        let config = project.join(".opencode/opencode.json");
        let bytes = std::fs::read(&config).unwrap();
        let mut modified: Value = serde_json::from_slice(&bytes).unwrap();
        let server = modified["mcp"]["servers"]
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap();
        server["command"][0] = json!("/different/peerwork");
        files::replace(&config, &serde_json::to_vec(&modified).unwrap()).unwrap();
        let reason = review(&mut c, &project, "worker", &ws, None).unwrap_err();
        assert_eq!(reason.code, "PROJECT_RECOVERY_EVIDENCE_CHANGED");
        assert_eq!(reason.details.unwrap()["failed_check"], "SERVER_EXECUTABLE");
        let edited = std::fs::read(&config).unwrap();
        let repair = |c: &mut Connect, id: Option<&str>| {
            review_selection(c, &project, "worker", &ws, id, true, None)
        };
        let plan = repair(&mut c, None).unwrap();
        assert_eq!(plan["state"], "EXECUTABLE_CONFIRMATION_REQUIRED");
        let restore = plan["decision_id"].as_str().unwrap();
        assert_eq!(std::fs::read(&config).unwrap(), edited);
        assert_eq!(
            review(&mut c, &project, "worker", &ws, Some(restore))
                .unwrap_err()
                .details
                .unwrap()["failed_check"],
            "SERVER_EXECUTABLE"
        );
        std::fs::remove_file(&executable).unwrap();
        assert_eq!(
            repair(&mut c, Some(restore)).unwrap_err().details.unwrap()["failed_check"],
            "REGISTERED_EXECUTABLE_UNAVAILABLE"
        );
        create_fixture();
        std::fs::write(&executable, b"replacement fixture").unwrap();
        assert_eq!(
            repair(&mut c, Some(restore)).unwrap_err().details.unwrap()["failed_check"],
            "DECISION"
        );
        assert_eq!(std::fs::read(&config).unwrap(), edited);
        create_fixture();
        let mut extra = modified.clone();
        extra["mcp"]["servers"]
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap()["command"][1] = json!("different");
        files::replace(&config, &serde_json::to_vec(&extra).unwrap()).unwrap();
        assert_eq!(
            repair(&mut c, None).unwrap_err().details.unwrap()["failed_check"],
            "SERVER_COMMAND"
        );
        let mut concurrent = edited.clone();
        concurrent.push(b' ');
        files::replace(&config, &concurrent).unwrap();
        assert_eq!(
            repair(&mut c, Some(restore)).unwrap_err().details.unwrap()["failed_check"],
            "DECISION"
        );
        assert_eq!(std::fs::read(&config).unwrap(), concurrent);
        files::replace(&config, &edited).unwrap();
        assert_eq!(
            repair(&mut c, Some(restore)).unwrap()["state"],
            "EXECUTABLE_RESTORED"
        );
        assert_eq!(repair(&mut c, None).unwrap()["state"], "EXECUTABLE_CURRENT");
        assert_eq!(
            std::fs::read(c.directory.join("connect.state")).unwrap(),
            before
        );
        let expected: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            std::fs::read(&config).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
        files::replace(&config, &bytes).unwrap();
        let skill = project.join(".opencode/skills/peerwork/SKILL.md");
        let saved = std::fs::read(&skill).unwrap();
        files::replace(&skill, b"changed").unwrap();
        assert_eq!(
            review(&mut c, &project, "worker", &ws, None)
                .unwrap_err()
                .details
                .unwrap()["failed_check"],
            "SKILL_HASH"
        );
        files::replace(&skill, &saved).unwrap();
        // Only the single ownership reference differs from the original installation.
        {
            let owner_path =
                crate::onboarding_state::project(&project, "opencode-installations", false)
                    .unwrap()
                    .unwrap()
                    .join("ownership.state");
            let store = SecureStateStore::open(&owner_path).unwrap();
            let saved_owner = store.read_exact_secret().unwrap().unwrap();
            let mut owner: ProjectOwnership = serde_json::from_slice(&saved_owner).unwrap();
            assert_eq!(owner.references.len(), 1);
            let other = reference(&tmp.path().join("other"), &id("worker", &ws, &spec));
            assert!(!owner.references.contains(&other));
            owner.references.clear();
            owner.references.insert(other);
            let altered = serde_json::to_vec(&owner).unwrap();
            store.write_exact(&altered).unwrap();
            let owner_before = std::fs::read(&owner_path).unwrap();
            drop(store);

            let error = review(&mut c, &project, "worker", &ws, None).unwrap_err();
            assert_eq!(error.code, "PROJECT_RECOVERY_EVIDENCE_CHANGED");
            assert_eq!(error.details.unwrap()["failed_check"], "OWNER_REFERENCE");
            assert_eq!(
                std::fs::read(c.directory.join("connect.state")).unwrap(),
                before
            );
            let store = SecureStateStore::open(&owner_path).unwrap();
            assert_eq!(std::fs::read(&owner_path).unwrap(), owner_before);
            store.write_exact(&saved_owner).unwrap();
        }

        let inspected = review(&mut c, &project, "worker", &ws, None).unwrap();
        assert_eq!(inspected["state"], "PROJECT_CONFIRMATION_REQUIRED");
        let decision = inspected["decision_id"].as_str().unwrap();
        assert!(review(&mut c, &project, "worker", &ws, Some("stale")).is_err());
        files::replace(&config, b"{}").unwrap();
        assert!(review(&mut c, &project, "worker", &ws, Some(decision)).is_err());
        assert_eq!(
            std::fs::read(c.directory.join("connect.state")).unwrap(),
            before
        );
        files::replace(&config, &bytes).unwrap();
        assert_eq!(
            review(&mut c, &project, "worker", &ws, Some(decision)).unwrap()["state"],
            "PROJECT_RECONFIRMED"
        );
        assert_eq!(
            review(&mut c, &project, "worker", &ws, None).unwrap()["state"],
            "PROJECT_IDENTITY_CURRENT"
        );
        c.install("worker", &ws, spec).unwrap();
        assert_eq!(
            serde_json::to_value(&c.registry.participants).unwrap(),
            registration
        );
        assert_eq!(
            c.registry.verified_bindings["worker"]["client_generation"],
            2
        );
        assert_eq!(std::fs::read(&config).unwrap(), bytes);
    }
}
