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

fn checked_files(root: &Directory, installed: &Installed) -> Result<String> {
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
    if server != &installed.entry {
        return Err(changed(
            if server["command"][0] != installed.entry["command"][0] {
                "SERVER_EXECUTABLE"
            } else if server["command"] != installed.entry["command"] {
                "SERVER_COMMAND"
            } else {
                "SERVER_ENTRY"
            },
        ));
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
    let skill = dir
        .child("skills", false, false)?
        .ok_or_else(|| changed("SKILL_FILE"))?
        .child("peerwork", false, false)?
        .ok_or_else(|| changed("SKILL_FILE"))?
        .read("SKILL.md", 65536, false)?
        .ok_or_else(|| changed("SKILL_FILE"))?;
    if sha256_hex(&skill) != installed.skill_hash {
        return Err(changed("SKILL_HASH"));
    }
    root.verify()?;
    Ok(sha256_hex(&raw))
}

pub(crate) fn cli(values: &BTreeMap<String, String>) -> Result<Value> {
    let invalid = || local("PROJECT_RECOVERY_REQUIRES_EXACT_ORIGINAL_SELECTION");
    let get = |name: &str| values.get(name).map(String::as_str).ok_or_else(invalid);
    let decision = match get("--project-recovery")? {
        "inspect" if values.len() == 5 => None,
        "apply" if values.len() == 6 => Some(get("--decision-id")?),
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
    review(&mut original, project, participant, workspace, decision)
}

fn review(
    original: &mut Connect,
    project: &Path,
    participant: &str,
    workspace: &str,
    decision: Option<&str>,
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
    let digest = checked_files(&root, installed)?;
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
    if checked_files(&root, installed)? != digest {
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
        let spec = Installation {
            host: "opencode".into(),
            project: project.clone(),
            executable: std::env::current_exe().unwrap(),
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
