//! Explicit local review of a remounted OpenCode project. The original
//! protected registry selects the installation. Project files supply no paths
//! or runtime authority. No host is launched or session changed.
use super::*;
use crate::onboarding_project::Directory;

fn changed() -> ParticipantError {
    local("PROJECT_RECOVERY_EVIDENCE_CHANGED")
}

fn checked_files(root: &Directory, installed: &Installed) -> Result<String> {
    let dir = root.child(".opencode", false, false)?.ok_or_else(changed)?;
    let raw = dir
        .read("opencode.json", 256 * 1024, false)?
        .ok_or_else(changed)?;
    let config = peerwork_core::strict_json::parse_strict_json(&raw).map_err(|_| changed())?;
    let servers = config["mcp"]["servers"].as_object().ok_or_else(changed)?;
    if servers.get(&installed.name) != Some(&installed.entry)
        || servers
            .keys()
            .any(|name| name.starts_with("peerwork-") && name != &installed.name)
    {
        return Err(changed());
    }
    let marker = dir
        .read(".peerwork-installation", 65536, false)?
        .ok_or_else(changed)?;
    if peerwork_core::strict_json::parse_strict_json(&marker).ok()
        != Some(json!({
            "format":"peerwork.user-installation.v1",
            "project_key":sha256_hex(root.path().to_string_lossy().as_bytes())
        }))
    {
        return Err(changed());
    }
    let skill = dir
        .child("skills", false, false)?
        .ok_or_else(changed)?
        .child("peerwork", false, false)?
        .ok_or_else(changed)?
        .read("SKILL.md", 65536, false)?
        .ok_or_else(changed)?;
    if sha256_hex(&skill) != installed.skill_hash {
        return Err(changed());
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
    let (key, installed) = records.next().ok_or_else(changed)?;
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
    let old = installed.project_identity.as_ref().ok_or_else(changed)?;
    if old["path"] != current["path"]
        || old["device"].as_u64().is_none()
        || old["inode"].as_u64().is_none()
    {
        return Err(changed());
    }
    let registration = original
        .registry
        .participants
        .get(participant)
        .ok_or_else(changed)?;
    let binding = original
        .registry
        .verified_bindings
        .get(participant)
        .ok_or_else(changed)?;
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
        .ok_or_else(changed)?
        .join("ownership.state");
    let store = SecureStateStore::open(&path)
        .map_err(|_| local("HOST_INSTALLATION_ALREADY_OWNED_OR_UNSAFE"))?;
    let bytes = store
        .read_exact_secret()
        .map_err(|_| changed())?
        .ok_or_else(changed)?;
    let mut ownership: ProjectOwnership = serde_json::from_value(
        peerwork_core::strict_json::parse_strict_json(&bytes).map_err(|_| changed())?,
    )
    .map_err(|_| changed())?;
    let consistent = |value: &Value| value == old || value == &current;
    if ownership.references.len() != 1
        || !ownership
            .references
            .contains(&reference(&original.directory, key))
        || ownership.pending_skill_hash.is_some()
        || !ownership.project_identity.as_ref().is_some_and(consistent)
        || original
            .registry
            .project_identity
            .as_ref()
            .is_some_and(|v| !consistent(v))
        || original
            .registry
            .trusted_project_identities
            .get(project)
            .is_some_and(|v| !consistent(v))
    {
        return Err(changed());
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
    if decision != Some(decision_id.as_str()) || checked_files(&root, installed)? != digest {
        return Err(changed());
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
        .ok_or_else(changed)?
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
        let before = std::fs::read(c.directory.join("connect.state")).unwrap();
        let registration = serde_json::to_value(&c.registry.participants).unwrap();
        std::fs::rename(&project, &original).unwrap();
        files::directory(&project, false).unwrap();
        assert!(review(&mut c, &project, "worker", &ws, None).is_err());
        std::fs::rename(original.join(".opencode"), project.join(".opencode")).unwrap();
        let config = project.join(".opencode/opencode.json");
        let bytes = std::fs::read(&config).unwrap();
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
