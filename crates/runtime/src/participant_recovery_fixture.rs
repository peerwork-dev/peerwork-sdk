use super::*;
#[cfg(target_os = "linux")]
pub(super) async fn request_after_remount(
    config: &ParticipantConfig,
    ws: &str,
    scope: &Scope,
) -> Value {
    use crate::{
        communication_runtime as ipc,
        participant_connect::{cli, Connect, Installation, Registration},
    };
    use ipc::{ClientConfig, EngineConfig, RuntimeConfig};
    let root = crate::test_support::protected_test_dir();
    let project = root.path().join("project");
    let local = root.path().join("original");
    std::fs::create_dir(&project).unwrap();
    let engine = EngineConfig {
        name: "worker".into(),
        origin: config.origin.clone(),
        expected_actor: config.expected_actor.clone(),
        authority: None,
        identity_path: config.identity_path.clone(),
        state_directory: config.state_directory.clone(),
        journal_path: Some(config.journal_path.clone()),
        allow_loopback_http: true,
        transport: config.transport.clone(),
        max_inflight: 4,
        max_pending: 16,
        max_stored_bytes: 8 * 1024 * 1024,
        migration_sources: Vec::new(),
    };
    let runtime = RuntimeConfig {
        format: "peerwork.participant-runtime.v1".into(),
        state_directory: root.path().join("runtime"),
        engines: vec![engine],
        clients: vec![ClientConfig {
            name: "worker".into(),
            engine: "worker".into(),
            capability: Capability::owner(),
        }],
        hosts: Vec::new(),
    };
    let cancel = crate::KernelCancellationToken::new();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let running = tokio::spawn(ipc::serve(runtime, cancel.clone(), tx));
    let ready = rx.await.unwrap().unwrap();
    let endpoint = &ready.client_endpoints["worker"];
    let context = vec![
        "--project".into(),
        project.display().to_string(),
        "--context".into(),
    ];
    assert!(
        crate::onboarding_state::project(&project, "projects", false)
            .unwrap()
            .is_none()
    );
    let mut registry = Connect::open(&local).unwrap();
    registry
        .register(
            "worker",
            Registration {
                origin: config.origin.clone(),
                actor_id: config.expected_actor.clone(),
                endpoint_path: endpoint.clone(),
            },
        )
        .await
        .unwrap();
    let spec = Installation {
        host: "opencode".into(),
        project: project.clone(),
        executable: std::env::current_exe().unwrap(),
    };
    let installed = registry.install("worker", ws, spec.clone()).unwrap();
    let name = installed["server_name"].as_str().unwrap();
    let previous = root.path().join("old");
    std::fs::rename(&project, &previous).unwrap();
    std::fs::create_dir(&project).unwrap();
    std::fs::rename(previous.join(".opencode"), project.join(".opencode")).unwrap();
    assert_eq!(
        registry.install("worker", ws, spec).unwrap_err().code,
        "PROJECT_DIRECTORY_CHANGED_RESELECT_ORIGINAL"
    );
    drop(registry);
    assert_eq!(
        cli(&context)["error"]["code"],
        "PROJECT_INSTALLATION_PROVENANCE_REQUIRED"
    );
    let args = vec![
        "--project".into(),
        project.display().to_string(),
        "--local".into(),
        local.display().to_string(),
        "--workspace".into(),
        ws.into(),
        "--participant".into(),
        "worker".into(),
        "--project-recovery".into(),
    ];
    let inspect = |mut args: Vec<String>| {
        args.push("inspect".into());
        tokio::task::spawn_blocking(move || cli(&args))
    };
    let path = project.join(".opencode/opencode.json");
    let mut expected: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    expected["mcp"]["servers"]["other"] = json!({"type":"local","command":["other-tool"]});
    expected["theme"] = json!("dark");
    let mut changed = expected.clone();
    changed["mcp"]["servers"][name]["command"][0] = json!("/opt/peerwork-next/peerwork");
    let edited = serde_json::to_vec(&changed).unwrap();
    std::fs::write(&path, &edited).unwrap();
    if let Some(binary) = std::env::var_os("PEERWORK_TEST_RECOVERY_BASELINE") {
        let output = Command::new(binary)
            .arg("connect")
            .args(&args)
            .arg("inspect")
            .output()
            .unwrap();
        let baseline: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            baseline["error"]["code"],
            "PROJECT_RECOVERY_EVIDENCE_CHANGED"
        );
        eprintln!("RELEASE_BASELINE_REPRODUCED");
    }
    let blocked = inspect(args.clone()).await.unwrap();
    assert_eq!(
        blocked["error"]["details"]["failed_check"], "SERVER_EXECUTABLE",
        "{blocked}"
    );
    let mut review = args.clone();
    review.push("inspect-executable".into());
    let proposal = tokio::task::spawn_blocking(move || cli(&review))
        .await
        .unwrap();
    assert_eq!(
        proposal["state"], "EXECUTABLE_CONFIRMATION_REQUIRED",
        "{proposal}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), edited);
    let mut restore = args.clone();
    restore.extend([
        "restore-executable".into(),
        "--decision-id".into(),
        proposal["decision_id"].as_str().unwrap().into(),
    ]);
    let restored = tokio::task::spawn_blocking(move || cli(&restore))
        .await
        .unwrap();
    assert_eq!(restored["state"], "EXECUTABLE_RESTORED", "{restored}");
    let actual: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(actual, expected);
    let decision = inspect(args.clone()).await.unwrap();
    assert_eq!(
        decision["state"], "PROJECT_CONFIRMATION_REQUIRED",
        "{decision}"
    );
    assert_eq!(decision["actor_id"], config.expected_actor);
    let mut apply = args.clone();
    apply.extend([
        "apply".into(),
        "--decision-id".into(),
        decision["decision_id"].as_str().unwrap().into(),
    ]);
    let applied = tokio::task::spawn_blocking(move || cli(&apply))
        .await
        .unwrap();
    assert_eq!(applied["state"], "PROJECT_RECONFIRMED", "{applied}");
    assert_eq!(
        inspect(args).await.unwrap()["state"],
        "PROJECT_IDENTITY_CURRENT"
    );
    assert_eq!(cli(&context)["state"], "LOCAL_SELECTION_REGISTERED");
    let request = Invoke::new(
        "refresh",
        "participant.access.request",
        scope.clone(),
        json!({"label":"Ongoing","existing_recipient_only":true}),
    );
    let result = ipc::call(endpoint, json!({"method":"request","request":request}))
        .await
        .unwrap();
    assert_eq!(result["value"]["state"], "AWAITING_OWNER_APPROVAL");
    cancel.cancel();
    running.await.unwrap().unwrap();
    result["value"].clone()
}
