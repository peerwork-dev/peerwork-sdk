//! Update the selected installation using its existing local-owner lifecycle.
//! The executing CLI is the target artifact; no command or PID is supplied by a tool.
use super::*;
use std::io::Read;

const REQUIRED: &[&str] = &["host-observation-upload-deadline-v1","current-host-delivery-health-v1","automatic-runtime-startup-v1","harness-connection-context-v1","receiving-lifecycle-recovery-v1","compact-handshake-recovery-v1","compact-fallback-backoff-v1"];

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Phase {
    Prepared,
    Stopping,
    Starting,
    RuntimeReady,
    Complete,
    Reconciled,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    format: String,
    participant: String,
    registration: Registration,
    executable: PathBuf,
    executable_digest: String,
    required_features: Vec<String>,
    original: bootstrap::OwnedRuntime,
    was_running: bool,
    phase: Phase,
}
fn compatible(status: &Value, required: &[String]) -> bool {
    required.iter().all(|wanted| {
        status["optional_features"]
            .as_array()
            .is_some_and(|features| features.iter().any(|feature| feature == wanted))
    })
}
fn executable_digest(path: &Path) -> Result<String> {
    let file = std::fs::File::open(path).map_err(|_| local("UPDATE_EXECUTABLE_UNAVAILABLE"))?;
    let mut bytes = Vec::new();
    file.take(256 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| local("UPDATE_EXECUTABLE_UNAVAILABLE"))?;
    if bytes.is_empty() || bytes.len() > 256 * 1024 * 1024 {
        return Err(local("UPDATE_EXECUTABLE_INVALID"));
    }
    Ok(sha256_hex(&bytes))
}
pub(super) fn startup_update(connect: &Connect, participant: &str) -> Result<Option<PathBuf>> {
    let path = connect.directory.join(format!("update-{participant}.state"));
    if !path.exists() { return Ok(None); }
    let update: Update = serde_json::from_slice(&SecureStateStore::read_snapshot(&path, 2 * 1024 * 1024)
        .map_err(|_| local("UPDATE_STATE_UNAVAILABLE"))?).map_err(|_| local("UPDATE_STATE_INVALID"))?;
    if matches!(update.phase, Phase::Complete | Phase::Reconciled) { return Ok(None); }
    // The stopped-runtime checkpoint never authorized a launch. Only an
    // explicit apply or reconcile may retire this operation.
    if update.phase == Phase::RuntimeReady && !update.was_running {
        return Err(local("UPDATE_STOPPED_RUNTIME_REVIEW_REQUIRED"));
    }
    if !update.required_features.iter().any(|f| f == "automatic-runtime-startup-v1") {
        return Err(local("UPDATE_RUNTIME_UPGRADE_REQUIRED"));
    }
    if update.format != "peerwork.owned-update.v1" || update.participant != participant
        || connect.registry.participants.get(participant) != Some(&update.registration)
        || !update.executable.is_absolute() || executable_digest(&update.executable)? != update.executable_digest {
        return Err(local("UPDATE_RESUME_ORIGINAL_ARTIFACT_AND_SELECTION"));
    }
    // A live updater owns this existing operation fence. Do not start another
    // observer process while that operation is still progressing.
    if SecureStateStore::open(&path).is_err() { return Err(local("UPDATE_ALREADY_OWNED_OR_UNSAFE")); }
    Ok(Some(update.executable))
}
fn save(store: &SecureStateStore, update: &Update) -> Result<()> {
    store
        .write_exact(&serde_json::to_vec(update).map_err(|_| local("UPDATE_STATE_INVALID"))?)
        .map_err(|_| local("UPDATE_STATE_WRITE_FAILED"))
}
fn verify_engines(config: &crate::communication_runtime::RuntimeConfig, status: &Value) -> Result<()> {
    let engines = status["engines"].as_array()
        .filter(|engines| engines.len() == config.engines.len())
        .ok_or_else(|| local("HOST_RUNTIME_BINDING_MISMATCH"))?;
    for engine in &config.engines {
        let digest = engine.binding_digest()?;
        if !engines.iter().any(|observed| observed["name"] == engine.name
            && observed["actor_id"] == engine.expected_actor
            && observed["engine_digest"] == digest) {
            return Err(local("HOST_RUNTIME_BINDING_MISMATCH"));
        }
    }
    Ok(())
}
async fn admin_observation(owned: &bootstrap::OwnedRuntime) -> Result<Value> {
    let response = crate::communication_runtime::call(
        &owned.config.state_directory.join("admin.json"),
        json!({"method":"status"}),
    )
    .await?;
    if response["ok"] != true {
        return Err(local("UPDATE_RUNTIME_STATUS_UNAVAILABLE"));
    }
    let status = &response["value"];
    verify_engines(&owned.config, status)?;
    Ok(status.clone())
}
async fn observation(owned: &bootstrap::OwnedRuntime) -> Result<Value> {
    let status = admin_observation(owned).await?;
    let client = RuntimeClient::connect(
        owned.registration.endpoint_path.clone(),
        &owned.registration.origin,
        &owned.registration.actor_id,
    )
    .await?;
    client.call(json!({"method":"binding"})).await?;
    Ok(status)
}

// A stopped-at-prepare transaction neither stopped nor launched a process.
// Authenticate the live original binding without deriving lifecycle ownership
// from IPC success or the presence of a writer on the state directory.
async fn live_original(connect: &Connect, handle: &str, current: &bootstrap::OwnedRuntime) -> Result<Value> {
    let status = admin_observation(current).await?;
    running_release(&status)?;
    let required: Vec<_> = REQUIRED.iter().map(|feature| feature.to_string()).collect();
    if !compatible(&status, &required) {
        return Err(local("UPDATE_TARGET_MISSING_REQUIRED_FEATURE"));
    }
    let client = connect.original_client(handle).await?;
    connect.verify_registered(handle, &client).await?;
    let binding = &connect.registry.verified_bindings[handle];
    if !status["engines"].as_array().is_some_and(|engines| engines.iter().any(|engine|
        ["actor_id", "origin", "engine_digest", "state_binding"].iter().all(|field| engine[*field] == binding[*field]))) {
        return Err(local("HOST_RUNTIME_BINDING_MISMATCH"));
    }
    Ok(status)
}
fn host_inventory(owned: &bootstrap::OwnedRuntime, status: Option<&Value>) -> Result<Vec<crate::participant_dispatch::HostConfig>> {
    if let Some(hosts) = status.and_then(|status| status.get("host_configurations")) {
        // This field comes only from the authenticated original administrator.
        // Do not replace invalid current inventory with an older disk snapshot.
        return serde_json::from_value(hosts.clone()).map_err(|_| local("UPDATE_HOST_INVENTORY_INVALID"));
    }
    crate::communication_runtime::host_configuration_snapshot(&owned.config.state_directory, &owned.config.hosts)
}
async fn external_runtime_status(connect: &Connect, handle: &str, required: &[String]) -> Value {
    let observed = match connect.original_client(handle).await {
        Ok(client) => client.call(json!({"method":"capabilities"})).await,
        Err(error) => Err(error),
    };
    match observed {
        Ok(value) if value["sdk_version"].is_string() => {
            let compatible = value["features"].as_array().is_some_and(|features|
                required.iter().all(|wanted| features.iter().any(|feature| feature == wanted)));
            json!({"ownership":"EXTERNAL","state":"RUNNING","loaded_version":value["sdk_version"],
                "compatible":compatible,"observation":"AUTHENTICATED_CLIENT_IPC"})
        }
        Ok(_) => json!({"ownership":"EXTERNAL","state":"UNKNOWN","loaded_version":"UNKNOWN"}),
        Err(error) => json!({"ownership":"EXTERNAL","state":"UNKNOWN","loaded_version":"UNKNOWN","code":error.code}),
    }
}
fn continuation(
    connect: &Connect,
    participant: &str,
    external_runtime: bool,
    hosts: &[crate::participant_dispatch::HostConfig],
) -> Value {
    let installations = install::update_inventory(connect, participant);
    let external_hosts: Vec<_> = hosts
        .iter()
        .filter(|h| h.adapter["kind"] == "bridge")
        .map(|h| {
            json!({"name":h.name,"adapter":h.adapter["kind"],
        "loaded_version":"UNKNOWN","destination":"PRESERVE_ORIGINAL"})
        })
        .collect();
    if external_runtime || !installations.is_empty() || !external_hosts.is_empty() {
        json!({"action":"COMPLETE_ORIGINAL_STACK_UPDATE","runtime":if external_runtime{"USE_ORIGINAL_RUNTIME_LIFECYCLE"}else{"OWNED_WORK_COMPLETE"},
            "integrations":installations,"hosts":external_hosts,
            "instructions":"Refresh the listed original MCP integrations using their host-supported reload. Verify each listed independent bridge through its original owning installation; use its original launcher and state only when replacement is needed. Use the original supervisor when it owns a shared runtime. For a directly launched runtime, its operator can explicitly select the original config, admin endpoint and rollback binary with update apply. Then call peerwork_context and peerwork_delivery status in that same host; preserve its session.",
            "guide":"docs/host-bridge-recovery.md#upgrade-the-original-receiving-stack",
            "host_reload_performed":false,"model_wake":"NOT_ATTESTED"})
    } else {
        Value::Null
    }
}
use crate::runtime_startup::{Launcher, Policy};

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum SharedPhase { Stopping, Starting, RollingBack, RolledBack, Complete, Reconciled, StoppingReconciled }

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedUpdate {
    original: bootstrap::OwnedRuntime,
    target: Launcher,
    rollback: Launcher,
    previous_version: String,
    receivers: Value,
    hosts: Vec<crate::participant_dispatch::HostConfig>,
    policy: Option<Policy>,
    phase: SharedPhase,
}

fn save_shared(store: &SecureStateStore, update: &SharedUpdate) -> Result<()> {
    store.write_exact(&serde_json::to_vec(update).map_err(|_| local("UPDATE_STATE_INVALID"))?)
        .map_err(|_| local("UPDATE_STATE_WRITE_FAILED"))
}

fn read_shared_config(selection: &bootstrap::RuntimeSelection) -> Result<crate::communication_runtime::RuntimeConfig> {
    let path = selection.config_path.as_deref().ok_or_else(|| local("ORIGINAL_RUNTIME_CONFIG_SELECTION_REQUIRED"))?;
    let config: crate::communication_runtime::RuntimeConfig = serde_json::from_value(
        crate::communication_store::private_json(path, 65536).map_err(|_| local("RUNTIME_CONFIG_NOT_PRIVATE"))?,
    ).map_err(|_| local("RUNTIME_CONFIG_INVALID"))?;
    if !config.state_directory.is_absolute() || selection.admin_endpoint != config.state_directory.join("admin.json") {
        return Err(local("ORIGINAL_RUNTIME_CONFIG_MISMATCH"));
    }
    Ok(config)
}

fn verify_shared_state(update: &SharedUpdate, status: &Value) -> Result<()> {
    if status["receivers"] != update.receivers
        || serde_json::to_value(host_inventory(&update.original, Some(status))?).ok()
            != serde_json::to_value(&update.hosts).ok()
    {
        return Err(local("UPDATE_ORIGINAL_RECEIVING_BINDINGS_CHANGED"));
    }
    Ok(())
}
async fn rollback_version(artifact: &Launcher) -> Result<String> {
    let mut command = tokio::process::Command::new(&artifact.executable);
    command.arg("version").kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), command.output())
        .await.map_err(|_| local("UPDATE_ROLLBACK_VERSION_UNAVAILABLE"))?
        .map_err(|_| local("UPDATE_ROLLBACK_VERSION_UNAVAILABLE"))?;
    if !output.status.success() || output.stdout.len() > 4096 {
        return Err(local("UPDATE_ROLLBACK_VERSION_UNAVAILABLE"));
    }
    let version: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| local("UPDATE_ROLLBACK_VERSION_UNAVAILABLE"))?;
    version["version"].as_str().map(str::to_owned).ok_or_else(|| local("UPDATE_ROLLBACK_VERSION_UNAVAILABLE"))
}

fn release_version(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.');
    let version = [
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ];
    parts.next().is_none().then_some(version)
}

fn running_release(status: &Value) -> Result<(&str, [u64; 3])> {
    status["sdk_version"].as_str().filter(|_| status["state"] == "LOCAL_READY")
        .and_then(|version| release_version(version).map(|parsed| (version, parsed)))
        .ok_or_else(|| local("UPDATE_RECOVERED_RUNTIME_UNCONFIRMED"))
}

fn reconciled_update(state: &str, phase: Option<&str>, version: &str) -> Value {
    json!({"state":state,"previous_phase":phase,"runtime_version":version,
        "runtime_restarted":false,"original_operations":"PRESERVED","current_clients":"PRESERVED",
        "current_receiving_bindings":"PRESERVED","startup_intent":"PRESERVED",
        "next_action":"APPLY_UPDATE_FROM_CURRENT_RUNTIME","model_wake":"NOT_ATTESTED"})
}

fn resume_original_update(phase: Option<&str>) -> ParticipantError {
    let mut error = local("UPDATE_RESUME_ORIGINAL_ARTIFACT_AND_SELECTION");
    if let Some(phase) = phase {
        error.details = Some(json!({"phase":phase,
            "next_action":"RECONCILE_IF_ORIGINAL_RUNTIME_IS_RUNNING"}));
    }
    error
}

async fn reconcile_rollback(store: &SecureStateStore, mut update: SharedUpdate,
    current_artifact: &Launcher) -> Result<Value> {
    let status = observation(&update.original).await?;
    current_artifact.verify()?;
    let version = rollback_version(current_artifact).await?;
    if status["state"] != "LOCAL_READY" || status["sdk_version"] != version {
        return Err(local("UPDATE_ROLLBACK_RUNTIME_VERSION_MISMATCH"));
    }
    let version_number = |version| release_version(version).ok_or_else(|| local("UPDATE_RUNTIME_VERSION_UNCONFIRMED"));
    let current = version_number(&version)?;
    if current < version_number(&update.previous_version)? || current > version_number(env!("CARGO_PKG_VERSION"))? {
        return Err(local("UPDATE_ROLLBACK_RECONCILIATION_REQUIRES_COMPATIBLE_UPGRADE"));
    }
    let directory = &update.original.config.state_directory;
    let policy = crate::runtime_startup::read(directory)?;
    if policy.as_ref().and_then(|policy| policy.launcher.as_ref())
        .is_some_and(|launcher| launcher.sha256 == update.rollback.sha256) {
        // Retire a launcher that still selects the obsolete rollback binary.
        // Compare against the current policy and preserve its user intent.
        crate::runtime_startup::commit_maintenance_launcher(directory, &policy, current_artifact)?;
    }
    // Closing an abandoned rollback never restores its receiving snapshot.
    // The next apply captures current bindings and startup policy.
    update.phase = SharedPhase::Reconciled;
    save_shared(store, &update)?;
    Ok(json!({"state":"SHARED_RUNTIME_UPDATE_RECONCILED","runtime_version":version,
        "abandoned_rollback_version":update.previous_version,"runtime_restarted":false,
        "original_operations":"PRESERVED","current_receiving_bindings":"PRESERVED","startup_intent":"PRESERVED",
        "next_action":"REPEAT_UPDATE_APPLY_WITH_CURRENT_RUNTIME_ARTIFACT",
        "model_wake":"NOT_ATTESTED"}))
}

impl Connect {
    /// Close an interrupted runtime transition against the authenticated live runtime.
    /// Reconciliation never starts or stops a process.
    pub(super) async fn reconcile_update(&mut self, participant: Option<&str>,
        shared: Option<(&bootstrap::RuntimeSelection, &Path)>) -> Result<Value> {
        self.require_writer()?;
        let handle = self.selected_handle(participant)?.ok_or_else(|| local("LOCAL_SELECTION_REQUIRED"))?;
        if let Some((selection, artifact)) = shared {
            let config = read_shared_config(selection)?;
            if self.registry.local_runtime_admins.get(&handle) != Some(&selection.admin_endpoint) {
                return Err(local("ORIGINAL_RUNTIME_CONFIG_MISMATCH"));
            }
            let _fence = crate::runtime_startup::recovery_fence(&config.state_directory)?;
            let store = SecureStateStore::open(&config.state_directory.join("shared-update.state"))
                .map_err(|_| local("UPDATE_ALREADY_OWNED_OR_UNSAFE"))?;
            let wire = store.read_exact().map_err(|_| local("UPDATE_STATE_UNAVAILABLE"))?
                .ok_or_else(|| local("UPDATE_INTERRUPTED_TRANSACTION_REQUIRED"))?;
            let mut update: SharedUpdate = serde_json::from_slice(&wire).map_err(|_| local("UPDATE_STATE_INVALID"))?;
            let previous_phase = match update.phase {
                SharedPhase::Stopping => Some("STOPPING"),
                SharedPhase::Starting => Some("STARTING"),
                SharedPhase::StoppingReconciled => None,
                _ => return Err(local("UPDATE_INTERRUPTED_TRANSACTION_REQUIRED")),
            };
            let current = self.runtime_for_source(&handle, selection).await?;
            update.original.same_runtime_storage(&current)?;
            let status = observation(&current).await?;
            let (version, running) = running_release(&status)?;
            if previous_phase.is_some() {
                // Historical direct launches have no recorded PID. Before
                // STARTING, a different version is evidence that stop completed.
                // STARTING is itself written only after the old writer released.
                let previous = release_version(&update.previous_version)
                    .ok_or_else(|| local("UPDATE_RECOVERED_RUNTIME_UNCONFIRMED"))?;
                let current_artifact = Launcher::capture(install::persistent_executable(artifact)?)?;
                if (update.phase == SharedPhase::Stopping && running == previous)
                    || (update.phase == SharedPhase::Starting && running < previous)
                    || rollback_version(&current_artifact).await? != version
                {
                    return Err(local("UPDATE_RECOVERED_RUNTIME_UNCONFIRMED"));
                }
                // Reuse the terminal checkpoint understood by older frontends.
                update.phase = SharedPhase::StoppingReconciled;
                save_shared(&store, &update)?;
            }
            return Ok(reconciled_update("SHARED_RUNTIME_UPDATE_RECONCILED", previous_phase, version));
        }

        let current = bootstrap::owned_runtime(self, &handle)?;
        let _fence = crate::runtime_startup::recovery_fence(&current.config.state_directory)?;
        let store = SecureStateStore::open(&self.directory.join(format!("update-{handle}.state")))
            .map_err(|_| local("UPDATE_ALREADY_OWNED_OR_UNSAFE"))?;
        let wire = store.read_exact().map_err(|_| local("UPDATE_STATE_UNAVAILABLE"))?
            .ok_or_else(|| local("UPDATE_INTERRUPTED_TRANSACTION_REQUIRED"))?;
        let mut update: Update = serde_json::from_slice(&wire).map_err(|_| local("UPDATE_STATE_INVALID"))?;
        if update.format != "peerwork.owned-update.v1" || update.participant != handle
            || update.registration != current.registration
        {
            return Err(local("UPDATE_INTERRUPTED_TRANSACTION_REQUIRED"));
        }
        let previous_phase = match update.phase {
            Phase::Stopping if update.was_running => Some("STOPPING"),
            Phase::Starting if update.was_running => Some("STARTING"),
            Phase::RuntimeReady => Some("RUNTIME_READY"),
            Phase::Reconciled => None,
            _ => return Err(local("UPDATE_INTERRUPTED_TRANSACTION_REQUIRED")),
        };
        update.original.same_runtime_storage(&current)?;
        let status = if update.was_running {
            observation(&current).await?
        } else {
            live_original(self, &handle, &current).await?
        };
        let (version, _) = running_release(&status)?;
        if previous_phase.is_some() {
            if update.was_running {
                update.original.verify_recovered_owned_process(&current)?;
            }
            update.phase = Phase::Reconciled;
            save(&store, &update)?;
        }
        let mut receipt = reconciled_update("OWNED_RUNTIME_UPDATE_RECONCILED", previous_phase, version);
        if !update.was_running {
            receipt["lifecycle_ownership"] = json!("NOT_CLAIMED");
            receipt["next_action"] = json!("RESUME_ORIGINAL_OWNING_INTEGRATION");
        } else if !self.registry.installations.is_empty() {
            receipt["next_action"] = json!("REVIEW_INSTALLATIONS_BEFORE_APPLY");
        }
        Ok(receipt)
    }

    /// Explicit local-owner takeover for a directly launched shared runtime.
    /// Its original state directory serializes updates across all registries.
    pub(super) async fn update_shared(&mut self, participant: Option<&str>,
        selection: &bootstrap::RuntimeSelection, rollback_path: &Path) -> Result<Value> {
        let target = Launcher::capture(install::persistent_executable(
            &std::env::current_exe().map_err(|_| local("EXECUTABLE_UNAVAILABLE"))?)?)?;
        let rollback = Launcher::capture(install::persistent_executable(rollback_path)?)?;
        self.update_shared_using(participant, selection, target, rollback).await
    }

    async fn update_shared_using(&mut self, participant: Option<&str>,
        selection: &bootstrap::RuntimeSelection, target: Launcher, rollback: Launcher) -> Result<Value> {
        self.require_writer()?;
        let handle = self.selected_handle(participant)?.ok_or_else(|| local("LOCAL_SELECTION_REQUIRED"))?;
        let registration = self.registry.participants.get(&handle).cloned().ok_or_else(|| local("LOCAL_SELECTION_REQUIRED"))?;
        let config = read_shared_config(selection)?;
        let directory = &config.state_directory;
        let _fence = crate::runtime_startup::recovery_fence(directory)?;
        let store = SecureStateStore::open(&directory.join("shared-update.state"))
            .map_err(|_| local("UPDATE_ALREADY_OWNED_OR_UNSAFE"))?;
        let persisted = store.read_exact().map_err(|_| local("UPDATE_STATE_UNAVAILABLE"))?
            .map(|wire| serde_json::from_slice::<SharedUpdate>(&wire).map_err(|_| local("UPDATE_STATE_INVALID")))
            .transpose()?;
        let mut update = if let Some(saved) = persisted.filter(|saved| match saved.phase {
            SharedPhase::Reconciled | SharedPhase::StoppingReconciled => false,
            SharedPhase::Complete | SharedPhase::RolledBack => saved.target == target,
            _ => true,
        }) {
            if saved.original.registration != registration || saved.original.path() != *selection.config_path.as_ref().unwrap() {
                return Err(resume_original_update((saved.phase == SharedPhase::Starting).then_some("STARTING")));
            }
            let same_artifacts = saved.target == target && saved.rollback == rollback;
            if saved.phase == SharedPhase::RollingBack && !same_artifacts {
                // A supported host rebind does not change ownership of the
                // original runtime, engine state or selected client.
                saved.original.same_engine(&config)?;
                self.original_client(&handle).await?;
                return reconcile_rollback(&store, saved, &rollback).await;
            }
            if !same_artifacts || serde_json::to_value(&saved.original.config).ok() != serde_json::to_value(&config).ok() {
                return Err(resume_original_update((saved.phase == SharedPhase::Starting).then_some("STARTING")));
            }
            saved
        } else {
            let original = self.runtime_for_source(&handle, selection).await?;
            let status = observation(&original).await?;
            let version = rollback_version(&rollback).await?;
            if status["sdk_version"] != version || rollback == target {
                return Err(local("UPDATE_ROLLBACK_RUNTIME_VERSION_MISMATCH"));
            }
            let hosts = host_inventory(&original, Some(&status))?;
            let policy = crate::runtime_startup::read(directory)?;
            if policy.as_ref().is_some_and(|policy| !policy.automatic) {
                return Err(local("RUNTIME_AUTOMATIC_START_DISABLED"));
            }
            original.preflight_shared_launcher()?;
            let update = SharedUpdate {original, target, rollback, previous_version: version,
                receivers: status["receivers"].clone(), hosts, policy, phase: SharedPhase::Stopping};
            save_shared(&store, &update)?;
            update
        };
        if update.phase == SharedPhase::Stopping {
            // If the stop reply was lost, stop still requires writer release.
            update.target.verify()?;
            update.rollback.verify()?;
            if crate::runtime_startup::read(directory)? != update.policy {
                return Err(local("RUNTIME_STARTUP_POLICY_CHANGED"));
            }
            update.original.stop_for_shared_update().await?;
            update.phase = SharedPhase::Starting;
            save_shared(&store, &update)?;
        }
        if update.phase == SharedPhase::Starting {
            match update.original.launch_shared(&update.target, &update.policy).await {
                Ok(()) => {}
                Err(error) if matches!(error.code.as_str(),
                    "RUNTIME_START_FAILED" | "RUNTIME_START_FAILED_CHECK_ORIGINAL_STATE_OWNER") => {
                    update.phase = SharedPhase::RollingBack;
                    save_shared(&store, &update)?;
                }
                Err(error) => return Err(error),
            }
        }
        if update.phase == SharedPhase::RollingBack {
            update.original.launch_shared(&update.rollback, &update.policy).await?;
            let status = observation(&update.original).await?;
            verify_shared_state(&update, &status)?;
            if status["sdk_version"] != update.previous_version {
                return Err(local("UPDATE_ROLLBACK_RUNTIME_VERSION_MISMATCH"));
            }
            update.phase = SharedPhase::RolledBack;
            save_shared(&store, &update)?;
        }
        if update.phase == SharedPhase::RolledBack {
            update.original.verify_shared_launcher(&update.rollback)?;
            return Ok(json!({"state":"SHARED_RUNTIME_UPDATE_ROLLED_BACK","runtime_version":observation(&update.original).await?["sdk_version"],
                "model_wake":"NOT_ATTESTED"}));
        }
        let status = observation(&update.original).await?;
        update.original.verify_shared_launcher(&update.target)?;
        verify_shared_state(&update, &status)?;
        if status["sdk_version"] != env!("CARGO_PKG_VERSION") {
            return Err(local("UPDATE_TARGET_RUNTIME_VERSION_MISMATCH"));
        }
        let hosts = host_inventory(&update.original, Some(&status))?;
        let installations = install::update_owned(self, &handle, &update.target.executable)?;
        crate::runtime_startup::commit_maintenance_launcher(directory, &update.policy, &update.target)?;
        update.phase = SharedPhase::Complete;
        save_shared(&store, &update)?;
        Ok(json!({"state":"SHARED_RUNTIME_UPDATE_COMPLETE","runtime_version":status["sdk_version"],
            "installations":installations,"original_operations":"PRESERVED","startup_policy":"PRESERVED",
            "model_wake":"NOT_ATTESTED","continuation":continuation(self,&handle,false,&hosts)}))
    }

    /// Inspect or resume an update of the already selected client. `apply`
    /// uses this CLI's artifact and never selects new identity/host authority.
    pub async fn update(&mut self, participant: Option<&str>, apply: bool) -> Result<Value> {
        let handle = self
            .selected_handle(participant)?
            .ok_or_else(|| local("LOCAL_SELECTION_REQUIRED"))?;
        let executable = std::env::current_exe().map_err(|_| local("EXECUTABLE_UNAVAILABLE"))?;
        let required: Vec<String> = REQUIRED.iter().map(|s| s.to_string()).collect();
        let path = self.directory.join(format!("update-{handle}.state"));
        let owned = match bootstrap::owned_runtime(self, &handle) {
            Ok(owned) => Some(owned),
            Err(e) if e.code == "LOCAL_RUNTIME_TAKEOVER_REQUIRED" => None,
            Err(e) => return Err(e),
        };
        if !apply {
            let (runtime, hosts) = match owned.as_ref() {
                Some(o) => match o.running() {
                    Ok(true) => {
                        let status = observation(o).await?;
                        (
                            json!({"ownership":"OWNED","state":"RUNNING","loaded_version":status["sdk_version"],
                            "compatible":compatible(&status,&required),"required_features":required}),
                            host_inventory(o, Some(&status))?,
                        )
                    }
                    Ok(false) => (
                        json!({"ownership":"OWNED","state":"STOPPED","loaded_version":"NOT_RUNNING"}),
                        host_inventory(o, None)?,
                    ),
                    // An unrelated writer cannot attest to the registered runtime.
                    // Only report local installation and transaction inventory.
                    Err(e) if e.code == "ORIGINAL_RUNTIME_WRITER_STILL_OWNED" => (
                        json!({"ownership":"UNCONFIRMED","state":"UNKNOWN","loaded_version":"UNKNOWN","code":e.code}),
                        Vec::new(),
                    ),
                    Err(e) => return Err(e),
                },
                None => (external_runtime_status(self, &handle, &required).await, Vec::new()),
            };
            let pending = if path.exists() {
                let wire = SecureStateStore::read_snapshot(&path, 2 * 1024 * 1024)
                    .map_err(|_| local("UPDATE_STATE_UNAVAILABLE"))?;
                let state: Update =
                    serde_json::from_slice(&wire).map_err(|_| local("UPDATE_STATE_INVALID"))?;
                let mut info = json!({"phase":state.phase,"target_executable":state.executable,"was_running":state.was_running});
                if state.phase == Phase::RuntimeReady {
                    info["replacement_check"] = json!(match &owned {
                        Some(o) if state.registration != o.registration || state.participant != handle
                            || state.format != "peerwork.owned-update.v1" => "SELECTION_CHANGED",
                        Some(o) if state.original.same_runtime_storage(o).is_err() => "STORAGE_CHANGED",
                        Some(o) if !state.was_running => {
                            info["reconcile_check"] = match live_original(self, &handle, o).await {
                                Ok(_) => json!("LIVE_ORIGINAL_VERIFIED"),
                                Err(error) => json!(error.code),
                            };
                            "NO_PREVIOUS_PROCESS"
                        }
                        Some(o) if runtime["state"] == "RUNNING" && state.original.verify_recovered_owned_process(o).is_ok() => "VERIFIED",
                        _ => "UNCONFIRMED",
                    });
                }
                info
            } else {
                Value::Null
            };
            let next = if runtime["ownership"] == "UNCONFIRMED" {
                json!({"action":"RESUME_ORIGINAL_OWNING_INTEGRATION","runtime":"UNCONFIRMED"})
            } else {
                continuation(self, &handle, owned.is_none(), &hosts)
            };
            return Ok(
                json!({"state":"UPDATE_INVENTORY","participant":handle,"frontend_version":env!("CARGO_PKG_VERSION"),
                "runtime":runtime,"integrations":install::update_inventory(self,&handle),"operation":pending,
                "continuation":next}),
            );
        }
        self.require_writer()?;
        let Some(owned) = owned else {
            // Installation ownership does not imply external process ownership.
            let outputs = install::update_owned(self, &handle, &executable)?;
            return Ok(
                json!({"state":"EXTERNAL_ACTION_REQUIRED","participant":handle,"installations":outputs,
                "continuation":continuation(self,&handle,true,&[]),
                "runtime":external_runtime_status(self,&handle,&required).await,"runtime_restarted":false}),
            );
        };
        let digest = executable_digest(&executable)?;
        let _maintenance = crate::runtime_startup::recovery_fence(&owned.config.state_directory)?;
        let store =
            SecureStateStore::open(&path).map_err(|_| local("UPDATE_ALREADY_OWNED_OR_UNSAFE"))?;
        let previous: Option<Update> = store
            .read_exact()
            .map_err(|_| local("UPDATE_STATE_UNAVAILABLE"))?
            .map(|wire| serde_json::from_slice(&wire).map_err(|_| local("UPDATE_STATE_INVALID")))
            .transpose()?;
        let reconciled = previous.as_ref().is_some_and(|update| update.phase == Phase::Reconciled);
        let mut update = match previous {
            Some(saved) if !matches!(saved.phase, Phase::Complete | Phase::Reconciled) => {
                if saved.format != "peerwork.owned-update.v1"
                    || saved.participant != handle
                    || saved.registration != owned.registration
                    || saved.executable_digest != digest
                    || saved.executable != executable
                    || saved.required_features != required
                {
                    return Err(resume_original_update(match saved.phase {
                        Phase::Starting => Some("STARTING"),
                        Phase::RuntimeReady => Some("RUNTIME_READY"),
                        _ => None,
                    }));
                }
                if serde_json::to_value(&saved.original.config).ok()
                    != serde_json::to_value(&owned.config).ok()
                {
                    return Err(local("ORIGINAL_RUNTIME_CONFIG_CHANGED"));
                }
                saved
            }
            _ => {
                // A changed directory will fail install even after a successful
                // Runtime transition. Reject it before starting a new transaction.
                install::check_update_directories(self, &handle)?;
                let running = owned.running()?;
                let mut phase = Phase::Prepared;
                // Authenticate the selected live endpoint before recording an
                // operation that can stop it. An unreachable child is not dead.
                if running {
                    let status = observation(&owned).await?;
                    if reconciled {
                        let (_, running) = running_release(&status)?;
                        let target = release_version(env!("CARGO_PKG_VERSION"))
                            .ok_or_else(|| local("UPDATE_RUNTIME_VERSION_UNCONFIRMED"))?;
                        if running > target {
                            return Err(local("UPDATE_RECOVERED_RUNTIME_REQUIRES_CURRENT_OR_NEWER_TARGET"));
                        }
                        if running < target { phase = Phase::Stopping; }
                    }
                }
                let next = Update {
                    format: "peerwork.owned-update.v1".into(),
                    participant: handle.clone(),
                    registration: owned.registration.clone(),
                    executable: executable.clone(),
                    executable_digest: digest,
                    required_features: required.clone(),
                    original: owned.clone(),
                    was_running: running,
                    phase,
                };
                save(&store, &next)?;
                next
            }
        };
        if update.phase == Phase::Prepared {
            update.phase =
                if !update.was_running || compatible(&observation(&owned).await?, &required) {
                    Phase::RuntimeReady
                } else {
                    Phase::Stopping
                };
            save(&store, &update)?;
        }
        if update.phase == Phase::Stopping {
            if executable_digest(&update.executable)? != update.executable_digest {
                return Err(local("UPDATE_RESUME_ORIGINAL_ARTIFACT_AND_SELECTION"));
            }
            update.original.stop().await?;
            update.phase = Phase::Starting;
            save(&store, &update)?;
        }
        if update.phase==Phase::RuntimeReady && update.was_running && !bootstrap::owned_runtime(self,&handle)?.running()? {
            // RuntimeReady is a durable operation phase, not proof that the
            // observed process survived an interruption before target commit.
            update.phase=Phase::Starting;save(&store,&update)?;
        }
        if update.phase == Phase::Starting {
            // Persisted STARTING resumes the same launch after a failed spawn,
            // interrupted start, or lost response. Existing launch fences prevent
            // duplicate writers; never synthesize empty state or another config.
            if executable_digest(&update.executable)? != update.executable_digest {
                return Err(local("UPDATE_RESUME_ORIGINAL_ARTIFACT_AND_SELECTION"));
            }
            let launcher=crate::runtime_startup::Launcher { executable:update.executable.clone(), sha256:update.executable_digest.clone() };
            update.original.restart_pinned(&update.original.config,&launcher).await?;
            let status = observation(&update.original).await?;
            if !compatible(&status, &required) {
                return Err(local("UPDATE_TARGET_MISSING_REQUIRED_FEATURE"));
            }
            update.phase = Phase::RuntimeReady;
            save(&store, &update)?;
        }
        // A resumed stopped-runtime transaction must not edit installations
        // before detecting a runtime that came online during the interruption.
        if !update.was_running && bootstrap::owned_runtime(self, &handle)?.running()? {
            return Err(local("UPDATE_RUNTIME_STATE_CHANGED"));
        }
        let outputs = install::update_owned(self, &handle, &executable)?;
        let hosts = if update.was_running {
            let current = observation(&update.original).await?;
            if !compatible(&current, &required) {
                return Err(local("UPDATE_TARGET_MISSING_REQUIRED_FEATURE"));
            }
            host_inventory(&update.original, Some(&current))?
        } else {
            if bootstrap::owned_runtime(self, &handle)?.running()? {
                return Err(local("UPDATE_RUNTIME_STATE_CHANGED"));
            }
            host_inventory(&update.original, None)?
        };
        if update.was_running {crate::runtime_startup::enroll(&update.original.config.state_directory)?;}
        crate::runtime_startup::select_launcher(&update.original.config.state_directory,crate::runtime_startup::Launcher {
            executable:update.executable.clone(),sha256:update.executable_digest.clone()
        })?;
        update.phase = Phase::Complete;
        save(&store, &update)?;
        Ok(
            json!({"state":"OWNED_UPDATE_COMPLETE","participant":handle,"runtime":if update.was_running{"RUNNING_COMPATIBLE"}else{"STOPPED_PRESERVED"},
            "required_features":required,"installations":outputs,"original_operations":"PRESERVED",
            "delivery_pause":"PRESERVED","approvals":"UNCHANGED","model_wake":"NOT_ATTESTED",
            "continuation":continuation(self,&handle,false,&hosts)}),
        )
    }
}

#[cfg(test)]
#[path = "participant_connect_update_inventory_tests.rs"]
mod inventory_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_cli_rejects_mixed_context_or_setup_before_opening_state() {
        for extra in ["--context", "--receive"] {
            let result = cli(&["--update".into(), "apply".into(), extra.into()]);
            assert_eq!(result["state"], "FAILED");
            assert_eq!(
                result["error"]["code"],
                "UPDATE_USES_SELECTED_CLIENT_AND_STATUS_OR_APPLY"
            );
        }
    }
    #[test]
    fn update_status_does_not_create_a_missing_registry() {
        let root = crate::test_support::protected_test_dir();
        let missing = root.path().join("missing");
        let result = cli(&[
            "--local".into(),
            missing.to_str().unwrap().into(),
            "--update".into(),
            "status".into(),
        ]);
        assert_eq!(result["state"], "FAILED");
        assert_eq!(result["error"]["effect_certainty"], "NOT_SUBMITTED");
        assert!(!missing.exists());
    }
    #[test]
    fn compatible_mixed_versions_use_capabilities_not_version_equality() {
        let required = vec!["host-observation-upload-deadline-v1".into()];
        assert!(compatible(
            &json!({"sdk_version":"9.1.0","optional_features":required}),
            &required
        ));
        assert!(!compatible(
            &json!({"sdk_version":env!("CARGO_PKG_VERSION"),"optional_features":[]}),
            &required
        ));
        assert!(!compatible(&json!({"sdk_version":"unknown"}), &required));
    }
    #[tokio::test]
    async fn external_runtime_is_not_claimed_and_approval_state_is_untouched() {
        let root = crate::test_support::protected_test_dir();
        let mut c = Connect::open(root.path()).unwrap();
        c.registry.participants.insert(
            "peer".into(),
            Registration {
                origin: "https://example.invalid/".into(),
                actor_id: "A".repeat(43),
                endpoint_path: root.path().join("external.json"),
            },
        );
        c.save().unwrap();
        let before = std::fs::read(root.path().join("connect.state")).unwrap();
        let result = c.update(Some("peer"), true).await.unwrap();
        assert_eq!(result["state"], "EXTERNAL_ACTION_REQUIRED");
        assert_eq!(result["runtime_restarted"], false);
        assert_eq!(
            before,
            std::fs::read(root.path().join("connect.state")).unwrap()
        );
        assert!(!root.path().join("update-peer.state").exists());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod process_tests {
    use super::*;
    use crate::communication_runtime::{ClientConfig, EngineConfig, RuntimeConfig};
    use crate::kernel_identity::KernelIdentity;
    use std::process::{Child, Command, Stdio};

    struct Fixture {
        root: crate::test_support::ProtectedTestDir,
        binary: PathBuf,
        previous: PathBuf,
        child: Child,
        config: RuntimeConfig,
        registration: Registration,
    }
    impl Fixture {
        async fn new() -> Self {
            Self::with_host_inventory(false).await
        }
        async fn with_host_inventory(include_hosts: bool) -> Self {
            Self::start(include_hosts, false).await
        }
        async fn start(include_hosts: bool, compact_history: bool) -> Self {
            let binary = PathBuf::from(
                std::env::var_os("PEERWORK_UPDATE_TEST_BINARY").expect("set exact candidate CLI"),
            );
            let previous = PathBuf::from(
                std::env::var_os("PEERWORK_UPDATE_PREVIOUS_BINARY")
                    .expect("set previous compatible CLI"),
            );
            assert!(binary.is_absolute() && previous.is_absolute());
            let root = crate::test_support::protected_test_dir();
            let identity_path = root.path().join("identity");
            let identity = KernelIdentity::create(&identity_path).unwrap();
            let directory = root.path().join("registry");
            let mut connect = Connect::open(&directory).unwrap();
            let runtime = directory.join("runtime-peer");
            create_private_state_directory(&runtime).unwrap();
            let base = include_hosts.then(|| inventory_tests::bridge(root.path(), "old"));
            if let Some(base) = &base {
                inventory_tests::overlay(&runtime, &[inventory_tests::bridge(root.path(), "replacement"), inventory_tests::bridge(root.path(), "added")], &[base.clone()]);
            }
            let config = RuntimeConfig {
                format: "peerwork.participant-runtime.v1".into(),
                state_directory: runtime.clone(),
                hosts: base.into_iter().collect(),
                engines: vec![EngineConfig {
                    name: "original".into(),
                    origin: "http://127.0.0.1:1".into(),
                    expected_actor: identity.actor_id().into(),
                    identity_path,
                    state_directory: root.path().join("engine"),
                    journal_path: None,
                    authority: None,
                    migration_sources: vec![],
                    allow_loopback_http: true,
                    transport: Default::default(),
                    max_inflight: 1,
                    max_pending: 2,
                    max_stored_bytes: 1024 * 1024,
                }],
                clients: vec![ClientConfig {
                    name: "bootstrap".into(),
                    engine: "original".into(),
                    capability: Capability::owner(),
                }],
            };
            let registration = Registration {
                origin: config.engines[0].origin.clone(),
                actor_id: identity.actor_id().into(),
                endpoint_path: runtime.join("client-bootstrap.json"),
            };
            if compact_history {
                let origin = crate::transport::canonical_lifecycle_origin(&registration.origin, true).unwrap();
                let mut history = crate::participant_store::Store::open(
                    &config.engines[0].state_directory, &identity, &origin).unwrap();
                let request = crate::participant::Invoke::new("retained-result", "structure.workspace.create",
                    crate::participant::Scope::default(), json!({"name":"Original operation"}));
                history.reserve("program:bootstrap", &request, &identity, 2, 1024 * 1024).unwrap();
                history.finish("program:bootstrap", "retained-result", &identity,
                    &json!({"state":"ACCEPTED","result":{"description":"retained result ".repeat(4096)}})).unwrap();
                history.compact_history(&identity).unwrap();
            }
            let bytes = serde_json::to_vec(&config).unwrap();
            write_private(&runtime.join("config.json"), &bytes).unwrap();
            let child = Command::new(&previous)
                .args(["runtime", "run"])
                .arg(runtime.join("config.json"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let launch = SecureStateStore::open(&runtime.join("bootstrap.state")).unwrap();
            launch.write_exact(&serde_json::to_vec(&json!({"config_digest":sha256_hex(&bytes),"pid":child.id(),"process_token":crate::communication_store::process_token(child.id())})).unwrap()).unwrap();
            drop(launch);
            connect
                .registry
                .participants
                .insert("peer".into(), registration.clone());
            connect
                .registry
                .local_runtime_admins
                .insert("peer".into(), runtime.join("admin.json"));
            connect.save().unwrap();
            drop(connect);
            let fixture = Self {
                root,
                binary,
                previous,
                child,
                config,
                registration,
            };
            for _ in 0..100 {
                if crate::communication_runtime::call(
                    &runtime.join("admin.json"),
                    json!({"method":"status"}),
                )
                .await
                .is_ok()
                {
                    return fixture;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            panic!("synthetic original runtime did not start");
        }
        fn cli(&self, mode: &str) -> Value {
            self.cli_using(&self.binary, mode)
        }
        fn cli_using(&self, binary: &Path, mode: &str) -> Value {
            let result = Command::new(binary)
                .arg("connect")
                .arg("--local")
                .arg(self.root.path().join("registry"))
                .args(["--participant", "peer", "--update", mode])
                .output()
                .unwrap();
            serde_json::from_slice(&result.stdout).unwrap_or_else(|_| {
                panic!(
                    "invalid CLI output: {}",
                    String::from_utf8_lossy(&result.stderr)
                )
            })
        }
        fn cli_shared(&self, rollback: &Path) -> Value {
            self.cli_shared_using(&self.binary, rollback)
        }
        fn cli_shared_using(&self, binary: &Path, rollback: &Path) -> Value {
            self.cli_shared_command(binary, "apply", rollback)
        }
        fn cli_shared_command(&self, binary: &Path, mode: &str, rollback: &Path) -> Value {
            let result = Command::new(binary)
                .args(["connect", "--local"]).arg(self.root.path().join("registry"))
                .args(["--participant", "peer", "--update", mode, "--runtime-config"])
                .arg(self.config.state_directory.join("config.json"))
                .arg("--admin").arg(self.config.state_directory.join("admin.json"))
                .arg("--rollback-executable").arg(rollback)
                .output().unwrap();
            serde_json::from_slice(&result.stdout).unwrap_or_else(|_| {
                panic!("invalid shared update CLI output: {}", String::from_utf8_lossy(&result.stderr))
            })
        }
        fn state(&self) -> Update {
            serde_json::from_slice(
                &SecureStateStore::read_snapshot(
                    &self.root.path().join("registry/update-peer.state"),
                    2 * 1024 * 1024,
                )
                .unwrap(),
            )
            .unwrap()
        }
        fn record(&self, phase: Phase) -> Update {
            let directory = self.root.path().join("registry");
            let connect = Connect::open(&directory).unwrap();
            let original = bootstrap::owned_runtime(&connect, "peer").unwrap();
            let update = Update {
                format: "peerwork.owned-update.v1".into(),
                participant: "peer".into(),
                registration: original.registration.clone(),
                executable: self.binary.clone(),
                executable_digest: executable_digest(&self.binary).unwrap(),
                required_features: REQUIRED.iter().map(|s| s.to_string()).collect(),
                original,
                was_running: true,
                phase,
            };
            let store = SecureStateStore::open(&directory.join("update-peer.state")).unwrap();
            save(&store, &update).unwrap();
            update
        }
        async fn stop(&self) {
            let directory = self.root.path().join("registry");
            let connect = Connect::open(&directory).unwrap();
            bootstrap::owned_runtime(&connect, "peer")
                .unwrap()
                .stop()
                .await
                .unwrap();
        }
        async fn shared_connect(&self) -> Connect {
            let binding = RuntimeClient::connect(self.registration.endpoint_path.clone(),
                &self.registration.origin, &self.registration.actor_id).await.unwrap()
                .call(json!({"method":"binding"})).await.unwrap();
            let mut connect = Connect::open(&self.root.path().join("registry")).unwrap();
            connect.registry.participants.get_mut("peer").unwrap().origin =
                binding["origin"].as_str().unwrap().to_owned();
            connect.registry.verified_bindings.insert("peer".into(),
                crate::communication_runtime::canonical_binding(&binding));
            connect.save().unwrap();
            connect
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only test-owned original/updated children are addressed, through
            // the authenticated synthetic admin; no discovered process is killed.
            let _ = Command::new(&self.binary)
                .args(["runtime", "admin"])
                .arg(self.config.state_directory.join("admin.json"))
                .arg("stop")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = self.child.try_wait();
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires the native CLI and a previous resident binary"]
    async fn update_status_reads_the_running_version_while_apply_respects_the_registry_lock() {
        let fixture = Fixture::new().await;
        let registry = fixture.root.path().join("registry");
        let writer = Connect::open(&registry).unwrap();
        let original = bootstrap::owned_runtime(&writer, "peer").unwrap();
        let before = observation(&original).await.unwrap();
        let registry_before = std::fs::read(registry.join("connect.state")).unwrap();

        let status = fixture.cli("status");
        assert_eq!(status["state"], "UPDATE_INVENTORY", "{status}");
        assert_eq!(status["runtime"]["state"], "RUNNING");
        assert_eq!(status["runtime"]["loaded_version"], before["sdk_version"]);
        assert_eq!(status["frontend_version"], env!("CARGO_PKG_VERSION"));
        assert_ne!(status["runtime"]["loaded_version"], status["frontend_version"]);
        assert!(status["operation"].is_null());

        let apply = fixture.cli("apply");
        assert_eq!(apply["state"], "FAILED");
        assert_eq!(apply["error"]["code"], "CONNECT_STATE_ALREADY_OWNED_OR_UNSAFE");
        assert_eq!(apply["error"]["details"]["local_state"]["cause"], "BUSY");
        assert_eq!(apply["error"]["effect_certainty"], "NOT_SUBMITTED");
        assert!(!registry.join("update-peer.state").exists());
        assert_eq!(std::fs::read(registry.join("connect.state")).unwrap(), registry_before);
        assert_eq!(observation(&original).await.unwrap()["sdk_version"], before["sdk_version"]);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires the native CLI and a previous resident binary"]
    async fn shared_update_rolls_back_definitive_launch_failure_and_repeats_safely() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new().await;
        let broken = fixture.root.path().join("broken-runtime");
        write_private(&broken, b"#!/bin/sh\nexit 42\n").unwrap();
        std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = Launcher::capture(broken).unwrap();
        let rollback = Launcher::capture(fixture.previous.clone()).unwrap();
        let directory = &fixture.config.state_directory;
        let selection = bootstrap::RuntimeSelection {
            admin_endpoint: directory.join("admin.json"), config_path: Some(directory.join("config.json")),
        };
        let original_config = std::fs::read(selection.config_path.as_ref().unwrap()).unwrap();
        let mut connect = fixture.shared_connect().await;
        for _ in 0..2 {
            let result = connect.update_shared_using(Some("peer"), &selection, target.clone(), rollback.clone()).await.unwrap();
            assert_eq!(result["state"], "SHARED_RUNTIME_UPDATE_ROLLED_BACK");
            assert_eq!(result["runtime_version"], rollback_version(&rollback).await.unwrap());
            assert_eq!(std::fs::read(selection.config_path.as_ref().unwrap()).unwrap(), original_config);
            assert!(crate::runtime_startup::read(directory).unwrap().is_none());
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires candidate, 0.3.62 live runtime, and the 0.3.60 rollback binary"]
    async fn shared_update_reconciles_stale_rollback_without_downgrading_compacted_history() {
        let mut fixture = Fixture::start(true, true).await;
        let obsolete = PathBuf::from(std::env::var_os("PEERWORK_UPDATE_OBSOLETE_BINARY").unwrap());
        let directory = &fixture.config.state_directory;
        let selection = bootstrap::RuntimeSelection {
            admin_endpoint: directory.join("admin.json"), config_path: Some(directory.join("config.json")),
        };
        let mut connect = fixture.shared_connect().await;
        let original = connect.runtime_for_source("peer", &selection).await.unwrap();
        drop(connect);
        let status = observation(&original).await.unwrap();
        assert_eq!(status["sdk_version"], "0.3.62");
        let current_hosts = host_inventory(&original, Some(&status)).unwrap();
        assert_eq!(current_hosts.iter().map(|host| host.name.as_str()).collect::<Vec<_>>(), ["replacement", "added"]);
        let host_overlay_before = SecureStateStore::read_snapshot(&directory.join("runtime-hosts.state"), 512 * 1024).unwrap();
        let rollback = Launcher::capture(obsolete.clone()).unwrap();
        crate::runtime_startup::enroll(directory).unwrap();
        crate::runtime_startup::select_launcher(directory, rollback.clone()).unwrap();
        let startup_path = directory.join("startup.state");
        let mut current_policy = crate::runtime_startup::read(directory).unwrap().unwrap();
        current_policy.revision = 10;
        {
            let file = SecureStateStore::open(&startup_path).unwrap();
            file.write_exact(&serde_json::to_vec(&current_policy).unwrap()).unwrap();
        }
        let mut old_policy = current_policy.clone();
        old_policy.revision = 4;
        let saved = SharedUpdate { original, target: Launcher::capture(fixture.previous.clone()).unwrap(),
            rollback, previous_version: "0.3.60".into(), receivers: status["receivers"].clone(),
            hosts: fixture.config.hosts.clone(), policy: Some(old_policy), phase: SharedPhase::RollingBack };
        let update_path = directory.join("shared-update.state");
        {
            let file = SecureStateStore::open(&update_path).unwrap();
            save_shared(&file, &saved).unwrap();
        }
        let saved_bytes = SecureStateStore::read_snapshot(&update_path, 2 * 1024 * 1024).unwrap();
        if let Some(baseline) = std::env::var_os("PEERWORK_UPDATE_POLICY_BASELINE_BINARY") {
            let result = fixture.cli_shared_using(&PathBuf::from(baseline), &fixture.previous);
            assert_eq!(result["error"]["code"], "RUNTIME_STARTUP_POLICY_CHANGED", "{result}");
            assert_eq!(SecureStateStore::read_snapshot(&update_path, 2 * 1024 * 1024).unwrap(), saved_bytes);
            assert_eq!(crate::runtime_startup::read(directory).unwrap(), Some(current_policy.clone()));
        }
        let launch_before = SecureStateStore::read_snapshot(&directory.join("bootstrap.state"), 65536).unwrap();
        let history = || {
            let db = rusqlite::Connection::open_with_flags(
                fixture.config.engines[0].state_directory.join("participant.sqlite"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            db.query_row("SELECT outcome, allocation_version FROM participant_operations WHERE id='retained-result'", [],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u64>(1)?))).unwrap()
        };
        let retained = history();
        assert_eq!(retained.1, 2);
        assert!(retained.0.len() < 4096);
        let read_result = || async {
            let client = RuntimeClient::connect(fixture.registration.endpoint_path.clone(),
                &fixture.registration.origin, &fixture.registration.actor_id).await.unwrap();
            client.call(json!({"method":"operation", "operation_id":"retained-result"})).await.unwrap()
        };
        let retained_result = read_result().await;
        assert_eq!(retained_result["outcome"]["result"]["description"], "retained result ".repeat(4096));

        if let Some(baseline) = std::env::var_os("PEERWORK_UPDATE_BASELINE_BINARY") {
            let result = fixture.cli_shared_using(&PathBuf::from(baseline), &fixture.previous);
            assert_eq!(result["error"]["code"], "UPDATE_ORIGINAL_RECEIVING_BINDINGS_CHANGED", "{result}");
            assert_eq!(SecureStateStore::read_snapshot(&update_path, 2 * 1024 * 1024).unwrap(), saved_bytes);
        }

        let rejected = fixture.cli_shared(&obsolete);
        assert_eq!(rejected["error"]["code"], "UPDATE_ROLLBACK_RUNTIME_VERSION_MISMATCH", "{rejected}");
        assert_eq!(SecureStateStore::read_snapshot(&update_path, 2 * 1024 * 1024).unwrap(), saved_bytes);

        let reconciled = fixture.cli_shared(&fixture.previous);
        assert_eq!(reconciled["state"], "SHARED_RUNTIME_UPDATE_RECONCILED", "{reconciled}");
        assert_eq!(reconciled["runtime_version"], "0.3.62");
        assert_eq!(reconciled["runtime_restarted"], false);
        assert_eq!(reconciled["current_receiving_bindings"], "PRESERVED");
        assert_eq!(reconciled["startup_intent"], "PRESERVED");
        assert!(fixture.child.try_wait().unwrap().is_none());
        assert_eq!(SecureStateStore::read_snapshot(&directory.join("bootstrap.state"), 65536).unwrap(), launch_before);
        assert_eq!(history(), retained);
        let reconciled_record: SharedUpdate = serde_json::from_slice(
            &SecureStateStore::read_snapshot(&update_path, 2 * 1024 * 1024).unwrap()).unwrap();
        assert!(reconciled_record.phase == SharedPhase::Reconciled);
        assert_eq!(reconciled_record.rollback, saved.rollback);
        assert_eq!(serde_json::to_value(&reconciled_record.hosts).unwrap(), serde_json::to_value(&saved.hosts).unwrap());
        let mut expected = current_policy.clone();
        expected.launcher = Some(Launcher::capture(fixture.previous.clone()).unwrap());
        assert_eq!(crate::runtime_startup::read(directory).unwrap(), Some(expected));

        // A newer selected launcher is outside the obsolete transaction.
        // Preserve that choice exactly while closing an otherwise identical rollback.
        crate::runtime_startup::select_launcher(directory, Launcher::capture(fixture.binary.clone()).unwrap()).unwrap();
        let policy_before = SecureStateStore::read_snapshot(&startup_path, 65536).unwrap();
        {
            let file = SecureStateStore::open(&update_path).unwrap();
            save_shared(&file, &saved).unwrap();
        }
        let reconciled = fixture.cli_shared(&fixture.previous);
        assert_eq!(reconciled["state"], "SHARED_RUNTIME_UPDATE_RECONCILED", "{reconciled}");
        assert_eq!(SecureStateStore::read_snapshot(&startup_path, 65536).unwrap(), policy_before);
        assert!(fixture.child.try_wait().unwrap().is_none());

        let upgraded = fixture.cli_shared(&fixture.previous);
        assert_eq!(upgraded["state"], "SHARED_RUNTIME_UPDATE_COMPLETE", "{upgraded}");
        assert_eq!(upgraded["runtime_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(inventory_tests::names(&upgraded), ["replacement", "added"]);
        assert_eq!(SecureStateStore::read_snapshot(&directory.join("runtime-hosts.state"), 512 * 1024).unwrap(), host_overlay_before);
        assert_eq!(history(), retained);
        assert_eq!(read_result().await, retained_result);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires the native CLI and a previous resident binary"]
    async fn shared_update_stale_launch_pin_keeps_original_runtime_running() {
        let mut fixture = Fixture::new().await;
        let directory = &fixture.config.state_directory;
        let selection = bootstrap::RuntimeSelection {
            admin_endpoint: directory.join("admin.json"), config_path: Some(directory.join("config.json")),
        };
        let pin = SecureStateStore::open(&directory.join("bootstrap.state")).unwrap();
        let mut launch: Value = serde_json::from_slice(&pin.read_exact().unwrap().unwrap()).unwrap();
        launch["config_digest"] = json!("0".repeat(64));
        pin.write_exact(&serde_json::to_vec(&launch).unwrap()).unwrap();
        drop(pin);

        let mut connect = fixture.shared_connect().await;
        let target = Launcher::capture(fixture.binary.clone()).unwrap();
        let rollback = Launcher::capture(fixture.previous.clone()).unwrap();
        for _ in 0..2 {
            let error = connect.update_shared_using(Some("peer"), &selection, target.clone(), rollback.clone()).await.unwrap_err();
            assert_eq!(error.code, "ORIGINAL_RUNTIME_CONFIG_CHANGED");
            assert_eq!(error.details.unwrap()["field"], "bootstrap.state.config_digest");
            assert!(fixture.child.try_wait().unwrap().is_none());
            let status = crate::communication_runtime::call(&selection.admin_endpoint, json!({"method":"status"})).await.unwrap();
            assert_eq!(status["ok"], true);
            assert_eq!(status["value"]["sdk_version"], rollback_version(&rollback).await.unwrap());
            let update_state = SecureStateStore::open(&directory.join("shared-update.state")).unwrap();
            assert!(update_state.read_exact().unwrap().is_none());
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires exact candidate/previous CLI artifacts and synthetic loopback IPC"]
    async fn owned_update_real_process_inventory_survives_interrupted_update_and_stop() {
        let fixture = Fixture::with_host_inventory(true).await;
        let path = fixture.config.state_directory.join("runtime-hosts.state");
        let hosts_before = SecureStateStore::read_snapshot(&path, 512 * 1024).unwrap();
        let config_before = std::fs::read(fixture.config.state_directory.join("config.json")).unwrap();
        let inspection = fixture.cli("status");
        assert_eq!(inventory_tests::names(&inspection), ["replacement", "added"]);
        let update = fixture.record(Phase::Stopping);
        update.original.stop().await.unwrap();
        let result = fixture.cli("apply");
        assert_eq!(result["state"], "OWNED_UPDATE_COMPLETE", "{result}");
        assert_eq!(inventory_tests::names(&result), ["replacement", "added"]);
        let status = observation(&update.original).await.unwrap();
        assert_eq!(status["host_configurations"].as_array().unwrap().len(), 2);
        assert_eq!(status["hosts"][0]["state"], "BLOCKED_SOURCES");
        fixture.stop().await;
        assert_eq!(inventory_tests::names(&fixture.cli("status")), ["replacement", "added"]);
        let stopped = fixture.cli("apply");
        assert_eq!(stopped["runtime"], "STOPPED_PRESERVED");
        assert_eq!(inventory_tests::names(&stopped), ["replacement", "added"]);
        assert_eq!(SecureStateStore::read_snapshot(&path, 512 * 1024).unwrap(), hosts_before);
        assert_eq!(std::fs::read(fixture.config.state_directory.join("config.json")).unwrap(), config_before);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires exact candidate/previous CLI artifacts and synthetic loopback IPC"]
    async fn owned_update_real_process_upgrade_compatible_repeat_and_stopped_preservation() {
        let fixture = Fixture::new().await;
        let config = std::fs::read(fixture.config.state_directory.join("config.json")).unwrap();
        let identity = std::fs::read(&fixture.config.engines[0].identity_path).unwrap();
        let registry = std::fs::read(fixture.root.path().join("registry/connect.state")).unwrap();
        let result = fixture.cli("apply");
        assert_eq!(result["state"], "OWNED_UPDATE_COMPLETE", "{result}");
        let launch = SecureStateStore::read_snapshot(
            &fixture.config.state_directory.join("bootstrap.state"),
            65536,
        )
        .unwrap();
        let result = fixture.cli("apply");
        assert_eq!(result["state"], "OWNED_UPDATE_COMPLETE", "{result}");
        assert_eq!(
            launch,
            SecureStateStore::read_snapshot(
                &fixture.config.state_directory.join("bootstrap.state"),
                65536
            )
            .unwrap(),
            "compatible loaded runtime must not restart"
        );
        let mixed = Command::new(&fixture.previous)
            .args(["runtime", "admin"])
            .arg(fixture.config.state_directory.join("admin.json"))
            .arg("status")
            .output()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&mixed.stdout).unwrap()["ok"],
            true,
            "previous frontend can observe new runtime"
        );
        fixture.stop().await;
        let result = fixture.cli("apply");
        assert_eq!(result["runtime"], "STOPPED_PRESERVED", "{result}");
        assert_eq!(fixture.cli("status")["runtime"]["state"], "STOPPED");
        assert_eq!(
            config,
            std::fs::read(fixture.config.state_directory.join("config.json")).unwrap()
        );
        assert_eq!(
            identity,
            std::fs::read(&fixture.config.engines[0].identity_path).unwrap()
        );
        assert_eq!(
            registry,
            std::fs::read(fixture.root.path().join("registry/connect.state")).unwrap()
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires exact candidate/previous CLI artifacts and synthetic loopback IPC"]
    async fn owned_update_real_process_resumes_interrupted_stop_and_failed_start() {
        let fixture = Fixture::new().await;
        let update = fixture.record(Phase::Stopping);
        update.original.stop().await.unwrap(); // interruption after stop, before STARTING checkpoint
        let held =
            SecureStateStore::open(&fixture.config.state_directory.join("runtime.state")).unwrap();
        let result = fixture.cli("apply");
        assert_eq!(result["state"], "FAILED", "{result}");
        assert!(matches!(fixture.state().phase, Phase::Starting));
        drop(held);
        let result = fixture.cli("apply");
        assert_eq!(result["state"], "OWNED_UPDATE_COMPLETE", "{result}");
        assert_eq!(fixture.cli("status")["runtime"]["compatible"], true);
        fixture.stop().await;
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires the native CLI and the released 1.0.5 CLI"]
    async fn runtime_ready_with_an_upgraded_opencode_project() {
        let fixture = Fixture::new().await;
        let project = fixture.root.path().join("project");
        let registry = fixture.root.path().join("registry");
        let ws = "W".repeat(43);
        std::fs::create_dir(&project).unwrap();
        let mut connect = fixture.shared_connect().await;
        let installed = connect.install("peer", &ws, install::Installation {
            host: "opencode".into(), project: project.clone(), executable: fixture.binary.clone()
        }).unwrap();
        drop(connect);
        let saved = fixture.record(Phase::RuntimeReady);
        let old = fixture.root.path().join("old");
        std::fs::rename(&project, &old).unwrap();
        std::fs::create_dir(&project).unwrap();
        std::fs::rename(old.join(".opencode"), project.join(".opencode")).unwrap();
        let path = project.join(".opencode/opencode.json");
        let mut config: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        config["mcp"]["servers"][installed["server_name"].as_str().unwrap()]["command"][0] = json!(fixture.previous);
        let edited = serde_json::to_vec(&config).unwrap();
        std::fs::write(&path, &edited).unwrap();
        saved.original.stop().await.unwrap();
        saved.original.restart_pinned(&fixture.config, &Launcher::capture(fixture.previous.clone()).unwrap()).await.unwrap();
        let run = |binary: &Path, action: &str, decision: Option<&str>| {
            let mut cmd = Command::new(binary);
            cmd.arg("connect").arg("--local").arg(&registry).arg("--project").arg(&project)
                .args(["--participant", "peer", "--workspace", &ws, "--project-recovery", action]);
            if action.ends_with("-upgrade") {
                cmd.arg("--verified-executable").arg(&fixture.previous)
                    .arg("--verified-sha256").arg(executable_digest(&fixture.previous).unwrap());
            }
            if let Some(id) = decision { cmd.args(["--decision-id", id]); }
            serde_json::from_slice::<Value>(&cmd.output().unwrap().stdout).unwrap()
        };
        let baseline = run(&fixture.previous, "inspect", None);
        assert_eq!(baseline["error"]["details"]["failed_check"], "SERVER_EXECUTABLE", "{baseline}");
        let legacy = fixture.cli_using(&fixture.previous, "reconcile");
        assert_eq!(legacy["error"]["code"], "UPDATE_INTERRUPTED_TRANSACTION_REQUIRED", "{legacy}");
        let status = fixture.cli("status");
        assert_eq!(status["operation"]["phase"], "RUNTIME_READY", "{status}");
        assert_eq!(status["operation"]["replacement_check"], "VERIFIED", "{status}");
        assert_eq!(status["integrations"][0]["project_check"]["directory"], "CHANGED");
        assert_eq!(status["integrations"][0]["project_check"]["failed_check"], "SERVER_EXECUTABLE");
        let reconciled = fixture.cli("reconcile");
        assert_eq!(reconciled["previous_phase"], "RUNTIME_READY", "{reconciled}");
        assert_eq!(reconciled["next_action"], "REVIEW_INSTALLATIONS_BEFORE_APPLY");
        let blocked = fixture.cli("apply");
        assert_eq!(blocked["error"]["code"], "PROJECT_DIRECTORY_CHANGED_RESELECT_ORIGINAL", "{blocked}");
        assert!(fixture.state().phase == Phase::Reconciled);
        let inspect = run(&fixture.binary, "inspect-upgrade", None);
        assert_eq!(inspect["state"], "UPGRADE_CONFIRMATION_REQUIRED", "{inspect}");
        let adopt = run(&fixture.binary, "adopt-upgrade", inspect["decision_id"].as_str());
        assert_eq!(adopt["state"], "INSTALLED_UPGRADE_ADOPTED", "{adopt}");
        let pin = run(&fixture.binary, "inspect", None);
        assert_eq!(pin["state"], "PROJECT_CONFIRMATION_REQUIRED", "{pin}");
        let applied = run(&fixture.binary, "apply", pin["decision_id"].as_str());
        assert_eq!(applied["state"], "PROJECT_RECONFIRMED", "{applied}");
        assert_eq!(run(&fixture.previous, "inspect", None)["state"], "PROJECT_IDENTITY_CURRENT");
        assert_eq!(std::fs::read(&path).unwrap(), edited);
        fixture.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires the native CLI and a previous resident binary"]
    async fn runtime_ready_reconciles_current_process() {
        let fixture = Fixture::new().await;
        let path = fixture.root.path().join("registry/update-peer.state");
        let read_update = || SecureStateStore::read_snapshot(&path, 2 * 1024 * 1024).unwrap();
        let mut saved = fixture.record(Phase::RuntimeReady);
        saved.executable = fixture.root.path().join("obsolete");
        save(&SecureStateStore::open(&path).unwrap(), &saved).unwrap();
        let pending = read_update();
        let blocked = fixture.cli("apply");
        assert_eq!(blocked["error"]["code"], "UPDATE_RESUME_ORIGINAL_ARTIFACT_AND_SELECTION", "{blocked}");
        assert_eq!(blocked["error"]["details"]["phase"], "RUNTIME_READY");
        let unchanged = fixture.cli("reconcile");
        assert_eq!(unchanged["error"]["code"], "UPDATE_RECOVERED_RUNTIME_UNCONFIRMED", "{unchanged}");
        assert_eq!(read_update(), pending);
        saved.original.stop().await.unwrap();
        let offline = fixture.cli("reconcile");
        assert_eq!(offline["state"], "FAILED", "{offline}");
        assert_eq!(read_update(), pending);

        {
            let _writer = SecureStateStore::open(&fixture.config.state_directory.join("runtime.state")).unwrap();
            let status = fixture.cli("status");
            assert_eq!(status["state"], "UPDATE_INVENTORY", "{status}");
            assert_eq!(status["runtime"]["ownership"], "UNCONFIRMED");
            assert_eq!(status["runtime"]["code"], "ORIGINAL_RUNTIME_WRITER_STILL_OWNED");
            assert_eq!(status["operation"]["phase"], "RUNTIME_READY");
            assert_eq!(status["operation"]["replacement_check"], "UNCONFIRMED");
            assert!(status["integrations"].is_array());
            assert_eq!(fixture.cli("reconcile")["state"], "FAILED");
            assert_eq!(read_update(), pending);
        }

        let current = Launcher::capture(fixture.binary.clone()).unwrap();
        saved.original.restart_pinned(&fixture.config, &current).await.unwrap();
        let launch = fixture.config.state_directory.join("bootstrap.state");
        let before = SecureStateStore::read_snapshot(&launch, 65536).unwrap();
        saved.was_running = false;
        save(&SecureStateStore::open(&path).unwrap(), &saved).unwrap();
        let inactive = read_update();
        let rejected = fixture.cli("reconcile");
        assert_eq!(rejected["error"]["code"], "ORIGINAL_BINDING_VERIFICATION_REQUIRED", "{rejected}");
        assert_eq!(read_update(), inactive);
        saved.was_running = true;
        save(&SecureStateStore::open(&path).unwrap(), &saved).unwrap();

        let reconciled = fixture.cli("reconcile");
        assert_eq!(reconciled["state"], "OWNED_RUNTIME_UPDATE_RECONCILED", "{reconciled}");
        assert_eq!(reconciled["previous_phase"], "RUNTIME_READY");
        assert_eq!(reconciled["runtime_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(reconciled["runtime_restarted"], false);
        assert!(fixture.state().phase == Phase::Reconciled);
        let settled = read_update();
        let repeated = fixture.cli("reconcile");
        assert_eq!(repeated["state"], "OWNED_RUNTIME_UPDATE_RECONCILED", "{repeated}");
        assert!(repeated["previous_phase"].is_null());
        assert_eq!(repeated["runtime_restarted"], false);
        assert_eq!(read_update(), settled);
        assert_eq!(SecureStateStore::read_snapshot(&launch, 65536).unwrap(), before);

        // Record a checkpoint while stopped. The original integration then
        // starts the same storage without replacing the stale launch record.
        let mut connect = fixture.shared_connect().await;
        let home = fixture.root.path();
        connect.install("peer", &"W".repeat(43), install::Installation {
            host: "opencode".into(), project: home.into(), executable: fixture.binary.clone(),
        }).unwrap();
        drop(connect);
        fixture.stop().await;
        // Keep the registered paths and all child inodes, changing just the
        // synthetic HOME directory that contains both project and registry.
        let old = crate::test_support::protected_test_dir();
        let prior = old.path().join("prior");
        std::fs::rename(home, &prior).unwrap();
        let replacement = old.path().join("replacement");
        create_private_state_directory(&replacement).unwrap();
        std::fs::rename(replacement, home).unwrap();
        for item in std::fs::read_dir(&prior).unwrap() {
            let item = item.unwrap();
            std::fs::rename(item.path(), home.join(item.file_name())).unwrap();
        }
        let home_config = home.join(".opencode/opencode.json");
        let home_before = std::fs::read(&home_config).unwrap();
        let mut stopped = fixture.record(Phase::RuntimeReady);
        stopped.was_running = false;
        stopped.executable = fixture.root.path().join("obsolete");
        save(&SecureStateStore::open(&path).unwrap(), &stopped).unwrap();
        let pending = read_update();
        {
            let connect = Connect::open(&fixture.root.path().join("registry")).unwrap();
            assert_eq!(startup_update(&connect, "peer").unwrap_err().code,
                "UPDATE_STOPPED_RUNTIME_REVIEW_REQUIRED");
        }
        assert_eq!(fixture.cli("reconcile")["state"], "FAILED");
        assert_eq!(read_update(), pending);
        let config = fixture.config.state_directory.join("config.json");
        let original_config = std::fs::read(&config).unwrap();
        let mut external = Command::new(&fixture.binary)
            .args(["runtime", "run"]).arg(&config)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        for _ in 0..100 {
            if observation(&stopped.original).await.is_ok() { break; }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let status = fixture.cli("status");
        assert_eq!(status["runtime"]["ownership"], "UNCONFIRMED", "{status}");
        let check = &status["integrations"][0]["project_check"];
        assert_eq!(check["directory"], "CHANGED", "{check}");
        assert_eq!(check["next_action"], "REVIEW_REGISTRY_ANCESTOR_SEPARATELY");
        assert_eq!(status["operation"]["replacement_check"], "NO_PREVIOUS_PROCESS");
        assert_eq!(status["operation"]["reconcile_check"], "LIVE_ORIGINAL_VERIFIED", "{status}");
        assert_eq!(read_update(), pending);

        let mut wrong = stopped.clone();
        wrong.original.config.engines[0].name = "changed".into();
        save(&SecureStateStore::open(&path).unwrap(), &wrong).unwrap();
        let changed = read_update();
        assert_eq!(fixture.cli("reconcile")["error"]["code"], "ORIGINAL_RUNTIME_CONFIG_CHANGED");
        assert_eq!(read_update(), changed);
        save(&SecureStateStore::open(&path).unwrap(), &stopped).unwrap();

        let mut connect = fixture.shared_connect().await;
        connect.registry.verified_bindings.get_mut("peer").unwrap()["client_generation"] = json!(999);
        connect.save().unwrap();
        drop(connect);
        let pending = read_update();
        assert_eq!(fixture.cli("reconcile")["state"], "FAILED");
        assert_eq!(read_update(), pending);
        drop(fixture.shared_connect().await);
        let result = fixture.cli("reconcile");
        assert_eq!(result["previous_phase"], "RUNTIME_READY", "{result}");
        assert_eq!(result["lifecycle_ownership"], "NOT_CLAIMED");
        assert_eq!(result["runtime_restarted"], false);
        assert_eq!(result["next_action"], "RESUME_ORIGINAL_OWNING_INTEGRATION");
        assert!(fixture.state().phase == Phase::Reconciled);
        let settled = read_update();
        let repeated = fixture.cli("reconcile");
        assert_eq!(repeated["lifecycle_ownership"], "NOT_CLAIMED", "{repeated}");
        assert!(repeated["previous_phase"].is_null());
        assert_eq!(read_update(), settled);
        assert_eq!(SecureStateStore::read_snapshot(&launch, 65536).unwrap(), before);
        assert_eq!(std::fs::read(&config).unwrap(), original_config);
        assert_eq!(std::fs::read(home_config).unwrap(), home_before);
        assert!(external.try_wait().unwrap().is_none());
        drop(fixture);
        external.wait().unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires the native CLI and a previous resident binary"]
    async fn starting_update_reconciles_recovered_runtime_before_new_apply() {
        let baseline = std::env::var_os("PEERWORK_UPDATE_STARTING_BASELINE_BINARY").map(PathBuf::from);
        for shared in [false, true] {
            let fixture = Fixture::with_host_inventory(true).await;
            let directory = &fixture.config.state_directory;
            let selection = bootstrap::RuntimeSelection {
                admin_endpoint: directory.join("admin.json"),
                config_path: Some(directory.join("config.json")),
            };
            let rollback = Launcher::capture(fixture.previous.clone()).unwrap();
            let current_version = rollback_version(&rollback).await.unwrap();
            let (original, update_path) = if shared {
                let original = fixture.shared_connect().await.runtime_for_source("peer", &selection).await.unwrap();
                let path = directory.join("shared-update.state");
                let live = observation(&original).await.unwrap();
                original.stop_for_shared_update().await.unwrap();
                let saved = SharedUpdate {
                    original: original.clone(),
                    target: Launcher { executable: fixture.root.path().join("obsolete"), sha256: "a".repeat(64) },
                    rollback: rollback.clone(),
                    previous_version: current_version.clone(),
                    receivers: live["receivers"].clone(),
                    hosts: host_inventory(&original, Some(&live)).unwrap(),
                    policy: None,
                    phase: SharedPhase::Starting,
                };
                save_shared(&SecureStateStore::open(&path).unwrap(), &saved).unwrap();
                (original, path)
            } else {
                let path = fixture.root.path().join("registry/update-peer.state");
                let mut saved = fixture.record(Phase::Starting);
                saved.executable = fixture.root.path().join("obsolete");
                save(&SecureStateStore::open(&path).unwrap(), &saved).unwrap();
                let rejected = fixture.cli("reconcile");
                assert_eq!(rejected["error"]["code"], "UPDATE_RECOVERED_RUNTIME_UNCONFIRMED", "{rejected}");
                assert!(fixture.state().phase == Phase::Starting);
                saved.original.stop().await.unwrap();
                (saved.original, path)
            };
            let read_update = || SecureStateStore::read_snapshot(&update_path, 2 * 1024 * 1024).unwrap();
            let before_update = read_update();
            let reconcile = || if shared {
                fixture.cli_shared_command(&fixture.binary, "reconcile", &fixture.previous)
            } else {
                fixture.cli("reconcile")
            };
            let offline = reconcile();
            assert_eq!(offline["state"], "FAILED", "{offline}");
            assert_eq!(read_update(), before_update);

            if shared {
                original.launch_shared(&rollback, &None).await.unwrap();
            } else {
                original.restart_pinned(&fixture.config, &rollback).await.unwrap();
            }
            let launch_path = directory.join("bootstrap.state");
            let launch_before = SecureStateStore::read_snapshot(&launch_path, 65536).unwrap();
            let before = observation(&original).await.unwrap();
            let apply = || if shared { fixture.cli_shared(&fixture.previous) } else { fixture.cli("apply") };
            if let Some(baseline) = baseline.as_deref() {
                let invoke = |mode| if shared {
                    fixture.cli_shared_command(baseline, mode, &fixture.previous)
                } else {
                    fixture.cli_using(baseline, mode)
                };
                let blocked = invoke("apply");
                assert_eq!(blocked["error"]["code"], "UPDATE_RESUME_ORIGINAL_ARTIFACT_AND_SELECTION", "{blocked}");
                let rejected = invoke("reconcile");
                assert_eq!(rejected["error"]["code"], "UPDATE_STOPPING_TRANSACTION_REQUIRED", "{rejected}");
                assert_eq!(read_update(), before_update);
            }
            let blocked = apply();
            assert_eq!(blocked["error"]["code"], "UPDATE_RESUME_ORIGINAL_ARTIFACT_AND_SELECTION", "{blocked}");
            assert_eq!(blocked["error"]["details"]["phase"], "STARTING");
            assert_eq!(read_update(), before_update);
            let expected = if shared { "SHARED_RUNTIME_UPDATE_RECONCILED" } else { "OWNED_RUNTIME_UPDATE_RECONCILED" };
            let reconciled = reconcile();
            assert_eq!(reconciled["state"], expected, "{reconciled}");
            assert_eq!(reconciled["previous_phase"], "STARTING");
            assert_eq!(reconciled["runtime_version"], current_version);
            assert_eq!(reconciled["runtime_restarted"], false);
            let settled = read_update();
            if let Some(baseline) = baseline.as_deref().filter(|_| !shared) {
                let inventory = fixture.cli_using(baseline, "status");
                assert_eq!(inventory["operation"]["phase"], "RECONCILED", "{inventory}");
                assert_eq!(inventory["runtime"]["loaded_version"], current_version);
            }
            let repeated = reconcile();
            assert_eq!(repeated["state"], expected, "{repeated}");
            assert_eq!(repeated["runtime_version"], current_version);
            assert_eq!(repeated["runtime_restarted"], false);
            assert!(repeated["previous_phase"].is_null());
            assert_eq!(read_update(), settled);
            assert_eq!(SecureStateStore::read_snapshot(&launch_path, 65536).unwrap(), launch_before);
            let after = observation(&original).await.unwrap();
            for field in ["engines", "receivers", "host_configurations"] {
                assert_eq!(after[field], before[field]);
            }

            let upgraded = apply();
            let expected = if shared { "SHARED_RUNTIME_UPDATE_COMPLETE" } else { "OWNED_UPDATE_COMPLETE" };
            assert_eq!(upgraded["state"], expected, "{upgraded}");
            let installed = observation(&original).await.unwrap();
            assert_eq!(installed["sdk_version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(installed["receivers"], before["receivers"]);
            assert_eq!(inventory_tests::names(&upgraded), ["replacement", "added"]);
        }
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires exact candidate/previous CLI artifacts and synthetic loopback IPC"]
    async fn owned_update_real_process_external_owner_keeps_running_and_updates_only_owned_entry() {
        let mut fixture = Fixture::new().await;
        let directory = fixture.root.path().join("registry");
        let project = fixture.root.path().join("project");
        crate::onboarding_files::directory(&project, false).unwrap();
        let mut connect = Connect::open(&directory).unwrap();
        let original = bootstrap::owned_runtime(&connect, "peer").unwrap();
        connect
            .install(
                "peer",
                &"W".repeat(43),
                Installation {
                    host: "agy".into(),
                    project: project.clone(),
                    executable: fixture.previous.clone(),
                },
            )
            .unwrap();
        connect.registry.local_runtime_admins.remove("peer");
        connect.save().unwrap();
        drop(connect);
        let result = fixture.cli("apply");
        assert_eq!(result["state"], "EXTERNAL_ACTION_REQUIRED", "{result}");
        assert_eq!(result["runtime_restarted"], false);
        assert!(
            fixture.child.try_wait().unwrap().is_none(),
            "external process must remain alive"
        );
        let configured: Value = serde_json::from_slice(
            &std::fs::read(project.join(".agents/mcp_config.json")).unwrap(),
        )
        .unwrap();
        let entries = configured["mcpServers"].as_object().unwrap();
        assert_eq!(
            entries.values().next().unwrap()["command"],
            json!(fixture.binary)
        );
        assert_eq!(
            result["continuation"]["integrations"][0]["loaded_version"],
            "UNKNOWN"
        );
        assert!(!directory.join("update-peer.state").exists());
        original.stop().await.unwrap();
    }
}
