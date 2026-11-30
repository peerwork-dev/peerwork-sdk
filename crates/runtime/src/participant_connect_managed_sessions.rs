//! Owner-local launch policy and durable operations for independent Peers.
use super::*;
use crate::participant_session_goal::{
    Checkpoint as GoalCheckpoint, Dependency, RecordMatch, Status as GoalStatus, Wait as GoalWait,
    WaitPhase,
};
use crate::{onboarding_project::Directory, onboarding_store::Store};

const POLICY: &str = "session-launch.json";
const STATE: &str = "managed-sessions.state";
const STATE_LIMIT: usize = 1024 * 1024;

fn problem(code: &str) -> ParticipantError {
    ParticipantError::local(code, "SESSION_LIFECYCLE")
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionRequest {
    Start {
        operation_id: String,
        peer: String,
    },
    Status {
        operation_id: String,
    },
    Stop {
        operation_id: String,
    },
    Wait {
        operation_id: String,
        wait_id: String,
        dependency: Dependency,
        #[serde(default)]
        after: u64,
    },
    Continue {
        operation_id: String,
        wait_id: String,
    },
    CancelWait {
        operation_id: String,
        wait_id: String,
    },
}

fn tool(policy: &Policy, controller: bool) -> Value {
    let id = json!({"type":"string","description":"Stable launch operation ID."});
    let text = json!({"type":"string"});
    let mut modes = vec![
        json!({"type":"object","additionalProperties":false,"required":["mode","operation_id"],"properties":{"mode":{"const":"status"},"operation_id":id}}),
        json!({"type":"object","additionalProperties":false,"required":["mode","operation_id","wait_id","dependency"],"properties":{
            "mode":{"const":"wait"},"operation_id":id,"wait_id":text,"after":{"type":"integer","minimum":0},
            "dependency":{"type":"object","additionalProperties":false,"required":["instance_id","protocol_digest","action_id","actor_id","record_id","revision"],
                "properties":{"instance_id":text,"protocol_digest":text,"action_id":text,"actor_id":text,"record_id":text,"revision":{"type":"integer","minimum":1},
                    "record_match":{"enum":["input","produced"],"description":"Use input for a known task revision the reviewer must reference. Use produced for an exact known decision record."},
                    "after_event":{"type":"integer","minimum":0,"description":"For input matching, use the Space sequence at which the referenced task revision was created."}}}}}),
        json!({"type":"object","additionalProperties":false,"required":["mode","operation_id","wait_id"],"properties":{"mode":{"enum":["continue","cancel_wait"]},"operation_id":id,"wait_id":text}}),
    ];
    if controller {
        modes.extend([
            json!({"type":"object","additionalProperties":false,"required":["mode","operation_id","peer"],"properties":{"mode":{"const":"start"},"operation_id":id,"peer":{"type":"string","description":"Owner-configured local Peer handle.","enum":policy.peers.keys().collect::<Vec<_>>()}}}),
            json!({"type":"object","additionalProperties":false,"required":["mode","operation_id"],"properties":{"mode":{"const":"stop"},"operation_id":id}}),
        ]);
    }
    json!({"name":"peerwork_session","description":"Inspect the original launch. For a managed native Goal, wait for an exact protocol decision, then continue after the authenticated result arrives. Authorized local coordinators can also launch or stop enrolled Peers.",
        "inputSchema":{"type":"object","additionalProperties":false,"required":["request"],"properties":{"request":{"oneOf":modes}}},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}})
}

impl SessionRequest {
    fn id(&self) -> &str {
        match self {
            Self::Start { operation_id, .. }
            | Self::Status { operation_id }
            | Self::Stop { operation_id }
            | Self::Wait { operation_id, .. }
            | Self::Continue { operation_id, .. }
            | Self::CancelWait { operation_id, .. } => operation_id,
        }
    }

    fn next_action(&self) -> Value {
        json!({"tool":"peerwork_session","arguments":{"request":self}})
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Harness {
    Codex,
    Opencode,
    Agy,
    Claude,
}

impl Harness {
    fn name(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Opencode => "opencode",
            Self::Agy => "agy",
            Self::Claude => "claude",
        }
    }

    fn target_id(self, adapter: &Value) -> Result<&str> {
        let (kind, field) = match self {
            Self::Codex => ("codex", "thread_id"),
            Self::Opencode => ("opencode", "session_id"),
            Self::Agy => ("agy-stdio", "conversation_id"),
            Self::Claude => ("claude-stdio", "session_id"),
        };
        adapter
            .get(field)
            .filter(|_| adapter["kind"] == kind)
            .and_then(Value::as_str)
            .ok_or_else(|| problem("SESSION_STATE_INVALID"))
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    harness: Harness,
    service_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    executable: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conversation_id: Option<String>,
}

impl Slot {
    fn valid(&self) -> bool {
        match self.harness {
            Harness::Codex => {
                self.service_file.is_none()
                    && self.executable.is_none()
                    && self.conversation_id.is_none()
            }
            Harness::Opencode => {
                self.service_file
                    .as_ref()
                    .is_some_and(|file| file.is_absolute())
                    && self.executable.is_none()
                    && self.conversation_id.is_none()
            }
            Harness::Agy => {
                self.service_file.is_none()
                    && self
                        .executable
                        .as_ref()
                        .is_some_and(|file| file.is_absolute())
                    && self.conversation_id.as_ref().is_some_and(|id| {
                        !id.is_empty()
                            && id.len() <= 256
                            && id.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
                            })
                    })
            }
            Harness::Claude => {
                self.service_file.is_none()
                    && self
                        .executable
                        .as_ref()
                        .is_some_and(|file| file.is_absolute())
                    && crate::communication_host::claude_stdio::destination(
                        &json!({"session_id":self.conversation_id}),
                    )
                    .is_ok()
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    format: String,
    controller: String,
    workspace_id: String,
    peers: BTreeMap<String, Slot>,
}

impl Policy {
    fn read(directory: &Directory) -> Result<Option<Self>> {
        let Some(wire) = directory.read(POLICY, 16 * 1024, true)? else {
            return Ok(None);
        };
        let policy: Self = decode(&wire)?;
        if policy.format != "peerwork.session-launch.v1"
            || !identifier(&policy.controller)
            || !token(&policy.workspace_id)
            || policy.peers.is_empty()
            || policy.peers.len() > 7
            || policy.peers.iter().any(|(peer, slot)| {
                !identifier(peer) || peer == &policy.controller || !slot.valid()
            })
        {
            return Err(problem("SESSION_LAUNCH_POLICY_INVALID"));
        }
        Ok(Some(policy))
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    peer: String,
    workspace: String,
    actor: String,
    origin: String,
    slot: Slot,
    project: Value,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Job {
    selection: Selection,
    source: WatchOptions,
    ownership: String,
    predecessor: Option<Value>,
    adapter: Option<Value>,
    probe_after: Option<u64>,
    stopping: bool,
    stopped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    goal_wait: Option<GoalWait>,
}

type Jobs = BTreeMap<String, Job>;

fn decode<T: serde::de::DeserializeOwned>(wire: &[u8]) -> Result<T> {
    peerwork_core::strict_json::parse_strict_json(wire)
        .ok()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or_else(|| problem("SESSION_CONFIGURATION_INVALID"))
}

fn jobs(store: &Store) -> Result<Jobs> {
    let Some(wire) = store.read_exact()? else {
        return Ok(Jobs::new());
    };
    if wire.len() > STATE_LIMIT {
        return Err(problem("SESSION_STATE_INVALID"));
    }
    decode(&wire)
}

fn save(store: &Store, jobs: &Jobs) -> Result<()> {
    let wire = serde_json::to_vec(jobs).map_err(|_| problem("SESSION_STATE_INVALID"))?;
    if wire.len() > STATE_LIMIT {
        return Err(problem("SESSION_HISTORY_LIMIT"));
    }
    store.write_exact(&wire)
}

fn outcome(id: &str, job: &Job, state: &str, code: &str) -> Value {
    let mut value = json!({"operation_id":id,"state":state,"code":code,"peer":job.selection.peer,
        "workspace_id":job.selection.workspace,"harness":job.selection.slot.harness,
        "session":job.adapter.as_ref().map(crate::communication_host::target_summary),
        "automatic_receiving":if state=="READY"{"VERIFIED"}else{"NOT_ATTESTED"},
        "model_response":"NOT_ATTESTED"});
    if let Some(wait) = &job.goal_wait {
        value["goal_wait"] = wait.view();
    }
    if state == "STOPPED" {
        value["stop_effect"] = json!(match job.selection.slot.harness {
            Harness::Codex => "DEDICATED_CODEX_HOST_EXITED",
            Harness::Opencode => "OPENCODE_RECEIVING_ROUTE_RETIRED",
            Harness::Agy => "AGY_RECEIVING_ROUTE_RETIRED",
            Harness::Claude => "CLAUDE_RECEIVING_ROUTE_RETIRED",
        });
    }
    value
}

fn launch_pending(id: &str, job: &Job, code: &str) -> Value {
    let mut value = outcome(id, job, "STARTING", code);
    value["next_action"] = SessionRequest::Start {
        operation_id: id.into(),
        peer: job.selection.peer.clone(),
    }
    .next_action();
    value
}

fn stop_pending(id: &str, job: &Job, code: &str) -> Value {
    let mut value = outcome(id, job, "STOPPING", code);
    value["next_action"] = SessionRequest::Stop {
        operation_id: id.into(),
    }
    .next_action();
    value
}

fn on_original_source(job: &Job, watch: &WatchOptions) -> bool {
    let mut original = job.source.clone();
    original
        .host_destination
        .clone_from(&watch.host_destination);
    original == *watch
}

impl Connect {
    pub(crate) fn managed_session_tool(
        &self,
        caller: Option<&str>,
        workspace: Option<&str>,
    ) -> Option<Value> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        let policy = Policy::read(&self.private_directory).ok().flatten()?;
        let controller = self.authorized_controller(&policy, caller, workspace).is_ok();
        let own = workspace == Some(policy.workspace_id.as_str())
            && caller.is_some_and(|peer| policy.peers.contains_key(peer))
            && self.profile_for_scope(caller, workspace).ok().flatten().is_some();
        (controller || own).then(|| tool(&policy, controller))
    }

    fn authorized_controller(
        &self,
        policy: &Policy,
        caller: Option<&str>,
        workspace: Option<&str>,
    ) -> Result<()> {
        if caller != Some(policy.controller.as_str())
            || workspace != Some(policy.workspace_id.as_str())
        {
            return Err(problem("SESSION_CONTROLLER_NOT_AUTHORIZED"));
        }
        if self.profile_for_scope(caller, workspace)?.is_none() {
            return Err(problem("SESSION_CONTROLLER_SETUP_REQUIRED"));
        }
        Ok(())
    }

    fn managed_setup(&self, peer: &str, space: &str) -> Result<&Setup> {
        self.registry
            .active_by_scope
            .get(&format!("{peer}:{space}"))
            .and_then(|id| self.registry.setups.get(id))
            .filter(|setup| {
                setup.channel_receive
                    && setup
                        .profile
                        .as_ref()
                        .is_some_and(|p| p.receive_endpoint_path.is_some())
            })
            .ok_or_else(|| problem("SESSION_PEER_INBOX_REQUIRED"))
    }

    fn host_of(&self, setup: &Setup) -> Option<&Value> {
        setup
            .effective_host
            .as_ref()
            .and_then(|name| self.registry.hosts.get(name))
            .map(|host| &host.adapter)
    }
}

#[cfg(target_os = "linux")]
impl Connect {
    async fn managed_receiver(
        &self,
        selection: &Selection,
    ) -> Result<(RuntimeClient, Option<WatchOptions>)> {
        let profile = self
            .managed_setup(&selection.peer, &selection.workspace)?
            .profile
            .as_ref()
            .unwrap();
        if profile.expected_actor != selection.actor || profile.expected_origin != selection.origin
        {
            return Err(problem("SESSION_PEER_BINDING_CHANGED"));
        }
        let client = RuntimeClient::connect(
            profile.receive_endpoint_path.as_ref().unwrap().clone(),
            &selection.origin,
            &selection.actor,
        )
        .await?;
        let mut bindings: Vec<WatchOptions> =
            serde_json::from_value(client.call(json!({"method":"bindings"})).await?)
                .map_err(|_| problem("SESSION_PEER_BINDINGS_INVALID"))?;
        bindings.retain(|watch| {
            watch.workspace_id == selection.workspace
                && profile.scopes.values().any(|scope| {
                    scope.mailbox_id == watch.mailbox_id
                        && scope.membership_id == watch.membership_id
                })
        });
        if bindings.len() > 1 {
            return Err(problem("SESSION_PEER_SCOPE_REQUIRED"));
        }
        Ok((client, bindings.pop()))
    }

    async fn managed_delivery(&self, job: &Job, mode: &str) -> Result<Value> {
        let (receiver, watch) = self.managed_receiver(&job.selection).await?;
        let watch = watch.ok_or_else(|| problem("SESSION_PEER_SCOPE_REQUIRED"))?;
        let setup = self.managed_setup(&job.selection.peer, &job.selection.workspace)?;
        if !on_original_source(job, &watch)
            || watch.host_destination.is_none()
            || self.host_of(setup) != job.adapter.as_ref()
        {
            return Err(problem("SESSION_RECEIVING_TARGET_CHANGED"));
        }
        if mode != "status"
            && self
                .completed_host_binding(
                    &setup.desired,
                    setup,
                    &serde_json::to_value(&watch)
                        .map_err(|_| problem("SESSION_PEER_BINDINGS_INVALID"))?,
                )
                .await?
                .is_none()
        {
            return Err(problem("SESSION_RECEIVING_TARGET_CHANGED"));
        }
        receiver
            .call(json!({"method":"delivery","mode":mode,"options":watch}))
            .await
    }

    async fn managed_status(&self, id: &str, job: &Job) -> Result<Value> {
        if job.stopped {
            return Ok(outcome(id, job, "STOPPED", "SESSION_STOPPED"));
        }
        if job.stopping {
            return Ok(stop_pending(id, job, "REPEAT_MANAGED_SESSION_STOP"));
        }
        let Some(after) = job.probe_after else {
            return Ok(launch_pending(id, job, "REPEAT_MANAGED_SESSION_START"));
        };
        let delivery = match self.managed_delivery(job, "status").await {
            Ok(value) => value,
            Err(error) => return Ok(outcome(id, job, "RECOVERING", &error.code)),
        };
        let expected = job
            .adapter
            .as_ref()
            .map(crate::communication_host::target_summary);
        let ready = delivery["observations"].as_array().is_some_and(|observed| {
            observed.len() == 1 && {
                let value = &observed[0];
                expected.as_ref() == value.get("target")
                    && value["current_delivery"]["state"] == "READY"
                    && value["receiver"]["receiver_link_verified"] == true
                    && value["notification"]["automatic_receiving"] == "VERIFIED"
                    && value["notification"]["last_verified_at"]
                        .as_u64()
                        .is_some_and(|at| at >= after)
            }
        });
        if !ready
            && job.selection.slot.harness == Harness::Codex
            && !crate::participant_session_codex::running(&self.session_directory(id))
                .map_err(problem)?
        {
            return Ok(launch_pending(
                id,
                job,
                "CODEX_MANAGED_HOST_RESTART_REQUIRED",
            ));
        }
        let mut result = outcome(
            id,
            job,
            if ready { "READY" } else { "STARTING" },
            if ready {
                "SESSION_RECEIVING_VERIFIED"
            } else {
                "SESSION_RECEIVING_UNVERIFIED"
            },
        );
        if !ready {
            result["next_action"] = SessionRequest::Status {
                operation_id: id.into(),
            }
            .next_action();
            result["retry_after_ms"] = json!(1000);
        }
        result["delivery"] = delivery["observations"]
            .as_array()
            .and_then(|rows| rows.first())
            .map(|value| value["current_delivery"].clone())
            .unwrap_or(Value::Null);
        Ok(result)
    }

    async fn start_managed(
        &mut self,
        policy: &Policy,
        store: &Store,
        records: &mut Jobs,
        id: &str,
        peer: &str,
    ) -> Result<Value> {
        let slot = policy
            .peers
            .get(peer)
            .filter(|_| identifier(peer))
            .ok_or_else(|| problem("SESSION_PEER_NOT_AUTHORIZED"))?
            .clone();
        let registration = self
            .registry
            .participants
            .get(peer)
            .ok_or_else(|| problem("SESSION_PEER_NOT_ENROLLED"))?;
        let controller = &self.registry.participants[&policy.controller];
        if registration.actor_id == controller.actor_id || registration.origin != controller.origin
        {
            return Err(problem("SESSION_INDEPENDENT_PEER_REQUIRED"));
        }
        let workspace = &policy.workspace_id;
        let (project, name, entry) =
            install::session_installation(self, peer, workspace, slot.harness.name())?;
        let project_identity = Directory::open(&project)?.identity()?;
        let selection = Selection {
            peer: peer.into(),
            workspace: workspace.clone(),
            actor: registration.actor_id.clone(),
            origin: registration.origin.clone(),
            slot,
            project: project_identity,
        };
        let mut job = match records.get(id) {
            Some(job) if job.selection == selection => job.clone(),
            Some(_) => return Err(problem("SESSION_OPERATION_ID_CONFLICT")),
            None => {
                if records.len() >= 1024 {
                    return Err(problem("SESSION_HISTORY_LIMIT"));
                }
                if let Some((original_id, original)) = records.iter().find(|(_, job)| {
                    !job.stopped
                        && job.selection.actor == selection.actor
                        && job.selection.workspace == *workspace
                }) {
                    let mut error = problem("SESSION_PEER_ALREADY_MANAGED");
                    if policy.peers.contains_key(&original.selection.peer) {
                        error.details = Some(json!({"original_launch_id":original_id,
                            "next_action":SessionRequest::Status { operation_id: original_id.clone() }.next_action()}));
                    }
                    return Err(error);
                }
                let (_, watch) = self.managed_receiver(&selection).await?;
                let watch = watch.ok_or_else(|| problem("SESSION_PEER_SCOPE_REQUIRED"))?;
                let previous = self.host_of(self.managed_setup(peer, workspace)?).cloned();
                if watch.host_destination.is_some() || previous.is_some() {
                    let owned_stopped = previous.as_ref().is_some_and(|adapter| {
                        records.values().any(|job| {
                            job.stopped
                                && job.selection == selection
                                && job.adapter.as_ref() == Some(adapter)
                        })
                    });
                    if !owned_stopped {
                        let mut error = problem("SESSION_PEER_HAS_EXISTING_RECEIVER");
                        error.recovery = "CHECK_EXISTING_PEER_RECEIVING".into();
                        error.details = Some(json!({"next_action":{"tool":"peerwork_reachability",
                            "arguments":{"workspace":workspace,"actor":selection.actor}}}));
                        return Err(error);
                    }
                }
                let job = Job {
                    selection,
                    source: watch,
                    ownership: crate::communication_host::random_token().map_err(problem)?,
                    predecessor: previous,
                    adapter: None,
                    probe_after: None,
                    stopping: false,
                    stopped: false,
                    goal_wait: None,
                };
                records.insert(id.into(), job.clone());
                save(store, records)?;
                job
            }
        };
        if job.stopping {
            return self.managed_status(id, &job).await;
        }
        if job.probe_after.is_some()
            && (job.selection.slot.harness != Harness::Codex
                || crate::participant_session_codex::running(&self.session_directory(id))
                    .map_err(problem)?)
        {
            return self.managed_status(id, &job).await;
        }
        let key = format!("{peer}:{workspace}");
        let (_, original_watch) = self.managed_receiver(&job.selection).await?;
        if original_watch
            .as_ref()
            .is_some_and(|watch| !on_original_source(&job, watch))
        {
            return Err(problem("SESSION_PEER_BINDING_CHANGED"));
        }
        let exact_attachment = job
            .adapter
            .as_ref()
            .is_some_and(|adapter| self.codex_attachment_targets(&key, adapter));
        let attachment_pending = self.codex_attachment_pending(peer, workspace);
        let phase_host = self.host_of(self.managed_setup(peer, workspace)?);
        if phase_host != job.predecessor.as_ref() && phase_host != job.adapter.as_ref()
            || attachment_pending && !exact_attachment
        {
            return Err(problem("SESSION_RECEIVING_TARGET_CHANGED"));
        }
        // Resident rebind temporarily disables the watch. Only its exact
        // persisted attachment may continue through that intermediate state.
        if original_watch.is_none() && !(attachment_pending && exact_attachment) {
            return Err(problem("SESSION_PEER_SCOPE_REQUIRED"));
        }
        let admin = self.runtime_admin(peer, None).await?;
        let status = crate::communication_runtime::call(&admin, json!({"method":"status"})).await?;
        let features = status["value"]["optional_features"].as_array();
        let required = match job.selection.slot.harness {
            Harness::Agy => "agy-acp-resident-rebind-v1",
            Harness::Claude => "claude-managed-resident-rebind-v1",
            _ => "resident-scope-rebind-v1",
        };
        if !features.is_some_and(|features| features.iter().any(|feature| feature == required)) {
            return Err(problem("SESSION_RESIDENT_RUNTIME_REQUIRED"));
        }
        let directory = self.session_directory(id);
        let adapter = match job.selection.slot.harness {
            Harness::Codex => {
                if job.adapter.is_some()
                    && !crate::participant_session_codex::running(&directory).map_err(problem)?
                {
                    job.probe_after = None;
                    records.insert(id.into(), job.clone());
                    save(store, records)?;
                }
                crate::participant_session_codex::launch(
                    &directory,
                    &project,
                    &name,
                    &entry,
                    job.adapter.as_ref(),
                )
                .await
            }
            Harness::Opencode => {
                use crate::participant_session_opencode as host;
                let file = job.selection.slot.service_file.as_ref().unwrap();
                match host::verify_setup(file.clone(), project.clone(), name, entry).await {
                    Ok(()) => (),
                    Err("OPENCODE_MANAGED_MCP_NOT_READY") => {
                        return Ok(launch_pending(id, &job, "OPENCODE_MANAGED_MCP_NOT_READY"));
                    }
                    Err(code) => return Err(problem(code)),
                }
                let session = match &job.adapter {
                    Some(adapter) => {
                        let session = job.selection.slot.harness.target_id(adapter)?;
                        host::validate(
                            file.clone(),
                            project.clone(),
                            job.ownership.clone(),
                            session.into(),
                        )
                        .await
                        .map_err(problem)?;
                        session.to_owned()
                    }
                    None => {
                        host::launch(file.clone(), project.clone(), job.ownership.clone(), true)
                            .await
                            .map_err(problem)?
                    }
                };
                Ok(host::adapter(file, &project, &session))
            }
            Harness::Agy => Ok(json!({
                "kind": "agy-stdio", "managed": true, "stdio_protocol": "acp",
                "executable": job.selection.slot.executable,
                "working_directory": project,
                "conversation_id": job.selection.slot.conversation_id,
                "mcp_server": name,
                "acp_client": {"registry": self.directory, "participant": peer, "workspace": workspace},
            })),
            Harness::Claude => Ok(json!({
                "kind": "claude-stdio", "executable": job.selection.slot.executable,
                "working_directory": project, "session_id": job.selection.slot.conversation_id,
                "mcp_server": name, "local_client": {
                    "registry": self.directory, "participant": peer, "workspace": workspace,
                },
            })),
        }
        .map_err(problem)?;
        if job.adapter.as_ref().is_some_and(|saved| saved != &adapter) {
            return Err(problem("SESSION_LAUNCH_TARGET_CHANGED"));
        }
        if job.adapter.is_none() {
            job.adapter = Some(adapter.clone());
            records.insert(id.into(), job.clone());
            save(store, records)?;
        }
        let setup = self.managed_setup(peer, workspace)?;
        let attached = match original_watch.filter(|watch| watch.host_destination.is_some()) {
            Some(watch) if self.host_of(setup) == Some(&adapter) => self
                .completed_host_binding(
                    &setup.desired,
                    setup,
                    &serde_json::to_value(watch)
                        .map_err(|_| problem("SESSION_PEER_BINDINGS_INVALID"))?,
                )
                .await?
                .is_some(),
            _ => false,
        };
        if !attached {
            let setup = self.managed_setup(peer, workspace)?;
            let desired = if self.codex_attachment_targets(&key, &adapter) {
                self.codex_original_invocation(peer, workspace)
                    .ok_or_else(|| problem("SESSION_STATE_INVALID"))?
            } else {
                setup.desired.clone()
            };
            let target = job.selection.slot.harness.target_id(&adapter)?;
            let attached = self
                .attach_selected_host(
                    desired,
                    adapter.clone(),
                    target,
                    Some(RuntimeSelection {
                        admin_endpoint: admin,
                        config_path: None,
                    }),
                )
                .await?;
            let (_, watched) = self.managed_receiver(&job.selection).await?;
            if watched
                .as_ref()
                .is_some_and(|watch| !on_original_source(&job, watch))
            {
                return Err(problem("SESSION_PEER_BINDING_CHANGED"));
            }
            if self.host_of(self.managed_setup(peer, workspace)?) != Some(&adapter)
                || watched.is_none_or(|watch| watch.host_destination.is_none())
            {
                let mut result = launch_pending(id, &job, "SESSION_ATTACHMENT_PENDING");
                result["blocker"] = attached["blocker"].clone();
                return Ok(result);
            }
        }
        if job.probe_after.is_none() {
            let requested_at = stamp();
            self.managed_delivery(&job, "resume").await?;
            job.probe_after = Some(requested_at);
            records.insert(id.into(), job.clone());
            save(store, records)?;
        }
        self.managed_status(id, &job).await
    }

    async fn stop_managed(
        &self,
        store: &Store,
        records: &mut Jobs,
        id: &str,
        mut job: Job,
    ) -> Result<Value> {
        if job.stopped {
            return Ok(outcome(id, &job, "STOPPED", "SESSION_STOPPED"));
        }
        let directory = self.session_directory(id);
        if job.adapter.is_none() {
            // Resume the original start to reconcile any partial host creation
            // before attempting a stop. No unproven host is interrupted.
            return Ok(launch_pending(
                id,
                &job,
                "RECONCILE_SESSION_TARGET_BEFORE_STOP",
            ));
        }
        if !job.stopping {
            job.stopping = true;
            records.insert(id.into(), job.clone());
            save(store, records)?;
        }
        let adapter = job.adapter.as_ref().unwrap();
        let current =
            self.host_of(self.managed_setup(&job.selection.peer, &job.selection.workspace)?);
        if current == Some(adapter) {
            let pause = self.managed_delivery(&job, "pause").await?;
            if pause["state"] != "PAUSED"
                || pause["destinations"].as_array().is_none_or(|rows| {
                    rows.len() != 1 || rows[0]["already_inflight"].as_u64() != Some(0)
                })
            {
                return Ok(stop_pending(id, &job, "SESSION_DELIVERY_PAUSE_PENDING"));
            }
        } else if current != job.predecessor.as_ref() {
            return Err(problem("SESSION_RECEIVING_TARGET_CHANGED"));
        }
        let stopped = match job.selection.slot.harness {
            Harness::Codex => crate::participant_session_codex::stop(&directory, Some(adapter))
                .await
                .map_err(problem)?,
            Harness::Opencode => {
                use crate::participant_session_opencode as host;
                let file = job.selection.slot.service_file.as_ref().unwrap();
                let project = PathBuf::from(
                    adapter["directory"]
                        .as_str()
                        .ok_or_else(|| problem("SESSION_STATE_INVALID"))?,
                );
                let id = job.selection.slot.harness.target_id(adapter)?;
                // An idle read cannot fence input from other clients of the
                // shared OpenCode service. Retire only Peerwork's route.
                host::idle(file.clone(), project, job.ownership.clone(), id.into())
                    .await
                    .map_err(problem)?
            }
            Harness::Agy | Harness::Claude => {
                let observations = self.managed_delivery(&job, "status").await?;
                observations["observations"].as_array().is_some_and(|rows| {
                    rows.len() == 1 && rows[0]["transport_health"]["execution_state"] == "IDLE"
                })
            }
        };
        if stopped {
            job.stopped = true;
            records.insert(id.into(), job.clone());
            save(store, records)?;
        }
        if stopped {
            Ok(outcome(id, &job, "STOPPED", "SESSION_STOPPED"))
        } else {
            Ok(stop_pending(id, &job, "SESSION_WAITING_FOR_IDLE_OR_EXIT"))
        }
    }

    fn session_directory(&self, id: &str) -> PathBuf {
        self.directory
            .join(format!("s-{}", &sha256_hex(id.as_bytes())[..20]))
    }

    async fn native_goal(
        &self,
        id: &str,
        job: &Job,
        change: Option<(GoalCheckpoint, GoalStatus)>,
    ) -> Result<GoalCheckpoint> {
        let adapter = job
            .adapter
            .as_ref()
            .ok_or_else(|| problem("SESSION_WAITING_FOR_HOST"))?;
        let setup = self.managed_setup(&job.selection.peer, &job.selection.workspace)?;
        if self.host_of(setup) != Some(adapter) || job.stopped || job.stopping {
            return Err(problem("SESSION_RECEIVING_TARGET_CHANGED"));
        }
        match job.selection.slot.harness {
            Harness::Codex => {
                crate::participant_session_codex::goal(&self.session_directory(id), adapter, change)
                    .await
            }
            Harness::Opencode => {
                crate::participant_session_opencode::goal(
                    job.selection
                        .slot
                        .service_file
                        .clone()
                        .ok_or_else(|| problem("SESSION_STATE_INVALID"))?,
                    PathBuf::from(
                        adapter["directory"]
                            .as_str()
                            .ok_or_else(|| problem("SESSION_STATE_INVALID"))?,
                    ),
                    job.ownership.clone(),
                    job.selection.slot.harness.target_id(adapter)?.into(),
                    change,
                )
                .await
            }
            Harness::Agy | Harness::Claude => Err("SESSION_NATIVE_GOAL_CONTROL_UNAVAILABLE"),
        }
        .map_err(problem)
    }

    async fn decision_read(
        &self,
        job: &Job,
        dependency: &Dependency,
        action: &str,
        body: Value,
    ) -> Result<Value> {
        let profile = self
            .managed_setup(&job.selection.peer, &job.selection.workspace)?
            .profile
            .as_ref()
            .ok_or_else(|| problem("SESSION_STATE_INVALID"))?;
        let client = RuntimeClient::connect(
            profile.endpoint_path.clone(),
            &job.selection.origin,
            &job.selection.actor,
        )
        .await?;
        let request = crate::participant::Invoke::new(
            "session-goal-decision-read",
            action,
            crate::participant::Scope {
                workspace_id: Some(job.selection.workspace.clone()),
                instance_id: Some(dependency.instance_id.clone()),
                protocol_digest: Some(dependency.protocol_digest.clone()),
            },
            body,
        );
        client
            .call(json!({"method":"request","request":request}))
            .await
    }

    async fn signed_decision_record(
        &self,
        job: &Job,
        dependency: &Dependency,
    ) -> Result<Option<String>> {
        let result = match self
            .decision_read(
                job,
                dependency,
                "structure.record.get",
                json!({"record_id":dependency.record_id,"revision":dependency.revision}),
            )
            .await
        {
            Ok(value) => value,
            Err(error) if error.code == "NOT_FOUND" => return Ok(None),
            Err(error) => return Err(error),
        };
        if matches!(result["state"].as_str(), Some("ACCEPTED" | "COMPLETED")) {
            return Ok(
                dependency.record_command(&job.selection.workspace, &result["result"]["structure"])
            );
        }
        let missing = [
            "/code",
            "/error/code",
            "/outcome/code",
            "/result/error/code",
            "/outcome/result/structure/error/code",
        ]
        .iter()
        .any(|field| {
            result
                .pointer(field)
                .is_some_and(|value| value == "NOT_FOUND")
        });
        if result["http_status"] == 404 || result["outcome"]["http_status"] == 404 || missing {
            return Ok(None);
        }
        Err(problem("SESSION_DECISION_RECORD_CHECK_UNAVAILABLE"))
    }

    async fn replay_decisions(
        &self,
        job: &Job,
        wait: &mut GoalWait,
        checkpoint: u64,
    ) -> Result<(Option<String>, bool)> {
        if wait
            .reviewed_through
            .is_some_and(|after| after >= checkpoint)
        {
            return Ok((None, true));
        }
        let result = self.decision_read(job, &wait.dependency, "structure.events.read",
            json!({"limit":16,"after_sequence":wait.replay_after.max(wait.dependency.after_event)})).await?;
        if result["state"] != "ACCEPTED" {
            return Err(problem("SESSION_DECISION_REPLAY_UNAVAILABLE"));
        }
        let page = &result["result"]["structure"];
        let events = page["events"]
            .as_array()
            .ok_or_else(|| problem("SESSION_DECISION_REPLAY_INVALID"))?;
        if let Some(command) = events.iter().find_map(|event| {
            wait.dependency
                .replay_command(&job.selection.workspace, event, &page["sources"])
        }) {
            return Ok((Some(command), true));
        }
        wait.replay_after = page["checkpoint"]
            .as_u64()
            .filter(|next| *next >= wait.replay_after)
            .ok_or_else(|| problem("SESSION_DECISION_REPLAY_INVALID"))?;
        let caught_up = page["next_cursor"].is_null();
        if caught_up {
            wait.reviewed_through = Some(checkpoint);
        }
        Ok((None, caught_up))
    }

    async fn decision_event(
        &self,
        job: &Job,
        wait: &mut GoalWait,
        first: bool,
    ) -> Result<(Option<String>, bool)> {
        let (receiver, watch) = self.managed_receiver(&job.selection).await?;
        let watch = watch
            .filter(|watch| on_original_source(job, watch) && watch.host_destination.is_some())
            .ok_or_else(|| problem("SESSION_RECEIVING_TARGET_CHANGED"))?;
        if wait.dependency.record_match == RecordMatch::Input {
            // Mailbox progress is a nudge. Replay only the selected instance
            // so an application's earlier consumption cannot hide evidence.
            let metadata = receiver
                .call(json!({"method":"inbox_metadata","options":watch}))
                .await?;
            let checkpoint = metadata["checkpoint"]
                .as_u64()
                .ok_or_else(|| problem("SESSION_DECISION_INBOX_INVALID"))?;
            return self.replay_decisions(job, wait, checkpoint).await;
        }
        // A bounded local inbox read. No arbitrary event body or assertion is
        // accepted from the caller. Retain forward progress across calls.
        let previous_after = wait.after;
        for _ in 0..4 {
            let page = receiver
                .call(json!({"method":"inbox","options":watch,"after":wait.after,"limit":32}))
                .await?;
            let items = page["items"]
                .as_array()
                .ok_or_else(|| problem("SESSION_DECISION_INBOX_INVALID"))?;
            for item in items {
                let event = &item["envelope"]["event"];
                if item["envelope"]["kind"] == "BUSINESS"
                    && wait
                        .dependency
                        .matches_event(&job.selection.workspace, event)
                    && event["record_refs"].as_array().is_some_and(|refs| {
                        refs.iter()
                            .any(|reference| wait.dependency.matches_ref(reference))
                    })
                {
                    return Ok((
                        event["source"]["command_id"].as_str().map(str::to_owned),
                        true,
                    ));
                }
            }
            if let Some(after) = page["next_after"].as_u64() {
                if after <= wait.after {
                    return Err(problem("SESSION_DECISION_INBOX_INVALID"));
                }
                wait.after = after;
            } else {
                if let Some(after) = page["checkpoint"].as_u64() {
                    wait.after = wait.after.max(after);
                }
                // The event may already have been consumed, or the result may
                // have preceded registration. Resolve only this exact record.
                if first || wait.after > previous_after {
                    let command = self.signed_decision_record(job, &wait.dependency).await?;
                    return Ok((command, true));
                }
                return Ok((None, true));
            }
        }
        Ok((None, false))
    }

    async fn goal_wait(
        &mut self,
        store: &Store,
        records: &mut Jobs,
        id: &str,
        mut job: Job,
        wait_id: &str,
        dependency: Dependency,
        after: u64,
    ) -> Result<Value> {
        dependency.validate().map_err(problem)?;
        if !identifier(wait_id) || after > 9_007_199_254_740_991 {
            return Err(problem("SESSION_GOAL_WAIT_INVALID"));
        }
        let mut wait = match job.goal_wait.take() {
            Some(wait) if wait.id == wait_id => {
                if wait.dependency != dependency || wait.start_after != after {
                    return Err(problem("SESSION_GOAL_WAIT_ID_CONFLICT"));
                }
                wait
            }
            Some(wait) if !wait.terminal() => {
                return Err(problem("SESSION_GOAL_ALREADY_WAITING"));
            }
            _ => {
                let selected = self.native_goal(id, &job, None).await?;
                let wait = GoalWait {
                    id: wait_id.into(),
                    dependency,
                    start_after: after,
                    after,
                    reviewed_through: None,
                    replay_after: 0,
                    phase: WaitPhase::Checking { selected },
                };
                persist_wait(store, records, id, &mut job, &wait)?;
                wait
            }
        };
        if matches!(wait.phase, WaitPhase::Checking { .. }) {
            let admin = self.runtime_admin(&job.selection.peer, None).await?;
            let runtime = admin
                .parent()
                .ok_or_else(|| problem("SESSION_STATE_INVALID"))?;
            crate::communication_runtime::goal_reactor::register(
                runtime,
                crate::communication_runtime::goal_reactor::Schedule {
                    registry: self.directory.clone(),
                    caller: job.selection.peer.clone(),
                    workspace: job.selection.workspace.clone(),
                    actor: job.selection.actor.clone(),
                    origin: job.selection.origin.clone(),
                    launch_id: id.into(),
                    wait_id: wait.id.clone(),
                },
            )?;
            self.advance_goal_wait(store, records, id, &mut job, &mut wait)
                .await?;
        }
        persist_wait(store, records, id, &mut job, &wait)?;
        Ok(outcome(
            id,
            &job,
            "GOAL_WAIT_REGISTERED",
            "CHECK_GOAL_WAIT_STATUS",
        ))
    }

    async fn advance_goal_wait(
        &self,
        store: &Store,
        records: &mut Jobs,
        id: &str,
        job: &mut Job,
        wait: &mut GoalWait,
    ) -> Result<()> {
        let WaitPhase::Checking { selected } = wait.phase.clone() else {
            return Ok(());
        };
        let (event, caught_up) = self.decision_event(job, wait, true).await?;
        if selected.status != GoalStatus::Active {
            if let Some(event) = event {
                wait.phase = WaitPhase::Ready { paused: selected, event };
            } else if caught_up {
                wait.phase = WaitPhase::Waiting { paused: selected };
            }
        } else if let Some(event) = event {
            wait.phase = WaitPhase::ReadyBeforePause { event };
        } else if caught_up {
            let current = self.native_goal(id, job, None).await?;
            if crate::participant_session_goal::transition(&current, &selected, GoalStatus::Paused).is_err() {
                wait.phase = WaitPhase::Blocked {
                    code: "SESSION_GOAL_CHANGED".into(),
                };
                return Ok(());
            }
            wait.phase = WaitPhase::Pausing { active: current.clone() };
            persist_wait(store, records, id, job, wait)?;
            match self
                .native_goal(id, job, Some((current, GoalStatus::Paused)))
                .await
            {
                Ok(paused) => wait.phase = WaitPhase::Waiting { paused },
                Err(error) if error.code == "SESSION_GOAL_CHANGED" => {
                    wait.phase = WaitPhase::Blocked { code: error.code }
                }
                Err(error) => return Err(uncertain_goal(error, id, &wait.id)),
            }
        }
        Ok(())
    }

    async fn goal_continue(
        &self,
        store: &Store,
        records: &mut Jobs,
        id: &str,
        mut job: Job,
        wait_id: &str,
    ) -> Result<Value> {
        let mut wait = job
            .goal_wait
            .take()
            .filter(|w| w.id == wait_id)
            .ok_or_else(|| problem("SESSION_GOAL_WAIT_NOT_FOUND"))?;
        if matches!(wait.phase, WaitPhase::Checking { .. }) {
            self.advance_goal_wait(store, records, id, &mut job, &mut wait)
                .await?;
            persist_wait(store, records, id, &mut job, &wait)?;
            return Ok(outcome(
                id,
                &job,
                "GOAL_CONTINUATION_CHECKED",
                "CHECK_GOAL_WAIT_STATUS",
            ));
        }
        if let WaitPhase::Waiting { paused } = wait.phase.clone() {
            if let (Some(event), _) = self.decision_event(&job, &mut wait, false).await? {
                wait.phase = WaitPhase::Ready { paused, event };
                persist_wait(store, records, id, &mut job, &wait)?;
            }
        }
        match wait.phase.clone() {
            WaitPhase::Ready { paused, event } => {
                // Check availability and the exact pause before reserving an
                // ambiguous native write. An offline host stays RELEASED.
                let current = self.native_goal(id, &job, None).await?;
                if current != paused {
                    wait.phase = WaitPhase::Blocked {
                        code: "SESSION_GOAL_CHANGED".into(),
                    };
                    persist_wait(store, records, id, &mut job, &wait)?;
                    return Ok(outcome(
                        id,
                        &job,
                        "GOAL_CONTINUATION_CHECKED",
                        "CHECK_GOAL_WAIT_STATUS",
                    ));
                }
                wait.phase = WaitPhase::Resuming {
                    paused: paused.clone(),
                    event: event.clone(),
                };
                persist_wait(store, records, id, &mut job, &wait)?;
                match self
                    .native_goal(id, &job, Some((paused.clone(), GoalStatus::Active)))
                    .await
                {
                    Ok(_) => wait.phase = WaitPhase::HostAccepted { event },
                    Err(error) if error.code == "SESSION_GOAL_WAITING_FOR_IDLE" => {
                        wait.phase = WaitPhase::Ready { paused, event }
                    }
                    Err(error)
                        if matches!(
                            error.code.as_str(),
                            "SESSION_GOAL_CHANGED"
                                | "SESSION_GOAL_NOT_FOUND"
                                | "SESSION_GOAL_STATUS_UNSUPPORTED"
                        ) =>
                    {
                        wait.phase = WaitPhase::Blocked { code: error.code }
                    }
                    Err(error) => return Err(uncertain_goal(error, id, wait_id)),
                }
            }
            WaitPhase::Resuming { paused, event } => {
                let current = self.native_goal(id, &job, None).await
                    .map_err(|error| uncertain_goal(error, id, wait_id))?;
                // The previous call may have reached the host. Read back and
                // never blindly replay it after a crash or a lost receipt.
                if current.status != GoalStatus::Active || !paused.same_goal(&current) {
                    return Err(uncertain_goal(problem("SESSION_GOAL_RESUME_UNCONFIRMED"), id, wait_id));
                }
                wait.phase = WaitPhase::HostAccepted { event };
            }
            WaitPhase::Pausing { .. } => {
                return Err(uncertain_goal(problem("SESSION_GOAL_PAUSE_UNCONFIRMED"), id, wait_id));
            }
            WaitPhase::Checking { .. }
            | WaitPhase::HostAccepted { .. }
            | WaitPhase::ReadyBeforePause { .. }
            | WaitPhase::Blocked { .. }
            | WaitPhase::Cancelled
            | WaitPhase::Waiting { .. } => (),
        }
        persist_wait(store, records, id, &mut job, &wait)?;
        Ok(outcome(
            id,
            &job,
            "GOAL_CONTINUATION_CHECKED",
            "CHECK_GOAL_WAIT_STATUS",
        ))
    }

    pub(crate) async fn scheduled_goal(
        &mut self,
        schedule: &crate::communication_runtime::goal_reactor::Schedule,
        runtime: &Path,
    ) -> Result<bool> {
        let store = Store::anchored(self.private_directory.clone(), STATE, true)?;
        let mut records = jobs(&store)?;
        let Some(job) = records.get(&schedule.launch_id).cloned() else {
            return Ok(true);
        };
        let selected = &job.selection;
        if job.stopping
            || job.stopped
            || selected.peer != schedule.caller
            || selected.workspace != schedule.workspace
            || selected.actor != schedule.actor
            || selected.origin != schedule.origin
            || self.registry.local_runtime_admins.get(&selected.peer)
                != Some(&runtime.join("admin.json"))
        {
            return Ok(true);
        }
        let Some(policy) = Policy::read(&self.private_directory)? else {
            return Ok(true);
        };
        if policy.workspace_id != selected.workspace
            || policy.peers.get(&selected.peer) != Some(&selected.slot)
            || self
                .profile_for_scope(Some(&selected.peer), Some(&selected.workspace))?
                .is_none()
        {
            return Ok(true);
        }
        let Some(wait) = job
            .goal_wait
            .as_ref()
            .filter(|wait| wait.id == schedule.wait_id)
        else {
            return Ok(true);
        };
        if wait.terminal() {
            return Ok(true);
        }
        if matches!(wait.phase, WaitPhase::Pausing { .. }) {
            return Ok(false);
        }
        let result = self
            .goal_continue(
                &store,
                &mut records,
                &schedule.launch_id,
                job,
                &schedule.wait_id,
            )
            .await?;
        Ok(matches!(
            result["goal_wait"]["state"].as_str(),
            Some("HOST_ACCEPTED" | "BLOCKED" | "READY_BEFORE_PAUSE")
        ))
    }

    pub(crate) async fn managed_session(
        &mut self,
        caller: Option<&str>,
        workspace: Option<&str>,
        request: SessionRequest,
    ) -> Result<Value> {
        let policy = Policy::read(&self.private_directory)?
            .ok_or_else(|| problem("SESSION_LAUNCH_POLICY_REQUIRED"))?;
        let controller = self
            .authorized_controller(&policy, caller, workspace)
            .is_ok();
        let own = workspace == Some(policy.workspace_id.as_str())
            && caller.is_some_and(|peer| policy.peers.contains_key(peer))
            && self.profile_for_scope(caller, workspace)?.is_some();
        if !controller && !own {
            return Err(problem("SESSION_CONTROLLER_NOT_AUTHORIZED"));
        }
        if !controller
            && matches!(
                &request,
                SessionRequest::Start { .. } | SessionRequest::Stop { .. }
            )
        {
            return Err(problem("SESSION_CONTROLLER_NOT_AUTHORIZED"));
        }
        let id = request.id();
        if !identifier(id) {
            return Err(problem("SESSION_OPERATION_ID_INVALID"));
        }
        let store = Store::anchored(self.private_directory.clone(), STATE, true)?;
        let mut records = jobs(&store)?;
        if let Some(job) = records.get(id) {
            if job.selection.workspace != policy.workspace_id
                || !policy.peers.contains_key(&job.selection.peer)
                || !controller && caller != Some(job.selection.peer.as_str())
            {
                return Err(problem("SESSION_PEER_NOT_AUTHORIZED"));
            }
            if !matches!(request, SessionRequest::Start { .. }) {
                let job = job.clone();
                return match &request {
                    SessionRequest::Status { .. } => self.managed_status(id, &job).await,
                    SessionRequest::Stop { .. } => self
                        .stop_managed(&store, &mut records, id, job)
                        .await
                        .map_err(|error| {
                            recovery_problem(error, &request, "REPEAT_MANAGED_SESSION_STOP")
                        }),
                    SessionRequest::Wait {
                        wait_id,
                        dependency,
                        after,
                        ..
                    } => {
                        self.goal_wait(
                            &store,
                            &mut records,
                            id,
                            job,
                            wait_id,
                            dependency.clone(),
                            *after,
                        )
                        .await
                    }
                    SessionRequest::Continue { wait_id, .. } => {
                        self.goal_continue(&store, &mut records, id, job, wait_id)
                            .await
                    }
                    SessionRequest::CancelWait { wait_id, .. } => {
                        let mut job = job;
                        let mut wait = job
                            .goal_wait
                            .take()
                            .filter(|wait| &wait.id == wait_id)
                            .ok_or_else(|| problem("SESSION_GOAL_WAIT_NOT_FOUND"))?;
                        if !wait.terminal() && !matches!(wait.phase, WaitPhase::Resuming { .. }) {
                            wait.phase = WaitPhase::Cancelled;
                        }
                        persist_wait(&store, &mut records, id, &mut job, &wait)?;
                        Ok(outcome(
                            id,
                            &job,
                            "GOAL_WAIT_CHECKED",
                            "CHECK_GOAL_WAIT_STATUS",
                        ))
                    }
                    SessionRequest::Start { .. } => unreachable!(),
                };
            }
        }
        match &request {
            SessionRequest::Start { peer, .. } => {
                let result = self
                    .start_managed(&policy, &store, &mut records, id, peer)
                    .await;
                if records
                    .get(id)
                    .is_some_and(|job| &job.selection.peer == peer)
                {
                    result.map_err(|error| {
                        if error.code == "SESSION_OPERATION_ID_CONFLICT" {
                            error
                        } else {
                            recovery_problem(error, &request, "REPEAT_MANAGED_SESSION_START")
                        }
                    })
                } else {
                    result
                }
            }
            _ => Err(problem("SESSION_OPERATION_NOT_FOUND")),
        }
    }
}

#[cfg(target_os = "linux")]
fn persist_wait(
    store: &Store,
    records: &mut Jobs,
    id: &str,
    job: &mut Job,
    wait: &GoalWait,
) -> Result<()> {
    job.goal_wait = Some(wait.clone());
    if records.get(id).and_then(|previous| previous.goal_wait.as_ref()) == Some(wait) {
        return Ok(());
    }
    records.insert(id.into(), job.clone());
    save(store, records)
}

#[cfg(target_os = "linux")]
fn uncertain_goal(error: ParticipantError, operation_id: &str, wait_id: &str) -> ParticipantError {
    recovery_problem(
        error,
        &SessionRequest::Continue { operation_id: operation_id.into(), wait_id: wait_id.into() },
        "CHECK_MANAGED_GOAL_WAIT_STATUS",
    )
}

fn recovery_problem(
    mut error: ParticipantError,
    request: &SessionRequest,
    next: &str,
) -> ParticipantError {
    error.effect_certainty = "UNKNOWN".into();
    error.recovery = next.into();
    let mut details = error.details.take().unwrap_or_else(|| json!({}));
    if !details.is_object() {
        details = json!({"cause":details});
    }
    details["next_action"] = request.next_action();
    error.details = Some(details);
    error.original(request.id())
}

#[cfg(not(target_os = "linux"))]
impl Connect {
    pub(crate) async fn managed_session(
        &mut self,
        _: Option<&str>,
        _: Option<&str>,
        _: SessionRequest,
    ) -> Result<Value> {
        Err(problem("SESSION_LAUNCH_PLATFORM_UNSUPPORTED"))
    }
}

pub fn cli(args: &[String]) -> Value {
    if args == ["--help"] {
        return json!({"usage":"peerwork session --local REGISTRY start --id ID --peer HANDLE | peerwork session --local REGISTRY status|stop --id ID | peerwork session --local REGISTRY wait|continue|cancel_wait --id ID --wait-id WAIT_ID (wait reads a dependency JSON object from stdin)"});
    }
    let result = (|| -> Result<Value> {
        let [local, registry, mode, id_flag, id, rest @ ..] = args else {
            return Err(problem("SESSION_ARGUMENT_INVALID"));
        };
        if local != "--local" || id_flag != "--id" {
            return Err(problem("SESSION_ARGUMENT_INVALID"));
        }
        let request = match (mode.as_str(), rest) {
            ("start", [flag, peer]) if flag == "--peer" => SessionRequest::Start {
                operation_id: id.clone(),
                peer: peer.clone(),
            },
            ("status", []) => SessionRequest::Status {
                operation_id: id.clone(),
            },
            ("stop", []) => SessionRequest::Stop {
                operation_id: id.clone(),
            },
            ("continue", [flag, wait_id]) if flag == "--wait-id" => SessionRequest::Continue {
                operation_id: id.clone(),
                wait_id: wait_id.clone(),
            },
            ("cancel_wait", [flag, wait_id]) if flag == "--wait-id" => SessionRequest::CancelWait {
                operation_id: id.clone(),
                wait_id: wait_id.clone(),
            },
            ("wait", [flag, wait_id]) if flag == "--wait-id" => {
                use std::io::Read;
                let mut data = Vec::new();
                std::io::stdin()
                    .take(8193)
                    .read_to_end(&mut data)
                    .map_err(|_| problem("SESSION_GOAL_DEPENDENCY_INVALID"))?;
                if data.len() > 8192 {
                    return Err(problem("SESSION_GOAL_DEPENDENCY_INVALID"));
                }
                SessionRequest::Wait {
                    operation_id: id.clone(),
                    wait_id: wait_id.clone(),
                    dependency: decode(&data)?,
                    after: 0,
                }
            }
            _ => return Err(problem("SESSION_ARGUMENT_INVALID")),
        };
        let registry =
            std::path::absolute(registry).map_err(|_| problem("SESSION_ARGUMENT_INVALID"))?;
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| problem("EXECUTOR_FAILED"))?;
        executor.block_on(async {
            let mut connect = Connect::open(&registry)?;
            let policy = Policy::read(&connect.private_directory)?
                .ok_or_else(|| problem("SESSION_LAUNCH_POLICY_REQUIRED"))?;
            connect
                .managed_session(
                    Some(&policy.controller),
                    Some(&policy.workspace_id),
                    request,
                )
                .await
        })
    })();
    result.unwrap_or_else(|error| json!({"ok":false,"state":"FAILED","error":error}))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "participant_managed_session_http_tests.rs"]
mod tests;
