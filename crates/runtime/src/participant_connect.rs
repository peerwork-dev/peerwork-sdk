//! Shared, resumable local onboarding. Remote rights remain service-enforced;
//! the registry contains explicit local selections, never discovered secrets.
use crate::{
    agent_tools::{AgentProfile, Contact, MailScope, SendScope},
    communication_host::write_private,
    communication_runtime::RuntimeClient,
    communication_store::identifier,
    participant::{Capability, Invoke, ParticipantError, Result, Scope, WatchOptions},
    secure_state::{create_private_state_directory, SecureStateStore},
};
use peerwork_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
#[path = "participant_connect_approval.rs"]
mod approval;
#[path = "participant_connect_install.rs"]
mod install;
#[path = "participant_connect_update.rs"]
mod update;
#[path = "participant_live_delivery.rs"]
pub mod live_delivery;
#[path = "participant_connect_startup.rs"]
pub(crate) mod startup;
pub use approval::AuthorizationRequest;
pub use approval::deserialize_input as deserialize_authorization_input;
pub use install::Installation;
#[path = "participant_connect_host.rs"]
mod host;
pub use host::{HostInvocation, HostSelection};
#[path = "participant_connect_bootstrap.rs"]
pub(crate) mod bootstrap;
pub use bootstrap::RuntimeSelection;
#[path="participant_connect_views.rs"]
mod protocol_views;
#[path = "participant_connect_codex.rs"]
mod codex;
#[path = "participant_connect_handoff.rs"]
mod handoff;
#[path = "participant_connect_managed_sessions.rs"]
pub mod managed_sessions;
#[path = "participant_connect_discovery.rs"]
mod discovery;
#[path="participant_connect_source.rs"]
mod source;
pub use discovery::Discovery;
#[path="participant_connect_intent.rs"]
mod intent;
#[path="participant_connect_opencode.rs"]
mod opencode;
#[cfg(all(test,target_os="linux"))]
#[path="participant_connect_presentation_tests.rs"]
mod presentation_tests;
pub use intent::ConnectIntent;

fn local(code: &str) -> ParticipantError {
    let mut error = ParticipantError::local(code, "CONNECT");
    if code == "PROJECT_DIRECTORY_CHANGED_RESELECT_ORIGINAL" {
        error.recovery = "INSPECT_ORIGINAL_PROJECT_WITH_CONNECT_PROJECT_RECOVERY".into();
    }
    error
}
fn token(s: &str) -> bool {
    crate::workspace_urls::token(s)
}
fn stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|v| v.as_millis() as u64)
        .unwrap_or(0)
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub origin: String,
    pub actor_id: String,
    pub endpoint_path: PathBuf,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProtocolSelection {
    pub alias: String,
    pub instance_id: String,
    pub role: String,
    #[serde(default)]
    pub actions: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContactSelection {
    pub alias: String,
    pub actor_id: String,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectRequest {
    #[serde(default)]
    pub setup_id: String,
    #[serde(default)]
    pub participant: String,
    pub workspace_id: String,
    #[serde(default = "default_alias")]
    pub alias: String,
    #[serde(default = "default_send")]
    pub send: bool,
    #[serde(default = "default_send")]
    pub receive: bool,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub receive_mode: Option<ReceiveMode>,
    #[serde(default)]
    pub require_body_keys: bool,
    #[serde(default,skip_serializing_if="is_false")]
    pub request_membership: bool,
    #[serde(default)]
    pub protocols: Vec<ProtocolSelection>,
    /// Optional compatibility selection of supported management operations;
    /// ordinary tools share the original client and never grant remote rights.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub management: Vec<String>,
    #[serde(default)]
    pub contacts: Vec<ContactSelection>,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeSetup {pub resume_setup_id:String}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffIntent {
    pub codex_handoff_id: String,
    pub participant: Option<String>,
    pub workspace_id: Option<String>,
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(untagged)]
pub enum ConnectInput {Handoff(HandoffIntent),Resume(ResumeSetup),Intent(ConnectIntent),Configure(ConnectRequest)}
#[derive(Clone,Copy,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="SCREAMING_SNAKE_CASE")]
pub enum ReceiveMode { Push, Inbox }
fn missing_runtime_features(caps: &Value) -> Vec<&'static str> {
    crate::communication_runtime::CONNECT_FEATURES
        .into_iter()
        .filter(|wanted| {
            !caps["features"]
                .as_array()
                .is_some_and(|xs| xs.iter().any(|v| v == wanted))
        })
        .collect()
}
fn default_alias() -> String {
    "workspace".into()
}
fn default_send() -> bool { true }
fn is_false(value:&bool)->bool{!*value}
impl ConnectRequest {
    fn needs_host(&self,agent:bool)->bool {(agent||self.receive_mode==Some(ReceiveMode::Push)) && self.receive_mode!=Some(ReceiveMode::Inbox)}
    pub fn validate(&self) -> Result<()> {
        if !identifier(&self.setup_id)
            || !identifier(&self.participant)
            || !identifier(&self.alias)
            || !token(&self.workspace_id)
            || self.protocols.len() > 8
            || self.management.len() > 32
            || self.contacts.len() > 64
            || (self.receive_mode.is_some() && !self.receive)
            || (self.receive_mode==Some(ReceiveMode::Inbox) && self.host.is_some())
            || self
                .host
                .as_ref()
                .is_some_and(|h| !identifier(h) || !self.receive)
        {
            return Err(local("CONNECT_ARGUMENT_INVALID"));
        }
        crate::agent_tools::management::workspace_actions(&self.management)?;
        let mut aliases = std::collections::BTreeSet::new();
        for p in &self.protocols {
            if !identifier(&p.alias)
                || !aliases.insert(&p.alias)
                || !token(&p.instance_id)
                || p.role.is_empty()
                || p.role.len() > 128
                || p.actions.len() > 64
                || p.actions.iter().any(|s| s.is_empty() || s.len() > 128)
            {
                return Err(local("CONNECT_PROTOCOL_SELECTION_INVALID"));
            }
        }
        let mut aliases = std::collections::BTreeSet::new();
        if self
            .contacts
            .iter()
            .any(|c| !identifier(&c.alias) || !token(&c.actor_id) || !aliases.insert(&c.alias))
        {
            return Err(local("CONNECT_CONTACT_SELECTION_INVALID"));
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Setup {
    #[serde(default,skip_serializing_if="BTreeMap::is_empty")]
    protocol_intents:BTreeMap<String,ProtocolSelection>,
    desired: ConnectRequest,
    registration: Registration,
    digest: String,
    profile: Option<AgentProfile>,
    result: Value,
    #[serde(default)]
    key_request: Option<Value>,
    #[serde(default)]
    key_request_history: Vec<Value>,
    #[serde(default)]
    effective_host: Option<String>,
    #[serde(default)]
    channel_send: bool,
    #[serde(default)]
    channel_receive: bool,
    #[serde(default)]
    sender_capability: Option<Capability>,
    #[serde(default)]
    agent_host_required: bool,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    #[serde(default)]
    selected_source:Option<String>,
    #[serde(default)]
    profile_sources:BTreeMap<String,source::ProfileSource>,
    #[serde(default)]
    profile_upgrades:BTreeMap<String,bootstrap::OwnedRuntime>,
    // Retain the persisted field name; Codex and OpenCode share this job engine.
    #[serde(default)]
    codex_attachments: BTreeMap<String, codex::Attachment>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    codex_handoffs: BTreeMap<String, handoff::Handoff>,
    participants: BTreeMap<String, Registration>,
    setups: BTreeMap<String, Setup>,
    active: Option<String>,
    #[serde(default)]
    active_by_scope: BTreeMap<String, String>,
    #[serde(default)]
    approvals: BTreeMap<String, approval::Approval>,
    #[serde(default)]
    installations: BTreeMap<String, install::Installed>,
    #[serde(default)]
    hosts: BTreeMap<String, HostSelection>,
    #[serde(default)]
    local_runtime_admins: BTreeMap<String, PathBuf>,
    #[serde(default)]
    trusted_projects: Vec<PathBuf>,
    #[serde(default,skip_serializing_if="BTreeMap::is_empty")]
    trusted_project_identities:BTreeMap<PathBuf,Value>,
    #[serde(default)]
    sources: BTreeMap<String, discovery::Source>,
    #[serde(default)]
    verified_bindings: BTreeMap<String, Value>,
    #[serde(default)]
    project_target: Option<discovery::ProjectTarget>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    project_identity: Option<Value>,
}
pub struct Connect {
    directory: PathBuf,
    private_directory:crate::onboarding_project::Directory,
    store: Option<crate::onboarding_store::Store>,
    registry: Registry,
    #[cfg(test)]
    interrupt_after_admission: bool,
}
fn receiving_self_test(receiver:&Value,push:bool)->Value {
    let linked=receiver["receiver_link_verified"]==true
        && receiver["state"]=="RECEIVER_LINK_VERIFIED"
        && receiver["verification_failure"].is_null();
    let presence=&receiver["presence"];
    let keys=presence["key_current"]==true&&matches!(presence["body_key"]["state"].as_str(),Some("READY"|"NOT_REQUIRED"));
    let host=presence["host_current"]==true&&presence["host"]["ready"]==true&&presence["host"]["mode"]=="LIVE";
    if let Some(delivery)=receiver.get("notification_delivery").filter(|value|value.is_object()) {
        let mut health=receiver["transport_health"].clone();
        let transport=if !push{"NATIVE_INBOX"}else{receiver["transport"].as_str().unwrap_or("HOST_PUSH")};
        if !health.is_object(){health=json!({"ready":host,"observation_age_ms":if presence["host_current"]==true{json!(0)}else{Value::Null},"reason":"CURRENT_TRANSPORT_OBSERVATION_UNAVAILABLE"});}
        let current=crate::delivery_health::evaluate(receiver,delivery,transport,&health);
        return json!({"state":if current["state"]=="READY"{"READY"}else{"PENDING"},"code":current["code"],
            "receiver_link_verified":linked,"host_required":push,"host_ready":current["transport_ready"],"body_keys_ready":keys,"presence":presence,
            "automatic_receiving":current["automatic_receiving"],"last_verified_at":delivery["last_verified_at"],
            "notification_delivery":delivery,"current_delivery":current,"receiving_mode":if push{"AUTOMATIC"}else{"INBOX"},
            "basis":"CURRENT_SELECTED_TRANSPORT_OBSERVATION","model_response":"NOT_ATTESTED"});
    }
    let code=if !linked{receiver["code"].as_str().unwrap_or("RECEIVER_NOT_VERIFIED")}else if push&&presence["host_current"]==true&&presence["host"]["mode"]=="TOOL_ONLY"{"HOST_PUSH_UNSUPPORTED"}else if push&&!keys{"BODY_KEYS_NOT_READY"}else if push&&!host{"HOST_LIVE_DELIVERY_NOT_READY"}else{"READY"};
    json!({"state":if linked&&(!push||(host&&keys)){"READY"}else{"PENDING"},"code":code,"receiver_link_verified":linked,
        "host_required":push,"host_ready":host,"body_keys_ready":keys,"presence":presence,
        "basis":"CURRENT_LOCAL_RUNTIME_OBSERVATION","model_response":"NOT_ATTESTED"})
}
fn receiving_observation(observed:&Value)->Value {
    json!({"state":observed["state"],"code":observed["code"],"verification_failure":observed["verification_failure"],"notification_delivery":observed["notification_delivery"],"presence":observed["presence"],"receiver_link_verified":observed["receiver_link_verified"],"checkpoint":observed["checkpoint"],"current_delivery":observed["current_delivery"],"transport":observed["transport"],"transport_health":observed["transport_health"],"model_response":"NOT_ATTESTED"})
}
impl Connect {
    pub(crate) fn presentation_issuer(&self,handle:Option<&str>,workspace:&str,kind:&str,launch:Option<(&str,&[&str])>)->Result<Option<(PathBuf,String)>> {
        let Some(handle)=self.selected_handle(handle)? else{return Ok(None);};
        let Some(admin)=self.registry.local_runtime_admins.get(&handle) else{return Ok(None);};
        let Some(registration)=install::presentation_registration(self,&handle,workspace,kind,launch)? else{return Ok(None);};
        Ok(Some((admin.clone(),registration)))
    }
    pub fn selection_required(setup_id: &str) -> Value {
        json!({"state":"PENDING","setup_id":setup_id,"blocker":{"stage":"LOCAL_SELECTION","code":"LOCAL_SELECTION_REQUIRED","next_actor":"LOCAL_RUNTIME_OWNER","next_action":"RUN_NATIVE_CONNECT_WITH_AUTHORIZED_PROJECT_CONTEXT"}})
    }
    /// One local OS-owner confirmation for an existing private registry. No signer or remote operation is opened.
    pub fn confirm_original(directory:&Path)->Result<Value>{discovery::confirm_original_store(directory)?;Ok(Self::inspect(directory)?.context())}
    pub fn open(directory: &Path) -> Result<Self> {
        let (store,private_directory) = discovery::open_original_store(directory)?;
        let registry: Registry = match store
            .read_exact()
            .map_err(|mut error| {error.code="CONNECT_RECOVERY_REQUIRED".into();error.phase="CONNECT".into();error})?
        {
            None => {
                if std::fs::symlink_metadata(directory.join("initialized.json")).is_ok() {
                    return Err(local("CONNECT_ORIGINAL_BINDING_RECOVERY_REQUIRED"));
                }
                Registry::default()
            }
            Some(wire) => serde_json::from_value(
                peerwork_core::strict_json::parse_strict_json(&wire)
                    .map_err(|_| local("CONNECT_RECOVERY_REQUIRED"))?,
            )
            .map_err(|_| local("CONNECT_RECOVERY_REQUIRED"))?,
        };
        if registry.profile_sources.len()>8 || registry.profile_upgrades.len()>8 || registry.participants.len() > 8
            || registry.setups.len() > 64 || registry.codex_attachments.len() > 64 || registry.codex_handoffs.len() > 64 || registry.setups.values().any(|s|s.protocol_intents.len()>32)
            || registry.approvals.len() > 64
            || registry.sources.len() > 8 || registry.trusted_projects.len() > 8 || registry.trusted_project_identities.len()>8 || registry.verified_bindings.len() > 8
        {
            return Err(local("CONNECT_RECOVERY_REQUIRED"));
        }
        Ok(Self {
            directory: directory.into(),
            private_directory,
            store: Some(store),
            registry,
            #[cfg(test)]
            interrupt_after_admission: false,
        })
    }
    /// Atomic, bounded read of the selected local registry. Normal tools must
    /// remain available while a setup job awaits its remote/local prerequisites.
    pub fn inspect(directory: &Path) -> Result<Self> {
        let (registry,private_directory)=discovery::inspect_original_store(directory)?;
        Ok(Self{directory:directory.into(),private_directory,store:None,registry,#[cfg(test)] interrupt_after_admission:false})
    }
    pub(crate) fn inspection_directory(&self)->crate::onboarding_project::Directory {
        self.private_directory.clone()
    }
    pub(crate) fn inspect_opened(directory:crate::onboarding_project::Directory)->Result<Self> {
        let registry=discovery::inspect_opened_store(&directory)?;
        Ok(Self{directory:directory.path().into(),private_directory:directory,store:None,registry,
            #[cfg(test)] interrupt_after_admission:false})
    }
    fn require_writer(&self) -> Result<()> {
        if self.store.is_some() {
            Ok(())
        } else {
            Err(local("CONNECT_READ_ONLY_VIEW"))
        }
    }
    fn save(&self) -> Result<()> {
        self.store
            .as_ref()
            .ok_or_else(|| local("CONNECT_READ_ONLY_VIEW"))?
            .write_exact(
                &serde_json::to_vec(&self.registry).map_err(|_| local("CONNECT_STATE_INVALID"))?,
            )
            .map_err(|mut error| {error.code="CONNECT_STATE_WRITE_FAILED".into();error.phase="CONNECT".into();error})?;
        let expected=json!({"format":"peerwork.connect-initialized.v1"});
        match self.private_directory.read("initialized.json",1024,true)? {
            Some(bytes) if peerwork_core::strict_json::parse_strict_json(&bytes).ok().as_ref()!=Some(&expected)=>return Err(local("CONNECT_BINDING_MARKER_INVALID")),
            Some(_)=>(),None=>self.private_directory.replace_private("initialized.json",None,expected.to_string().as_bytes())?,
        }
        Ok(())
    }
    /// CLI/local-owner bootstrap only. MCP cannot select new paths or identities.
    pub async fn register(&mut self, name: &str, selected: Registration) -> Result<Value> {
        self.register_pinned(name, selected, None, None).await
    }
    pub(super) async fn register_pinned(&mut self, name: &str, mut selected: Registration, expected:Option<Value>, owned_admin:Option<PathBuf>) -> Result<Value> {
        self.require_writer()?;
        if !identifier(name) || !token(&selected.actor_id) || !selected.endpoint_path.is_absolute()
        {
            return Err(local("LOCAL_SELECTION_INVALID"));
        }
        let origin = crate::transport::canonical_lifecycle_origin(&selected.origin, true)
            .map_err(|_| local("LOCAL_SELECTION_INVALID"))?;
        selected.origin = origin.clone();
        let expected=expected.or_else(||self.registry.verified_bindings.get(name).cloned());
        let client=match expected {
            Some(binding)=>RuntimeClient::connect_bound(selected.endpoint_path.clone(), &origin, &selected.actor_id,binding).await?,
            None=>RuntimeClient::connect(selected.endpoint_path.clone(), &origin, &selected.actor_id).await?,
        };
        let observed=client.call(json!({"method":"binding"})).await.map_err(|_|local("LOCAL_RUNTIME_UPGRADE_REQUIRED"))?;
        crate::communication_runtime::validate_binding(&observed,&origin,&selected.actor_id)?;
        let observed=crate::communication_runtime::canonical_binding(&observed);
        let changed=self.registry.verified_bindings.get(name)!=Some(&observed) || !self.registry.participants.contains_key(name)
            || owned_admin.as_ref().is_some_and(|admin|self.registry.local_runtime_admins.get(name)!=Some(admin));
        if let Some(old) = self.registry.participants.get(name) {
            if old != &selected {
                return Err(local("LOCAL_BINDING_CONFLICT"));
            }
        } else {
            if self.registry.participants.len() >= 8 {
                return Err(local("LOCAL_PARTICIPANT_LIMIT"));
            }
            self.registry.participants.insert(name.into(), selected);
        }
        // Registration and its verification fact are one recoverable commit.
        self.registry.verified_bindings.insert(name.into(),observed);
        if let Some(admin)=owned_admin {self.registry.local_runtime_admins.insert(name.into(),admin);}
        if changed { self.save()?; }
        Ok(self.context())
    }
    pub fn context(&self) -> Value {
        let mut value=json!({"state":if self.registry.participants.is_empty(){"NOT_CONFIGURED"}else{"LOCAL_SELECTION_REGISTERED"},
            "discovery":self.discovery_summary(),
            "participants":self.registry.participants.iter().map(|(handle,r)|json!({"handle":handle,"actor_id":r.actor_id,"origin":r.origin})).collect::<Vec<_>>(),
            "active_setup_id":self.registry.active,"setups":self.registry.setups.iter().map(|(id,s)|json!({"setup_id":id,"participant":s.desired.participant,"workspace_id":s.desired.workspace_id,"protocol_roles":s.desired.protocols,"state":s.result["state"],"blocker":s.result["blocker"],"actor_id":s.registration.actor_id,"origin":s.registration.origin,"receiving_scopes":s.profile.as_ref().map(|p|&p.scopes),"requested_host":s.effective_host,"requested_objectives":{"send":s.desired.send,"receive":s.desired.receive,"body_keys":s.desired.require_body_keys,"protocol_roles":s.desired.protocols,"host_required":s.agent_host_required}})).collect::<Vec<_>>(),
            "remote_or_host_readiness":"NOT_ATTESTED"});
        if !self.has_selected_profile(None,None){value["next_tool"]=json!("peerwork_connect");}
        value
    }
    fn has_selected_profile(&self,participant:Option<&str>,workspace:Option<&str>)->bool {
        let Ok(Some(handle))=self.selected_handle(participant) else{return false;};
        let mut selected=self.registry.active_by_scope.values().filter_map(|id|self.registry.setups.get(id))
            .filter(|s|s.desired.participant==handle&&workspace.is_none_or(|ws|s.desired.workspace_id==ws));
        selected.next().is_some_and(|s|s.profile.is_some())&&selected.next().is_none()
    }
    pub fn context_for(&self, participant: Option<&str>, workspace: Option<&str>) -> Value {
        let mut value = self.context();
        if let Some(items) = value["participants"].as_array_mut() {
            items.retain(|p| participant.is_none_or(|h| p["handle"] == h));
        }
        if let Some(items) = value["setups"].as_array_mut() {
            items.retain(|s| {
                let key=format!("{}:{}",s["participant"].as_str().unwrap_or_default(),s["workspace_id"].as_str().unwrap_or_default());
                let selected=self.registry.active_by_scope.get(&key).map(|id|s["setup_id"]==*id)
                    .unwrap_or_else(||self.registry.setups.values().filter(|candidate|candidate.desired.participant==s["participant"] && candidate.desired.workspace_id==s["workspace_id"]).count()==1);
                selected && participant.is_none_or(|h| s["participant"] == h)
                    && workspace.is_none_or(|ws| s["workspace_id"] == ws)
            });
        }
        if !value["setups"]
            .as_array()
            .is_some_and(|xs| xs.iter().any(|s| s["setup_id"] == value["active_setup_id"]))
        {
            value["active_setup_id"] = Value::Null;
        }
        if self.has_selected_profile(participant,workspace){value.as_object_mut().unwrap().remove("next_tool");}
        else{value["next_tool"]=json!("peerwork_connect");}
        value
    }
    pub fn profile(&self) -> Result<Option<AgentProfile>> {
        self.profile_for(None)
    }
    pub fn selected_handle(&self, explicit: Option<&str>) -> Result<Option<String>> {
        if let Some(handle) = explicit {
            if !self.registry.participants.contains_key(handle) {
                return Err(local("LOCAL_SELECTION_REQUIRED"));
            }
            return Ok(Some(handle.into()));
        }
        if let Some(handle)=&self.registry.selected_source {
            if !self.registry.participants.contains_key(handle){return Err(local("CONNECT_RECOVERY_REQUIRED"));}
            return Ok(Some(handle.clone()));
        }
        match self.registry.participants.len() {
            0 => Ok(None),
            1 => Ok(self.registry.participants.keys().next().cloned()),
            _ => Err(local("MULTIPLE_IDENTITIES_SELECT_FRONTEND_PARTICIPANT")),
        }
    }
    pub fn profile_for(&self, participant: Option<&str>) -> Result<Option<AgentProfile>> {
        self.profile_for_scope(participant, None)
    }
    pub fn profile_for_scope(
        &self,
        participant: Option<&str>,
        workspace: Option<&str>,
    ) -> Result<Option<AgentProfile>> {
        let Some(handle) = self.selected_handle(participant)? else {
            return Ok(None);
        };
        let ids: Vec<_> = self
            .registry
            .active_by_scope
            .values()
            .filter(|id| {
                self.registry.setups.get(*id).is_some_and(|s| {
                    s.desired.participant == handle
                        && workspace.is_none_or(|ws| s.desired.workspace_id == ws)
                })
            })
            .collect();
        let id = match ids.as_slice() {
            [] => return Ok(None),
            [id] => *id,
            _ => {
                let first=self.registry.setups.get(ids[0]).and_then(|setup|setup.profile.as_ref());
                if first.is_none() || ids.iter().skip(1).any(|id|self.registry.setups.get(*id).and_then(|setup|setup.profile.as_ref()).and_then(|profile|serde_json::to_value(profile).ok())!=first.and_then(|profile|serde_json::to_value(profile).ok())) {
                    return Err(local("MULTIPLE_WORKSPACES_SELECT_FRONTEND_WORKSPACE"));
                }
                ids[0]
            },
        };
        let setup = self
            .registry
            .setups
            .get(id)
            .ok_or_else(|| local("BROKEN_BINDING"))?;
        if setup.desired.participant != handle {
            return Err(local("BROKEN_BINDING"));
        }
        let Some(profile) = &setup.profile else {
            return Ok(None);
        };
        profile.validate()?;
        Ok(Some(profile.clone()))
    }
    fn ensure_profile(&self, id: &str, profile: &AgentProfile) -> Result<PathBuf> {
        profile.validate()?;
        let partial = self.registry.setups.get(id).is_some_and(|s|
            s.agent_host_required && s.desired.receive && !s.channel_receive);
        let suffix = if partial { "-tools" } else { "" };
        // Setup IDs identify resumable requests, not immutable projections.
        // A stale reader or an older frontend may still hold the prior view.
        // Publish each trusted snapshot separately without overwriting it.
        let encoded=serde_json::to_vec(profile).map_err(|_|local("DERIVED_PROFILE_INVALID"))?;
        let digest=sha256_hex(&encoded);
        let name=format!("profile-{id}{suffix}-{digest}.json");
        let path = self.directory.join(&name);
        match self.private_directory.read(&name,512*1024,true)? {
            Some(bytes)=>{
                let old:AgentProfile=serde_json::from_value(peerwork_core::strict_json::parse_strict_json(&bytes).map_err(|_|local("DERIVED_PROFILE_INVALID"))?).map_err(|_|local("DERIVED_PROFILE_INVALID"))?;
                old.validate()?;
                if serde_json::to_value(&old).ok()!=serde_json::to_value(profile).ok(){
                    let before=serde_json::to_value(&old).map_err(|_|local("DERIVED_PROFILE_INVALID"))?;
                    let after=serde_json::to_value(profile).map_err(|_|local("DERIVED_PROFILE_INVALID"))?;
                    let fields:std::collections::BTreeSet<_>=before.as_object().into_iter().flat_map(|m|m.keys()).chain(after.as_object().into_iter().flat_map(|m|m.keys())).filter(|k|before.get(*k)!=after.get(*k)).cloned().collect();
                    let mut error=local("DERIVED_PROFILE_CONFLICT");error.phase="LOCAL_PROFILE_MATERIALIZATION".into();error.recovery="INSPECT_ORIGINAL_REGISTRY_PROJECTION".into();
                    error.details=Some(json!({"setup_id":id,"differing_fields":fields,"existing_file_preserved":true,"profile_source":"TRUSTED_CONNECT_REGISTRY","effect_certainty_scope":"REMOTE_SUBMISSION","local_state_may_have_changed":true,"next_action":"INSPECT_ORIGINAL_REGISTRY_PROJECTION_WITHOUT_RESETTING_IDENTITY"}));return Err(error);
                }
            },
            None=>self.private_directory.replace_private(&name,None,&encoded)?,
        }
        Ok(path)
    }
    fn record(
        &mut self,
        request: &ConnectRequest,
        mut result: Value,
        profile: Option<AgentProfile>,
    ) -> Result<Value> {
        let old = self
            .registry
            .setups
            .get_mut(&request.setup_id)
            .ok_or_else(|| local("CONNECT_STATE_INVALID"))?;
        // Authority provenance follows the persisted profile, not transient
        // setup status or a coincidental endpoint layout.
        if old.result["client_authority_model"]=="SERVICE_CURRENT"{result["client_authority_model"]=json!("SERVICE_CURRENT");}
        if let Some(revision)=old.result.get("client_authority_revision"){result["client_authority_revision"]=revision.clone();}
        let profile_changed=profile.as_ref().is_some_and(|next|serde_json::to_value(&old.profile).ok()!=serde_json::to_value(Some(next)).ok());
        if old.result != result || profile_changed {
            old.result = result.clone();
            if profile.is_some() {
                old.profile = profile;
            }
            self.save()?;
        }
        Ok(result)
    }
    fn pending(
        &mut self,
        r: &ConnectRequest,
        stage: &str,
        code: &str,
        actor: &str,
        action: &str,
        details: Value,
    ) -> Result<Value> {
        let setup = self.registry.setups.get(&r.setup_id).ok_or_else(||local("CONNECT_STATE_INVALID"))?;
        let tools_available = setup.profile.is_some();
        self.record(r, json!({"state":"PENDING","setup_id":r.setup_id,"tools_available":tools_available,
            "blocker":{"stage":stage,"code":code,"affected_scope":{"workspace_id":r.workspace_id},"next_actor":actor,"next_action":action},
            "details":details,"existing_configuration_preserved":true}), None)
    }
    fn pending_unsupported_host(&mut self,request:&ConnectRequest)->Result<Value>{
        self.pending(request,"HOST_BINDING","HOST_PUSH_UNSUPPORTED","HOST_USER",
            "SELECT_SUPPORTED_LIVE_HOST_OR_EXPLICIT_INBOX",json!({"host_mode":"TOOL_ONLY",
            "automatic_model_wake":"NOT_SUPPORTED","retryable":false,"owner_exchange_required":false,
            "remote_changes_submitted":false,"existing_receiver_preserved":true,
            "message":"AGY App supports queued input. Select a supported host for PUSH or explicitly choose INBOX. Existing tools remain available. More Workspace rights cannot enable PUSH."}))
    }
    fn begin_setup(&mut self, request:&ConnectRequest, registration:Registration, agent:bool, effective_host:Option<String>)->Result<()> {
        if self.registry.setups.len()>=64 {return Err(local("SETUP_LIMIT"));}
        let digest=sha256_hex(serde_json::to_vec(request).map_err(|_|local("CONNECT_ARGUMENT_INVALID"))?.as_slice());
        self.registry.setups.insert(request.setup_id.clone(),Setup {protocol_intents:request.protocols.iter().map(|p|(p.alias.clone(),p.clone())).collect(),desired:request.clone(),registration,digest,
            profile:None,key_request:None,key_request_history:vec![],effective_host,channel_send:false,channel_receive:false,
            sender_capability:None,agent_host_required:agent,result:json!({"state":"PENDING","setup_id":request.setup_id})});
        self.save()
    }
    /// Local-owner attachment to a verified existing endpoint. No discovery reads,
    /// grant requests, engine replacement or operation namespace derivation.
    pub async fn attach(&mut self, participant:&str, workspace:&str, alias:&str, protocols:BTreeMap<String,Scope>)->Result<Value>{
        self.require_writer()?;
        let selected=self.registry.participants.get(participant).cloned().ok_or_else(||local("LOCAL_SELECTION_REQUIRED"))?;
        self.original_client(participant).await?;
        let profile=AgentProfile{ recovery_views:Default::default(), protocol_views: Default::default(), management_views: Default::default(),format:"peerwork.agent-profile.v1".into(),endpoint_path:selected.endpoint_path.clone(),
            expected_origin:selected.origin.clone(),expected_actor:selected.actor_id.clone(),workspaces:[(alias.into(),workspace.into())].into(),
            protocols,protocol_endpoints:Default::default(),directory_endpoints:Default::default(),scopes:Default::default(),
            contacts:Default::default(),send_scopes:Default::default(),receive_endpoint_path:None};
        profile.validate()?;
        if profile.protocols.values().any(|p|p.workspace_id.as_deref()!=Some(workspace)){return Err(local("ATTACH_SCOPE_INVALID"));}
        let setup_id=format!("attach-{}",&sha256_hex(serde_json::to_vec(&profile).map_err(|_|local("AGENT_PROFILE_INVALID"))?.as_slice())[..32]);
        let request=ConnectRequest{ management: Vec::new(),setup_id:setup_id.clone(),participant:participant.into(),workspace_id:workspace.into(),alias:alias.into(),
            send:false,receive:false,receive_mode:None,require_body_keys:false,request_membership:false,protocols:vec![],contacts:vec![],host:None};
        request.validate()?;
        let key=format!("{participant}:{workspace}");
        if self.registry.active_by_scope.get(&key).is_some_and(|old|old!=&setup_id){return Err(local("EXISTING_SETUP_PRESERVED_USE_ITS_PROFILE"));}
        if !self.registry.setups.contains_key(&setup_id){self.begin_setup(&request,selected,false,None)?;}
        let result=json!({"state":"LOCAL_ATTACHED","setup_id":setup_id,"remote_permissions":"CHECKED_PER_TOOL_CALL", "identity_and_operation_namespace":"ORIGINAL", "receiver":"NOT_REQUESTED", "host_tools":"CONFIGURATION_ONLY_REFRESH_HOST_THEN_CALL_CONTEXT"});
        self.record(&request,result.clone(),Some(profile.clone()))?;
        self.registry.active_by_scope.insert(key,setup_id.clone());self.registry.active=Some(setup_id);self.save()?;
        Ok(result)
    }
    pub async fn run(&mut self, request: ConnectRequest) -> Result<Value> {
        self.run_mode(request, false).await
    }
    pub fn resolve_input(&self,input:ConnectInput)->Result<(ConnectRequest,bool)>{
        match input {ConnectInput::Handoff(_) => Err(local("CODEX_HANDOFF_REQUIRES_LOCAL_CONNECT")),ConnectInput::Intent(intent)=>self.resolve_intent(intent,true),ConnectInput::Configure(request)=>Ok((request,false)),ConnectInput::Resume(resume)=>{
            if !identifier(&resume.resume_setup_id){return Err(local("CONNECT_ARGUMENT_INVALID"));}
            Ok((self.saved_codex_setup(&resume.resume_setup_id).or_else(||self.registry.setups.get(&resume.resume_setup_id).map(|s|s.desired.clone())).ok_or_else(||local("SETUP_NOT_FOUND"))?,true))
        }}
    }
    pub async fn resume_selected(&mut self,id:&str,participant:Option<&str>,workspace:Option<&str>)->Result<Value>{
        let input = ConnectInput::Resume(ResumeSetup { resume_setup_id: id.into() });
        let (request, _) = self.resolve_input(input.clone())?;
        if participant.is_some_and(|p|p!=request.participant){return Err(local("FRONTEND_IDENTITY_PIN_MISMATCH"));}
        if workspace.is_some_and(|w|w!=request.workspace_id){return Err(local("FRONTEND_WORKSPACE_PIN_MISMATCH"));}
        if request.receive && startup::installed_receiver(self, &request.participant) {
            self.require_writer()?;
            let registration = self.registry.participants.get(&request.participant).cloned();
            let binding = self.registry.verified_bindings.get(&request.participant).cloned();
            let startup = self.recover_selected_startup(&request.participant, startup::Trigger::Automatic).await?;
            if startup["state"] == "DISABLED" {
                return Err(local("RUNTIME_AUTOMATIC_START_DISABLED"));
            }
            if self.registry.participants.get(&request.participant) != registration.as_ref()
                || self.registry.verified_bindings.get(&request.participant) != binding.as_ref()
                || self.resolve_input(input)?.0 != request {
                return Err(local("ORIGINAL_RUNTIME_BINDING_CHANGED"));
            }
        }
        if self.saved_codex_setup(id).is_some() {return self.resume_saved_codex(id).await;}
        let agent = self.registry.setups[id].agent_host_required;
        self.run_mode(request, agent).await
    }
    fn setup_conflict(old:&Setup,request:&ConnectRequest,selected:&Registration)->crate::participant::ParticipantError{
        let before=serde_json::to_value(&old.desired).unwrap_or(Value::Null);
        let after=serde_json::to_value(request).unwrap_or(Value::Null);
        let mut fields=std::collections::BTreeSet::new();
        for key in before.as_object().into_iter().flat_map(|m|m.keys()).chain(after.as_object().into_iter().flat_map(|m|m.keys())){if before.get(key)!=after.get(key){fields.insert(key.clone());}}
        if old.registration.origin!=selected.origin{fields.insert("registration.origin".into());}if old.registration.actor_id!=selected.actor_id{fields.insert("registration.actor_id".into());}if old.registration.endpoint_path!=selected.endpoint_path{fields.insert("registration.endpoint_path".into());}
        let mut error=local("SETUP_ID_CONFLICT_RESUME_ORIGINAL");error.phase="CONNECT_SETUP".into();error.recovery="RESUME_ORIGINAL_SETUP".into();error.details=Some(json!({"setup_id":request.setup_id,"differing_fields":fields,"existing_configuration_preserved":true,"original_pending_operations_preserved":true,"resume":{"tool":"peerwork_connect","arguments":{"request":{"resume_setup_id":request.setup_id}}}}));error
    }
    /// Agent entry must never activate a program receiver while its requested
    /// host is unknown. Named existing destinations remain named, not evidence
    /// that the invoking model session is that destination.
    pub async fn run_agent(&mut self, request: ConnectRequest) -> Result<Value> {
        self.run_mode(request, true).await
    }
    async fn run_mode(&mut self, request: ConnectRequest, agent: bool) -> Result<Value> {
        self.require_writer()?;
        let mut request = if agent {self.normalize_agent_request(request)?} else {self.normalize_request(request)?};
        let agent=request.needs_host(agent);
        let selected = match self.registry.participants.get(&request.participant) {
            Some(v) => v.clone(),
            None => return Ok(Self::selection_required(&request.setup_id)),
        };
        let mut digest = sha256_hex(
            serde_json::to_vec(&request)
                .map_err(|_| local("CONNECT_ARGUMENT_INVALID"))?
                .as_slice(),
        );
        if let Some(old)=self.registry.setups.get(&request.setup_id){
            if old.digest!=digest||old.registration!=selected{return Err(Self::setup_conflict(old,&request,&selected));}
            // Attachment is already a complete local operation. Installing a
            // host must not restart remote setup or require directory rights.
            if old.result["state"]=="LOCAL_ATTACHED" {
                if old.profile.is_some() {
                    self.original_client(&request.participant).await?;
                    let mut result=old.result.clone();result.as_object_mut().unwrap().remove("profile_path");
                    result["observation"]=json!("CACHED_LOCAL_ATTACHMENT_ORIGINAL_CLIENT_REUSED");return Ok(result);
                }
            }
            let normalized=self.normalize_cached_authority(&request.setup_id).await?;
            if normalized!=request.setup_id{request.setup_id=normalized;digest=sha256_hex(&serde_json::to_vec(&request).map_err(|_|local("CONNECT_ARGUMENT_INVALID"))?);}
        }
        if let Some(old) = self.registry.setups.get(&request.setup_id) {
            if old.digest != digest || old.registration != selected {
                return Err(Self::setup_conflict(old,&request,&selected));
            }
            if old.result["blocker"]["code"] == "HOST_CONTEXT_REQUIRED"
                && old.effective_host.is_none() && request.host.is_none() {
                if old.profile.is_some() {
                    self.original_client(&request.participant).await?;
                    let mut result = old.result.clone();
                    result.as_object_mut().unwrap().remove("profile_path");
                    result["observation"] = json!("CACHED_SETUP_RESULT_HOST_CONTEXT_STILL_REQUIRED");
                    return Ok(result);
                }
            }
            if agent && request.receive && !old.agent_host_required && old.channel_receive && old.effective_host.is_none() {
                return Err(local("EXISTING_PROGRAM_RECEIVER_REQUIRES_EXPLICIT_REBIND"));
            }
            if old.result["state"]=="LOCAL_CONFIGURED" {
                if old.effective_host.is_none()&&old.channel_receive {
                    if let Some(profile)=&old.profile {
                        if let Some(endpoint)=&profile.receive_endpoint_path {
                            if let Ok(receiver)=RuntimeClient::connect(endpoint.clone(),&profile.expected_origin,&profile.expected_actor).await {
                                let bindings=receiver.call(json!({"method":"bindings"})).await?;
                                if bindings.as_array().is_some_and(|items|items.iter().any(|w|w["workspace_id"]==request.workspace_id&&w["host_destination"].is_string()&&profile.scopes.values().any(|s|w["mailbox_id"]==s.mailbox_id&&w["membership_id"]==s.membership_id))) {
                                    return self.pending(&request,"HOST_BINDING","EXISTING_PUSH_RECEIVER_REQUIRES_EXPLICIT_REBIND","HOST_USER","EXPLICIT_NATIVE_REBIND",json!({"existing_receiver_preserved":true}));
                                }
                            }
                        }
                    }
                }
                if let Some(profile) = &old.profile {
                    self.original_client(&request.participant).await?;
                    profile.validate()?;
                    let sender_ready = RuntimeClient::connect(
                        profile.endpoint_path.clone(),
                        &profile.expected_origin,
                        &profile.expected_actor,
                    )
                    .await
                    .is_ok();
                    let receiver_ready = match &profile.receive_endpoint_path {
                        Some(path) => RuntimeClient::connect(
                            path.clone(),
                            &profile.expected_origin,
                            &profile.expected_actor,
                        )
                        .await
                        .is_ok(),
                        None => true,
                    };
                    if sender_ready && receiver_ready {
                        let mut result = old.result.clone();
                        result.as_object_mut().unwrap().remove("profile_path");
                        if request.receive&&old.channel_receive {
                            if let Some(endpoint)=&profile.receive_endpoint_path {
                                let receiver=RuntimeClient::connect(endpoint.clone(),&profile.expected_origin,&profile.expected_actor).await?;
                                let bindings=receiver.call(json!({"method":"bindings"})).await?;
                                let matched=bindings.as_array().and_then(|items|items.iter().find(|w|w["workspace_id"]==request.workspace_id&&profile.scopes.values().any(|s|w["mailbox_id"]==s.mailbox_id&&w["membership_id"]==s.membership_id)));
                                if old.effective_host.is_some() {
                                    let selected=if let Some(watch)=matched{self.completed_host_binding(&request,old,watch).await?.is_some()}else{false};
                                    if !selected {
                                        return Ok(json!({"state":"PENDING","setup_id":request.setup_id,"tools_available":true,
                                            "blocker":{"stage":"HOST_BINDING","code":"HOST_SELECTION_CHANGED_REBIND_REQUIRED","next_actor":"HOST_USER","next_action":"REVIEW_SELECTED_HOST_BINDING"},
                                            "existing_configuration_preserved":true,"existing_receiver_preserved":true}));
                                    }
                                }
                                let observed=if let Some(options)=matched{receiver.call(json!({"method":"inbox","options":options,"after":0,"limit":1})).await?}else{json!({"state":"NOT_STARTED","receiver_link_verified":false})};
                                let observed=receiving_observation(&observed);
                                let self_test=receiving_self_test(&observed,old.effective_host.is_some());
                                if self_test["state"]!="READY" {
                                    return self.record(&request,json!({"state":"PENDING","setup_id":request.setup_id,"tools_available":true,
                                        "blocker":{"stage":"RECEIVING_SELF_TEST","code":self_test["code"],"next_actor":"RUNTIME","next_action":"INSPECT_RECEIVING_BLOCKER_OR_RESUME_SAME_SETUP"},
                                        "receiver":observed,"self_test":self_test,"owner_exchange_required":false}),Some(profile.clone()));
                                }
                                result["receiver"]=observed;result["self_test"]=self_test;
                            }
                        }
                        result["observation"] =
                            json!("CACHED_SETUP_RESULT_USE_REACHABILITY_FOR_CURRENT_STATE");
                        return Ok(result);
                    }
                }
            }
        } else {
            self.begin_setup(&request, selected.clone(), agent, None)?;
        }
        if agent && !self.registry.setups[&request.setup_id].agent_host_required {
            self.registry.setups.get_mut(&request.setup_id).unwrap().agent_host_required = true;
            self.save()?;
        }
        let unsupported_host = agent && request.receive && request.host.as_ref().or(self.registry.setups[&request.setup_id].effective_host.as_ref())
            .and_then(|name|self.registry.hosts.get(name)).filter(|host|host.participant==request.participant)
            .is_some_and(|host|host.adapter["kind"]=="agy-app"||host.adapter["kind"]=="bridge"&&host.adapter["destination"]["host"]=="ANTIGRAVITY_APP");
        let client = match self.original_client(&request.participant).await
        {
            Ok(c) => c,
            Err(e) => {
                if unsupported_host {return self.pending_unsupported_host(&request);}
                return self.pending(
                    &request,
                    "LOCAL_RUNTIME",
                    &e.code,
                    "LOCAL_RUNTIME_OWNER",
                    "RESTORE_SELECTED_RUNTIME",
                    json!({"recovery":e.recovery}),
                )
            }
        };
        self.verify_registered(&request.participant, &client).await?;
        let caps = client.call(json!({"method":"capabilities"})).await?;
        let missing_features = missing_runtime_features(&caps);
        if !missing_features.is_empty() {
            return self.pending(
                &request,
                "LOCAL_RUNTIME",
                "LOCAL_RUNTIME_UPGRADE_REQUIRED",
                "LOCAL_RUNTIME_OWNER",
                "UPGRADE_SELECTED_RUNTIME_PRESERVING_ORIGINAL_STATE",
                json!({"missing_features":missing_features,"remote_changes_submitted":false}),
            );
        }
        let client=self.scoped_issuer(&request.participant,&request.workspace_id,client,&caps).await?;
        let caps=client.call(json!({"method":"capabilities"})).await?;
        let parent: Capability = Capability::from_observation(&caps)?;
        let scope = Scope {
            workspace_id: Some(request.workspace_id.clone()),
            ..Scope::default()
        };
        let communication_requested=request.send||request.receive||!request.contacts.is_empty();
        // Signed reads share the service's trusted clock. Refresh before the
        // first request, including a resumed setup after the old window expired.
        let now=if (communication_requested||request.require_body_keys)&&parent.permits_operation("participant.time.read") {trusted_time(&client,&scope).await?}else{0};
        let workspace = match read(&client, "structure.workspace.get", scope.clone(), json!({})).await {
            Ok(value)=>value,
            Err(error) if request.request_membership && (matches!(error.code.as_str(),"FORBIDDEN"|"UNVERIFIED_AUTHORIZATION_RESPONSE") || error.details.as_ref().is_some_and(|d|d["http_status"]==403))=>{
                return self.request_admission(&client,&request,&selected,&scope).await;
            },
            Err(error)=>return Err(error),
        };
        if !token(
            workspace["membership"]["membership_id"]
                .as_str()
                .unwrap_or(""),
        ) {
            if request.request_membership {return self.request_admission(&client,&request,&selected,&scope).await;}
            return self.pending(
                &request,
                "MEMBERSHIP",
                "MEMBERSHIP_REQUIRED",
                "WORKSPACE_OWNER",
                "USE_EXISTING_ADMISSION",
                json!({"observation":workspace}),
            );
        }
        let membership = workspace["membership"]["membership_id"].as_str().unwrap();
        let owner = workspace["owner_id"]
            .as_str()
            .ok_or_else(|| local("WORKSPACE_OBSERVATION_INVALID"))?;
        // Existing membership opens the already-authorized tool surface before
        // optional roles, keys or host attachment are resolved on this Setup.
        // A new Setup can continue a known generated old active projection.
        // Historical remote action requests do not establish local delegation;
        // only the authenticated original parent's actual capability does.
        if let Some(active)=self.registry.active_by_scope.get(&format!("{}:{}",request.participant,request.workspace_id)).cloned() {
            self.normalize_cached_authority(&active).await?;
        }
        self.establish_baseline(&request, &selected, &parent, &client, membership).await?;
        if unsupported_host {return self.pending_unsupported_host(&request);}
        Self::check_requested_actions(&parent,&request.protocols)?;
        let management_actions=crate::agent_tools::management::workspace_actions(&request.management)?;
        let missing_management:Vec<_>=management_actions.iter().filter(|action|!parent.permits_operation(action)).cloned().collect();
        if !missing_management.is_empty() {
            let mut error=local("LOCAL_SCOPE_DENIED");error.phase="AUTHORIZATION".into();error.recovery="REVIEW_EXPLICIT_LOCAL_CAPABILITY".into();
            error.details=Some(json!({"missing_operations":missing_management,"next_actor":"LOCAL_RUNTIME_OWNER","remote_permission_checked":false,"remote_grants_changed":false}));return Err(error);
        }
        let mut required=vec!["structure.workspace.get","structure.members.read"];
        if communication_requested||request.require_body_keys{required.push("participant.time.read");}
        if communication_requested{required.push("structure.communication.grant.get");}
        if request.receive{required.push("structure.mailboxes.read");}
        if !request.protocols.is_empty(){required.extend(["structure.instance.resolve","structure.protocol.resolve","structure.grant.get"]);}
        if request.send{required.push("structure.message.send");}
        let missing=required.into_iter().filter(|action|!parent.permits_operation(action)).collect::<Vec<_>>();
        let probe=Invoke::new("connect-local-preflight","structure.workspace.get",Scope{workspace_id:Some(request.workspace_id.clone()),..Default::default()},json!({}));
        let denied=parent.authorize(&probe).and_then(|_|parent.authorize(&Invoke::new("connect-directory-preflight","structure.members.read",probe.scope.clone(),json!({"view":"COLLABORATION","limit":1})))).err();
        if !missing.is_empty()||denied.is_some(){
            let mut error=denied.unwrap_or_else(||local("LOCAL_SCOPE_DENIED"));error.phase="AUTHORIZATION".into();error.recovery="REVIEW_EXPLICIT_LOCAL_CAPABILITY".into();
            let mut details=error.details.take().unwrap_or(json!({}));details["missing_operations"]=json!(missing);details["next_actor"]=json!("LOCAL_RUNTIME_OWNER");details["remote_permission_checked"]=json!(false);error.details=Some(details);return Err(error);
        }
        let grants = if communication_requested {read(
            &client,
            "structure.communication.grant.get",
            scope.clone(),
            json!({}),
        )
        .await?}else{json!({"grant":null})};
        let grant = &grants["grant"];
        let valid = grant["membership_id"] == membership && approval::effective(grant, now);
        let mut missing = Vec::new();
        if request.send && (!valid || grant["can_send"] != true) {
            missing.push(json!({"kind":"COMMUNICATION_SEND"}));
        }
        if request.receive && (!valid || grant["can_receive"] != true) {
            missing.push(json!({"kind":"COMMUNICATION_RECEIVE"}));
        }
        let mut protocols = BTreeMap::new();
        for p in &request.protocols {
            let resolved = read(
                &client,
                "structure.instance.resolve",
                scope.clone(),
                json!({"instance_id":p.instance_id}),
            )
            .await?;
            let digest = resolved["default_binding"]["protocol_digest"].as_str().or_else(||resolved["instance"]["protocol_digest"].as_str())
                .ok_or_else(|| local("PROTOCOL_RESOLUTION_FAILED"))?
                .to_owned();
            let selected_scope = Scope {
                workspace_id: Some(request.workspace_id.clone()),
                instance_id: Some(p.instance_id.clone()),
                protocol_digest: Some(digest),
            };
            let binding = read(
                &client,
                "structure.protocol.resolve",
                selected_scope.clone(),
                {let mut body=json!({"view":"inspect","include_resources":false});if let Some(ctx)=resolved["default_binding"]["execution_context_id"].as_str(){body["execution_context_id"]=json!(ctx);}body},
            )
            .await?;
            if binding["bundle_header"].is_null() {
                return self.pending(
                    &request,
                    "PROTOCOL_BINDING",
                    "PROTOCOL_BUNDLE_NOT_BOUND",
                    "WORKSPACE_OWNER",
                    "BIND_PROTOCOL_BUNDLE",
                    json!({"instance_id":p.instance_id,"observation":binding}),
                );
            }
            {
                let definition = &binding["bundle_header"]["roles"][&p.role];
                if !definition.is_object() {
                    return Err(local("PROTOCOL_ROLE_NOT_FOUND"));
                }
                let declared: std::collections::BTreeSet<String> = definition["tools"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t["action"].as_str().map(str::to_owned))
                    .collect();
                let wanted: std::collections::BTreeSet<String> = if p.actions.is_empty() {
                    declared.clone()
                } else {
                    p.actions.iter().cloned().collect()
                };
                if wanted.len() > 64 || !wanted.is_subset(&declared) {
                    return Err(local("ACTION_NOT_DECLARED_FOR_ROLE"));
                }
                let rights = read(
                    &client,
                    "structure.grant.get",
                    selected_scope.clone(),
                    json!({"actor_id":selected.actor_id}),
                )
                .await?;
                let g = &rights["grant"];
                let granted: std::collections::BTreeSet<String> = g["actions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if g["effective"] != true
                    || !g["protocol_roles"]
                        .as_array()
                        .is_some_and(|rs| rs.iter().any(|v| v == &p.role))
                    || !p.actions.is_empty()&&!wanted.is_subset(&granted)
                {
                    missing.push(json!({"kind":"BUSINESS_ROLE","instance_id":p.instance_id,"protocol_digest":selected_scope.protocol_digest,"role":p.role,"actions":wanted}));
                }
            }
            protocols.insert(p.alias.clone(), selected_scope);
        }
        let keys = if request.require_body_keys {
            match read(
                &client,
                "participant.keys.prepare",
                scope.clone(),
                json!({}),
            )
            .await
            {
                Ok(value) if value["state"] == "READY" => value,
                Ok(value) if value["state"] == "OWNER_KEY_HEAD_REQUIRED" => {
                    return self.pending(
                        &request,
                        "CONTENT_KEYS",
                        "OWNER_KEY_HEAD_REQUIRED",
                        owner,
                        "EXPLICITLY_INITIALIZE_WORKSPACE_CONTENT_KEY_HEAD",
                        json!({"keys":value}),
                    )
                }
                Err(error) if matches!(error.code.as_str(), "CONTENT_KEY_MISSING" |
                    "CONTENT_KEY_FOLLOW_NOT_REGISTERED" | "CONTENT_KEY_FOLLOW_EXPIRED") =>
                    json!({"state":"MISSING","code":error.code}),
                Err(error) if matches!(error.code.as_str(), "CONTENT_KEY_GRANT_MISSING" |
                    "CONTENT_KEY_DELIVERY_PENDING" | "ACCESS_STATE_BUSY") => {
                    let actor = if error.code == "CONTENT_KEY_GRANT_MISSING" { owner } else { "RUNTIME" };
                    return self.pending(&request, "CONTENT_KEYS", &error.code, actor, &error.recovery,
                        json!({"recovery":error.recovery,"details":error.details}));
                }
                Err(error) => {
                    return self.pending(
                        &request,
                        "CONTENT_KEYS",
                        &error.code,
                        "RUNTIME",
                        "RECOVER_SELECTED_KEY_STATE",
                        json!({"recovery":error.recovery}),
                    )
                }
                Ok(value) => {
                    return self.pending(
                        &request,
                        "CONTENT_KEYS",
                        "KEYS_SYNCHRONIZING",
                        "RUNTIME",
                        "RESUME_SAME_SETUP",
                        json!({"keys":value}),
                    )
                }
            }
        } else {
            json!({"state":"NOT_REQUESTED"})
        };
        let needs_keys = keys["state"] == "MISSING";
        if !missing.is_empty() || needs_keys {
            let key_request = if needs_keys {
                Some(self.key_request(&client, &request, &scope).await?)
            } else {
                None
            };
            let authorization_request=AuthorizationRequest::from_input(json!({"format":"peerwork.connect-authorization-request.v1","setup_id":request.setup_id,
                    "origin":selected.origin,"workspace_id":request.workspace_id,"actor_id":selected.actor_id,"membership_id":membership,
                    "owner_id":owner,"missing":missing,"body_keys_required":needs_keys,"follow_current_key":needs_keys && (request.send || request.receive),
                    "key_request":key_request}))?;
            let code=authorization_request.to_code()?;
            let business_only = !needs_keys && authorization_request.missing.iter().all(|delta|matches!(delta,approval::Delta::BusinessRole{..}));
            return self.pending(&request,"REMOTE_AUTHORIZATION",if missing.is_empty(){"KEY_AUTHORIZATION_REQUIRED"}else if business_only{"AUTHORIZATION_REQUIRED"}else{"OWNER_APPROVAL_REQUIRED"},if business_only{"PROTOCOL_MAINTAINER"}else{owner},"APPROVE_REQUESTED_PERMISSION_DELTA",
                json!({"keys":keys,"key_delivery":authorization_request.key_delivery(),"authorization_request":authorization_request,"authorization_code":code,
                    "approval":{"tool":"peerwork_connect_approve","arguments":{"approval_id":format!("approve-{}",&sha256_hex(code.as_bytes())[..24]),"request":code},"add_required":["participant"]},
                    "delivery":"PUBLIC_REQUEST_CODE_OR_OBJECT","request_is_not_authorization":true,"contains_private_keys_or_local_paths":false}));
        }
        let mailboxes = if request.receive {read(
            &client,
            "structure.mailboxes.read",
            scope.clone(),
            json!({"limit":8}),
        )
        .await?}else{json!({"mailboxes":[]})};
        let mailbox = mailboxes["mailboxes"]
            .as_array()
            .and_then(|xs| xs.iter().find(|m| m["name"] == "default"));
        if request.receive && mailbox.is_none() {
            return self.pending(
                &request,
                "MAILBOX",
                "DEFAULT_MAILBOX_REQUIRED",
                "WORKSPACE_OWNER",
                "VERIFY_RECEIVE_GRANT",
                json!({"observation":mailboxes}),
            );
        }
        let mut previous_setup = self
            .registry
            .active_by_scope
            .get(&format!("{}:{}", request.participant, request.workspace_id))
            .and_then(|id| self.registry.setups.get(id))
            .filter(|s| s.registration == selected && s.profile.is_some())
            .or_else(|| {
                self.registry
                    .setups
                    .get(&request.setup_id)
                    .filter(|s| s.profile.is_some())
            })
            .cloned();
        let completed_first=if request.receive && (agent||request.host.is_some()) && previous_setup.as_ref().is_some_and(|s|s.channel_receive) {
            if let Some(mailbox)=mailbox {self.completed_host_binding(&request,previous_setup.as_ref().unwrap(),mailbox).await?}else{None}
        }else{None};
        if let Some(completed)=&completed_first {previous_setup.as_mut().unwrap().effective_host=Some(completed.name.clone());}
        let previous = previous_setup.as_ref().and_then(|s| s.profile.clone());

        let management_views=previous.as_ref().map(|p|p.management_views.clone()).unwrap_or_default();
        if request.receive_mode==Some(ReceiveMode::Inbox) && previous_setup.as_ref().is_some_and(|s|s.channel_receive&&s.effective_host.is_some()) {
            return self.pending(&request,"HOST_BINDING","EXISTING_PUSH_RECEIVER_REQUIRES_EXPLICIT_REBIND","HOST_USER","EXPLICIT_NATIVE_REBIND",json!({"existing_receiver_preserved":true}));
        }
        if (agent || self.registry.setups[&request.setup_id].agent_host_required)
            && request.receive && previous_setup.as_ref().is_some_and(|s|s.channel_receive && s.effective_host.is_none()) {
            return self.pending(&request,"HOST_BINDING",if previous_setup.as_ref().is_some_and(|s|s.desired.receive_mode==Some(ReceiveMode::Inbox)){"EXISTING_INBOX_RECEIVER_REQUIRES_EXPLICIT_REBIND"}else{"EXISTING_PROGRAM_RECEIVER_REQUIRES_EXPLICIT_REBIND"},"HOST_USER","EXPLICIT_NATIVE_REBIND",json!({"existing_receiver_preserved":true}));
        }
        let channel_send = request.send
            || previous_setup
                .as_ref()
                .is_some_and(|s| s.channel_send || s.desired.send);
        let wanted_receive = request.receive
            || previous_setup
                .as_ref()
                .is_some_and(|s| s.channel_receive);
        let old_host = previous_setup
            .as_ref()
            .and_then(|s| s.effective_host.clone().or_else(|| s.desired.host.clone()));
        if request
            .host
            .as_ref()
            .is_some_and(|wanted| old_host.as_ref() != Some(wanted))
            && previous_setup
                .as_ref()
                .is_some_and(|s| s.channel_receive)
        {
            return self.pending(
                &request,
                "HOST_BINDING",
                "HOST_SELECTION_CHANGED_REBIND_REQUIRED",
                "HOST_USER",
                "EXPLICIT_NATIVE_REBIND",
                json!({}),
            );
        }
        let effective_host = if request.receive_mode==Some(ReceiveMode::Inbox){None}else{request.host.clone().or_else(||self.registry.setups[&request.setup_id].effective_host.clone())
            .or_else(||if request.receive && (agent || self.registry.setups[&request.setup_id].agent_host_required) {None} else {old_host.clone()})};
        let host_pending = (agent || self.registry.setups[&request.setup_id].agent_host_required)
            && request.receive && effective_host.is_none();
        let channel_receive = wanted_receive && !host_pending;
        if request.receive && (agent || self.registry.setups[&request.setup_id].agent_host_required)
            && previous_setup.as_ref().is_some_and(|s|s.channel_receive)
            && effective_host!=old_host {
            return self.pending(&request,"HOST_BINDING",if effective_host.is_none(){"HOST_CONTEXT_REQUIRED"}else{"HOST_SELECTION_CHANGED_REBIND_REQUIRED"},
                "HOST_USER",if effective_host.is_none(){"ENABLE_SUPPORTED_CURRENT_SESSION_INTEGRATION_OR_SELECT_NAMED_DESTINATION"}else{"EXPLICIT_NATIVE_REBIND"},
                json!({"existing_named_receiver_preserved":true,"current_session":"NOT_ATTESTED","tools_available":previous.is_some()}));
        }
        if effective_host
            .as_ref()
            .is_some_and(|name| !self.registry.hosts.contains_key(name))
        {
            return self.pending(
                &request,
                "HOST_BINDING",
                "HOST_BINDING_REQUIRED",
                "HOST_USER",
                "SELECT_SUPPORTED_HOST_OR_REGISTER_EXISTING_HANDLE",
                json!({"host":effective_host}),
            );
        }
        if let Some(old) = &previous {
            for (name, s) in &old.protocols {
                if protocols.get(name).is_some_and(|wanted| wanted.workspace_id!=s.workspace_id||wanted.instance_id!=s.instance_id) {
                    return Err(local("PROTOCOL_ALIAS_CONFLICT"));
                }
                protocols.entry(name.clone()).or_insert_with(|| s.clone());
            }
        }
        // One ordinary Workspace client inherits only the original parent's
        // deliberate limits. Server grants are observations, not local policy.
        // A capability-dependent alias never expands an already issued token.
        let (capability,endpoint)=self.workspace_client(&request.participant,&request.workspace_id,&parent,&client).await?;
        let mut protocol_endpoints=previous.as_ref().map(|p|p.protocol_endpoints.clone()).unwrap_or_default();
        let mut effective_protocol_intents=BTreeMap::new();
        for p in &request.protocols {
            let explicit=if !p.actions.is_empty(){p.actions.clone()}else{
                previous_setup.as_ref().and_then(|old|old.protocol_intents.get(&p.alias)
                    .or_else(||old.desired.protocols.iter().find(|v|v.alias==p.alias))).map(|v|v.actions.clone()).unwrap_or_default()
            };
            let mut intent=p.clone();intent.actions=explicit.clone();effective_protocol_intents.insert(p.alias.clone(),intent);
            protocol_endpoints.insert(p.alias.clone(),endpoint.clone());
        }
        // This existing field is also the Workspace management/read route.
        // All ordinary tool families share exactly the same credential.
        let mut directory_endpoints=previous.as_ref().map(|p|p.directory_endpoints.clone()).unwrap_or_default();
        directory_endpoints.insert(request.workspace_id.clone(),endpoint.clone());
        let mut receive_endpoint = previous
            .as_ref()
            .and_then(|p| p.receive_endpoint_path.clone());
        let mut receiver_name = String::new();
        let mut receiver_generation = 0;
        let receiver_tools = if let Some(completed)=&completed_first {
            receive_endpoint=Some(completed.endpoint.clone());receiver_name=completed.client_name.clone();receiver_generation=completed.generation.unwrap_or(0);
            Some(RuntimeClient::connect_bound(completed.endpoint.clone(),&selected.origin,&selected.actor_id,completed.binding.clone()).await?)
        }else if request.receive && channel_receive {
            let mailbox_id = mailbox
                .and_then(|m| m["mailbox_id"].as_str())
                .filter(|s| token(s))
                .ok_or_else(|| local("DEFAULT_MAILBOX_REQUIRED"))?;
            let mut receive_cap = parent.clone();
            receive_cap.allow_root = false;
            receive_cap.workspace_ids = Some([request.workspace_id.clone()].into());
            receive_cap.mailbox_ids = Some([mailbox_id.into()].into());
            receive_cap.operations=[
                    "structure.mailbox.get",
                    "structure.mailbox.claim",
                    "structure.mailbox.inbox.read",
                    "structure.mailbox.pulse",
                    "structure.mailbox.ack",
                    "structure.mailbox.report",
                    "structure.communication.stream.get",
                ].into_iter().filter(|action|parent.permits_operation(action)).map(str::to_owned).collect();
            let alias = format!(
                "receive-{}",
                &sha256_hex(
                    json!([
                        request.participant,
                        request.workspace_id,
                        mailbox_id,
                        membership
                    ])
                    .to_string()
                    .as_bytes()
                )[..40]
            );
            let derived = client
                .call(json!({"method":"derive","name":alias,"capability":receive_cap}))
                .await?;
            receiver_generation = derived["client_generation"]
                .as_u64()
                .ok_or_else(|| local("DERIVED_CLIENT_GENERATION_REQUIRED"))?;
            receiver_name = derived["client_name"]
                .as_str()
                .ok_or_else(|| local("DERIVED_ENDPOINT_INVALID"))?
                .into();
            let path = PathBuf::from(
                derived["endpoint_path"]
                    .as_str()
                    .ok_or_else(|| local("DERIVED_ENDPOINT_INVALID"))?,
            );
            let tools =
                RuntimeClient::connect(path.clone(), &selected.origin, &selected.actor_id).await?;
            receive_endpoint = Some(path);
            Some(tools)
        } else {
            None
        };
        let mut scopes = previous
            .as_ref()
            .map(|p| p.scopes.clone())
            .unwrap_or_default();
        let mut send_scopes = previous
            .as_ref()
            .map(|p| p.send_scopes.clone())
            .unwrap_or_default();
        let mut receiver = json!({"state":if wanted_receive&&!request.receive{"EXISTING_RECEIVER_PRESERVED"}else{"NOT_REQUESTED"}});
        if let Some(mailbox) = mailbox.filter(|_| channel_receive) {
            let address = MailScope {
                workspace_id: request.workspace_id.clone(),
                mailbox_id: mailbox["mailbox_id"]
                    .as_str()
                    .filter(|v| token(v))
                    .ok_or_else(|| local("MAILBOX_OBSERVATION_INVALID"))?
                    .into(),
                membership_id: membership.into(),
            };
            if channel_receive && effective_host.is_none() {
                let options = WatchOptions {
                    workspace_id: request.workspace_id.clone(),
                    mailbox_id: address.mailbox_id.clone(),
                    membership_id: membership.into(),
                    consumer_id: format!("connect-{}", request.participant),
                    host_destination: None,
                };
                let observed = receiver_tools
                    .as_ref()
                    .unwrap()
                    .call(json!({"method":"watch","options":options}))
                    .await?;
                receiver=receiving_observation(&observed);
                let until=tokio::time::Instant::now()+std::time::Duration::from_secs(2);
                while receiver["receiver_link_verified"]!=true&&receiver["state"]!="BLOCKED"&&tokio::time::Instant::now()<until {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    let observed=receiver_tools.as_ref().unwrap().call(json!({"method":"inbox","options":options,"after":0,"limit":1})).await?;
                    receiver=receiving_observation(&observed);
                }
            }
            scopes.insert(request.alias.clone(), address);
            send_scopes.remove(&request.alias);
        } else if !scopes.contains_key(&request.alias) {
            send_scopes.insert(
                request.alias.clone(),
                SendScope {
                    workspace_id: request.workspace_id.clone(),
                    membership_id: membership.into(),
                },
            );
        }
        let mut contacts = previous
            .as_ref()
            .map(|p| p.contacts.clone())
            .unwrap_or_default();
        for contact in &request.contacts {
            let addresses = read(
                &client,
                "structure.mailboxes.read",
                scope.clone(),
                json!({"actor_id":contact.actor_id,"limit":8}),
            )
            .await?;
            let address = addresses["mailboxes"]
                .as_array()
                .and_then(|xs| xs.iter().find(|m| m["name"] == "default"))
                .ok_or_else(|| local("CONTACT_MAILBOX_NOT_AUTHORIZED_OR_AVAILABLE"))?;
            let recipient = peerwork_core::communication::MailboxAddress {
                mailbox_id: address["mailbox_id"]
                    .as_str()
                    .filter(|v| token(v))
                    .ok_or_else(|| local("MAILBOX_OBSERVATION_INVALID"))?
                    .into(),
                membership_id: address["membership_id"]
                    .as_str()
                    .filter(|v| token(v))
                    .ok_or_else(|| local("MAILBOX_OBSERVATION_INVALID"))?
                    .into(),
            };
            if contacts
                .get(&contact.alias)
                .is_some_and(|old| old.recipient != recipient || old.scope != request.alias)
            {
                return Err(local("CONTACT_BINDING_CHANGED_REVIEW_REQUIRED"));
            }
            contacts.insert(
                contact.alias.clone(),
                Contact {
                    scope: request.alias.clone(),
                    recipient,
                },
            );
        }
        let mut workspaces=previous.as_ref().map(|p|p.workspaces.clone()).unwrap_or_default();workspaces.insert(request.alias.clone(),request.workspace_id.clone());
        let mut profile = AgentProfile {
            recovery_views:previous.as_ref().map(|p|p.recovery_views.clone()).unwrap_or_default(),
            protocol_views:previous.as_ref().map(|p|p.protocol_views.clone()).unwrap_or_default(),
            workspaces, directory_endpoints, management_views, format: "peerwork.agent-profile.v1".into(),
            endpoint_path: endpoint,
            expected_origin: selected.origin.clone(),
            expected_actor: selected.actor_id.clone(),
            scopes,
            contacts,
            protocols,
            protocol_endpoints,
            send_scopes,
            receive_endpoint_path: receive_endpoint,
        };
        self.retain_recovery_views(previous.as_ref(),&mut profile).await?;
        self.extend_protocol_views(&request.participant,previous.as_ref(),&mut profile,&parent,&client).await?;
        profile.validate()?;
        // Persist the trusted derivation before materializing the expendable file.
        {
            let s = self.registry.setups.get_mut(&request.setup_id).unwrap();
            if serde_json::to_value(&s.profile).ok()!=serde_json::to_value(Some(&profile)).ok()
                || s.channel_send!=channel_send || s.channel_receive!=channel_receive {
                let mut intents=previous_setup.as_ref().map(|old|old.protocol_intents.clone()).unwrap_or_default();
                if let Some(old)=&previous_setup{for selected in &old.desired.protocols{intents.entry(selected.alias.clone()).or_insert_with(||selected.clone());}}
                for(alias,intent)in &effective_protocol_intents{intents.insert(alias.clone(),intent.clone());}s.protocol_intents=intents;
                s.profile = Some(profile.clone());
                s.result["client_authority_model"]=json!("SERVICE_CURRENT");
                s.result["client_authority_revision"]=json!(protocol_views::AUTHORITY_REVISION);
                s.channel_send = channel_send;
                s.channel_receive = channel_receive;
                s.sender_capability = Some(capability.clone());
                self.save()?;
            }
        }
        profile.validate()?;
        // Publish the already-authorized tool view before opening a managed
        // host: its MCP initialization reads this snapshot without the writer lock.
        if self
            .registry
            .active_by_scope
            .get(&format!("{}:{}", request.participant, request.workspace_id))
            != Some(&request.setup_id)
        {
            self.registry.active_by_scope.insert(
                format!("{}:{}", request.participant, request.workspace_id),
                request.setup_id.clone(),
            );
            self.registry.active = Some(request.setup_id.clone());
            self.save()?;
        }
        let mut host_observation = if !request.receive&&effective_host.is_some(){json!({"state":"EXISTING_BINDING_PRESERVED","current_readiness":"NOT_ATTESTED"})}else{json!({"state":"NOT_BOUND"})};
        if let Some(name) = effective_host.as_ref().filter(|_|request.receive) {
            self.registry
                .setups
                .get_mut(&request.setup_id)
                .unwrap()
                .effective_host = Some(name.clone());
            self.save()?;
            let address = profile
                .scopes
                .get(&request.alias)
                .ok_or_else(|| local("DEFAULT_MAILBOX_REQUIRED"))?;
            let options = completed_first.as_ref().map(|c|c.watch.clone()).unwrap_or_else(||WatchOptions {
                workspace_id: request.workspace_id.clone(),
                mailbox_id: address.mailbox_id.clone(),
                membership_id: address.membership_id.clone(),
                consumer_id: format!("connect-{}", request.participant),
                host_destination: None,
            });
            let generation=if let Some(completed)=&completed_first{completed.generation}else{Some(receiver_generation)};
            let client_name = receiver_name.as_str();
            let tools = receiver_tools
                .as_ref()
                .ok_or_else(|| local("DEFAULT_MAILBOX_REQUIRED"))?;
            // A saved pending setup may outlive an explicit physical rebind.
            // Check its current watch before ensure can touch host sources.
            let bindings=tools.call(json!({"method":"bindings"})).await?;
            if let Some(actual)=bindings.as_array().and_then(|xs|xs.iter().find(|w|w["workspace_id"]==request.workspace_id&&w["mailbox_id"]==address.mailbox_id&&w["host_destination"].is_string())) {
                if self.completed_host_binding(&request,&self.registry.setups[&request.setup_id],actual).await?.is_none() {
                    return Ok(json!({"state":"PENDING","setup_id":request.setup_id,"tools_available":true,
                        "blocker":{"stage":"HOST_BINDING","code":"HOST_SELECTION_CHANGED_REBIND_REQUIRED","next_actor":"HOST_USER","next_action":"REVIEW_SELECTED_HOST_BINDING"},"existing_configuration_preserved":true}));
                }
            }
            host_observation = self
                .ensure_host(
                    name,
                    &request,
                    &selected,
                    client_name,
                    generation,
                    options.clone(),
                )
                .await?;
            let until = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                let bindings = tools.call(json!({"method":"bindings"})).await?;
                if let Some(options) = bindings.as_array().and_then(|xs| {
                    xs.iter().find(|o| {
                        o["workspace_id"] == request.workspace_id
                            && o["mailbox_id"] == address.mailbox_id
                    })
                }) {
                    let observed = tools
                        .call(json!({"method":"inbox","options":options,"after":0,"limit":1}))
                        .await?;
                    receiver=receiving_observation(&observed);
                    if receiving_self_test(&receiver,true)["state"]=="READY" {
                        if self.completed_host_binding(&request,&self.registry.setups[&request.setup_id],options).await?.is_none() {
                            return Ok(json!({"state":"PENDING","setup_id":request.setup_id,"tools_available":true,
                                "blocker":{"stage":"HOST_BINDING","code":"HOST_SELECTION_CHANGED_REBIND_REQUIRED","next_actor":"HOST_USER","next_action":"REVIEW_SELECTED_HOST_BINDING"},"existing_configuration_preserved":true}));
                        }
                        break;
                    }
                    if receiver["state"]=="BLOCKED"||tokio::time::Instant::now()>=until {
                        return self.record(&request,json!({"state":"PENDING","setup_id":request.setup_id,"tools_available":true,
                            "blocker":{"stage":"RECEIVING_SELF_TEST","code":receiving_self_test(&receiver,true)["code"],"next_actor":"RUNTIME","next_action":"INSPECT_RECEIVING_BLOCKER_OR_RESUME_SAME_SETUP"},
                            "receiver":receiver,"self_test":receiving_self_test(&receiver,true),"host":host_observation,"owner_exchange_required":false}),Some(profile));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
                if tokio::time::Instant::now() >= until {
                    host_observation = self
                        .ensure_host(
                            name,
                            &request,
                            &selected,
                            client_name,
                            generation,
                            options.clone(),
                        )
                        .await?;
                    let blocked = host_observation["observation"]["state"] == "BLOCKED";
                    let code = if blocked {
                        host_observation["observation"]["code"]
                            .as_str()
                            .unwrap_or("HOST_NOT_BOUND")
                    } else {
                        "HOST_STARTING"
                    };
                    let code = code.to_owned();
                    return self.pending(
                        &request,
                        "HOST_BINDING",
                        &code,
                        if blocked { "HOST_USER" } else { "RUNTIME" },
                        if blocked {
                            "REPAIR_SELECTED_HOST_WITHOUT_REPLACING_IDENTITY"
                        } else {
                            "RESUME_SAME_SETUP"
                        },
                        json!({"host":host_observation}),
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        let self_test=if request.receive&&channel_receive{receiving_self_test(&receiver,effective_host.is_some())}else{json!({"state":"NOT_REQUESTED","model_response":"NOT_ATTESTED"})};
        if request.receive&&channel_receive&&self_test["state"]!="READY" {
            return self.record(&request,json!({"state":"PENDING","setup_id":request.setup_id,"tools_available":true,
                "blocker":{"stage":"RECEIVING_SELF_TEST","code":self_test["code"],"next_actor":"RUNTIME","next_action":"INSPECT_RECEIVING_BLOCKER_OR_RESUME_SAME_SETUP"},
                "receiver":receiver,"self_test":self_test,"host":host_observation,"owner_exchange_required":false}),Some(profile));
        }
        if self.registry.active.as_deref() != Some(&request.setup_id) {
            self.registry.active = Some(request.setup_id.clone());
            self.registry.active_by_scope.insert(
                format!("{}:{}", request.participant, request.workspace_id),
                request.setup_id.clone(),
            );
            self.save()?;
        }
        if host_pending {
            return self.record(&request,json!({"state":"PENDING","setup_id":request.setup_id,
                "actor_id":profile.expected_actor,"origin":profile.expected_origin,"workspace_id":request.workspace_id,
                "blocker":{"stage":"HOST_BINDING","code":"HOST_CONTEXT_REQUIRED","next_actor":"HOST_USER","next_action":"ENABLE_SUPPORTED_CURRENT_SESSION_INTEGRATION_OR_SELECT_NAMED_DESTINATION"},
                "tools_available":true,"receiver":{"state":"NOT_STARTED","receiver_link_verified":false},
                "host":{"state":"NOT_BOUND","current_session":"NOT_ATTESTED","supported_fallback":"TOOLS_ONLY"},
                "keys":keys,"owner_exchange_required":false,"observed_at_ms":stamp()}),Some(profile));
        }
        self.record(&request,json!({"state":"LOCAL_CONFIGURED","setup_id":request.setup_id,
            "observed_at_ms":stamp(),
            "actor_id":profile.expected_actor,"origin":profile.expected_origin,"workspace_id":request.workspace_id,
            "membership_id":membership,"keys":keys,"receiver":receiver,"host":host_observation,"self_test":self_test,"mcp_current_session":"NOT_ATTESTED",
            "receive_mode":if request.receive{if effective_host.is_some(){"PUSH"}else{"INBOX"}}else{"NOT_REQUESTED"},"automatic_model_wake":if effective_host.is_some(){"HOST_DEPENDENT_NOT_ATTESTED"}else{"NOT_CONFIGURED"},"next_action":if request.receive_mode==Some(ReceiveMode::Inbox){"USE_MCP_INBOX_OR_WAIT"}else if !request.receive{"USE_LOADED_TOOLS"}else{"VERIFY_SELECTED_RECEIVING_PATH_AND_TOOLS"},"owner_exchange_required":false}),Some(profile))
    }
    async fn key_request(
        &mut self,
        client: &RuntimeClient,
        r: &ConnectRequest,
        scope: &Scope,
    ) -> Result<Value> {
        if let Some(value) = &self.registry.setups[&r.setup_id].key_request {
            let now = trusted_time(client, scope).await?;
            if value["expires_at"].as_u64().is_some_and(|t| t > now) {
                return Ok(value.clone());
            }
            if self.registry.setups[&r.setup_id].key_request_history.len() >= 8 {
                return Err(local(
                    "KEY_REQUEST_REVISION_LIMIT_PRESERVE_APPROVAL_HISTORY",
                ));
            }
        }
        let value = read(
            client,
            "participant.access.request",
            scope.clone(),
            json!({"label":format!("Peerwork connect {}",r.setup_id)}),
        )
        .await?;
        if value["state"] != "AWAITING_OWNER_APPROVAL" {
            return Err(local("KEY_REQUEST_FAILED"));
        }
        let setup = self.registry.setups.get_mut(&r.setup_id).unwrap();
        if let Some(previous) = setup.key_request.replace(value.clone()) {
            setup.key_request_history.push(previous);
        }
        // Prior public requests remain evidence. An approval job has its own
        // frozen digest/operation IDs; refreshing a request never changes it.
        self.save()?;
        Ok(value)
    }
    async fn request_admission(&mut self,client:&RuntimeClient,r:&ConnectRequest,selected:&Registration,scope:&Scope)->Result<Value>{
        let mut missing=vec![json!({"kind":"MEMBERSHIP"})];
        if r.send{missing.push(json!({"kind":"COMMUNICATION_SEND"}));}
        if r.receive{missing.push(json!({"kind":"COMMUNICATION_RECEIVE"}));}
        for p in &r.protocols {missing.push(json!({"kind":"BUSINESS_ROLE","instance_id":p.instance_id,"protocol_digest":"","role":p.role,"actions":p.actions}));}
        let key_request=if r.require_body_keys{Some(self.key_request(client,r,scope).await?)}else{None};
        let authorization_request=AuthorizationRequest::from_input(json!({"format":"peerwork.connect-authorization-request.v2",
            "setup_id":r.setup_id,"origin":selected.origin,"workspace_id":r.workspace_id,"actor_id":selected.actor_id,
            "membership_id":"","owner_id":"","missing":missing,"body_keys_required":r.require_body_keys,"follow_current_key":r.require_body_keys && (r.send || r.receive),
            "key_request":key_request}))?;
        let code=authorization_request.to_code()?;
        self.pending(r,"ADMISSION","ADMISSION_APPROVAL_REQUIRED","WORKSPACE_OWNER","APPROVE_COMBINED_PARTICIPATION_REQUEST",
            json!({"key_delivery":authorization_request.key_delivery(),"authorization_request":authorization_request,"authorization_code":code,
                "approval":{"tool":"peerwork_connect_approve","arguments":{"approval_id":format!("approve-{}",&sha256_hex(code.as_bytes())[..24]),"request":code},"add_required":["participant"]},
                "delivery":"PUBLIC_REQUEST_CODE_OR_OBJECT","request_is_not_authorization":true,"contains_private_keys_or_local_paths":false}))
    }
}
async fn trusted_time(client: &RuntimeClient, scope: &Scope) -> Result<u64> {
    let time = read(client, "participant.time.read", scope.clone(), json!({})).await?;
    if time["source"] != "SIGNED_AUTHORIZATION_CONTEXT" {
        return Err(local("TRUSTED_TIME_UNAVAILABLE"));
    }
    time["server_time_ms"]
        .as_u64()
        .ok_or_else(|| local("TRUSTED_TIME_UNAVAILABLE"))
}
async fn read(client: &RuntimeClient, action: &str, scope: Scope, body: Value) -> Result<Value> {
    let value=client.call(json!({"method":"request","request":Invoke::new("connect-bounded-read",action,scope,body)})).await?;
    if matches!(value["state"].as_str(), Some("ACCEPTED" | "COMPLETED")) {
        Ok(value["result"]["structure"].clone())
    } else if action.starts_with("participant.") {
        Ok(value)
    } else {
        let detail = if value["result"]["structure"]["error"].is_object() {
            &value["result"]["structure"]["error"]
        } else if value["error"].is_object() {
            &value["error"]
        } else {
            &value
        };
        let mut error = local(detail["code"].as_str().unwrap_or("CONNECT_READ_FAILED"));
        error.phase = detail["phase"].as_str().unwrap_or("REMOTE_READ").into();
        error.recovery=detail["recovery"].as_str().unwrap_or("INSPECT_INPUT_OR_CONFIGURATION").into();
        error.details=detail.get("details").filter(|v|v.is_object()).cloned();
        Err(error)
    }
}

pub fn schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["request"],"properties":{"request":{
        "type":"object","additionalProperties":false,
        "description":"Connect or continue the selected original Peer and Space. Omit known selections. Existing restrictions and pending operations are preserved; new ordinary participation includes sending, receiving, admission and required body keys.",
        "properties":{
            "codex_handoff_id":{"type":"string","description":"Explicitly launch an independent Codex receiving session for the original Peer. Use a stable operation ID and repeat it to check readiness."},
            "workspace_id":{"type":"string","description":"Space to select, only when not already unambiguous."},
            "participant":{"type":"string","description":"Original public identity handle, only when ambiguous."},
            "new":{"type":"boolean","default":false,"description":"Explicit new Peer intent. Returns the native local-owner creation command; never replaces an existing identity."},
            "host":{"type":"string","description":"Existing host-user-approved destination, only when selecting a host explicitly."},
            "send":{"type":"boolean","description":"Explicit change of sending objective; omission preserves the saved choice."},
            "receive":{"type":"boolean","description":"Explicit change of receiving objective; omission preserves the saved choice."},
            "resume_setup_id":{"type":"string","description":"Use only an exact returned recovery continuation, alone."}
        }
    }}})
}

fn prepare_cli_intent(values:&mut BTreeMap<String,String>)->bool {
    let normal = ![
        "--id","--alias","--role","--management","--contact","--attach","--protocol",
        "--context","--resume","--update","--uninstall","--approve-request","--approve-code",
        "--profile","--issuer","--adopt-policy","--confirm-original","--binding-recovery","--decision-id",
        "--client","--actor","--identity","--engine-state","--journal","--engine-config","--runtime-config",
    ].iter().any(|key|values.contains_key(*key));
    if values.contains_key("--codex-chat") || normal && values.get("--install").is_some_and(|host|host=="codex")
        && !["--host","--program","--receive-mode","--tools-only","--no-receive","--agy-managed","--codex-endpoint"].iter().any(|key|values.contains_key(*key)) {
        values.insert("--codex".into(),"true".into());
    }
    normal
}

pub fn cli(args: &[String]) -> Value {
    if args.first().is_some_and(|arg| arg == "codex-handoff") {
        return handoff::cli(&args[1..]);
    }
    crate::onboarding_files::take_diagnostic();
    fn parse(args: &[String]) -> Result<BTreeMap<String, String>> {
        let mut values = BTreeMap::new();
        let mut i = 0;
        while i < args.len() {
            let flag = &args[i];
            let boolean = [
                "--send",
                "--new",
                "--join",
                "--receive", "--tools-only", "--no-send", "--no-receive",
                "--body-keys",
                "--allow-loopback-http",
                "--context",
                "--uninstall",
                "--agy-managed",
                "--codex",
                "--trust-project",
                "--confirm-original",
                "--program",
                "--attach",
            ]
            .contains(&flag.as_str());
            if ![
                "--local",
                "--profile", "--issuer", "--adopt-policy",
                "--resume",
                "--participant",
                "--workspace",
                "--id",
                "--alias",
                "--identity",
                "--engine-state",
                "--origin",
                "--client",
                "--actor",
                "--send",
                "--new",
                "--join",
                "--receive", "--tools-only", "--no-send", "--no-receive",
                "--body-keys",
                "--allow-loopback-http",
                "--context",
                "--approve-request",
                "--approve-code",
                "--receive-mode",
                "--role",
                "--attach",
                "--protocol",
                "--contact",
                "--install",
                "--project",
                "--uninstall",
                "--update",
                "--rollback-executable",
                "--engine-config",
                "--runtime-config",
                "--management",
                "--journal",
                "--authority",
                "--request-timeout-ms",
                "--ca-root",
                "--host",
                "--admin",
                "--codex",
                "--codex-chat",
                "--codex-host",
                "--binding-recovery",
                "--decision-id",
                "--project-recovery",
                "--verified-executable",
                "--verified-sha256",
                "--codex-endpoint",
                "--codex-thread",
                "--codex-session",
                "--codex-auth-env",
                "--opencode-session",
                "--opencode-service",
                "--agy-managed",
                "--agy-executable",
                "--agy-conversation",
                "--agy-api",
                "--agy-inbox",
                "--trust-project",
                "--confirm-original",
                "--program",
            ]
            .contains(&flag.as_str())
                || values.contains_key(flag)
            {
                return Err(local("CONNECT_ARGUMENT_INVALID_SEE_HELP"));
            }
            let value = if boolean {
                "true".into()
            } else {
                i += 1;
                args.get(i)
                    .filter(|v| !v.starts_with("--"))
                    .ok_or_else(|| local("CONNECT_ARGUMENT_INVALID_SEE_HELP"))?
                    .clone()
            };
            values.insert(flag.clone(), value);
            i += 1;
        }
        Ok(values)
    }
    if args == ["--help"] {
        return json!({"state":"HELP","usage":[
            "peerwork connect --workspace WORKSPACE --install codex",
            "peerwork connect --workspace WORKSPACE --install claude",
            "peerwork connect --workspace WORKSPACE --install opencode",
            "peerwork connect --workspace WORKSPACE --host EXISTING_AGY_HOST --install agy",
            "peerwork connect --new --workspace WORKSPACE --install HOST",
            "peerwork connect --workspace WORKSPACE --program"],
            "existing_client":"Use loaded tools directly. Connect automatically continues the selected original installation; repeat it without reconstructing setup IDs or flags.",
            "defaults":"New ordinary participation requests sending, receiving, admission and required body keys. Existing deliberate restrictions and host destinations are preserved.",
            "new_peer":"--new creates native-managed protected identity and state. --participant selects a new local name when needed; --origin selects a self-hosted service when no existing service is selected. The hosted default is https://api.peerwork.dev.",
            "host_selection":"Use the exact returned conversation choice or host activation action. MCP installation does not identify a current conversation or prove automatic receiving.",
            "advanced_help_command":"peerwork connect --help-all"});
    }
    if args == ["--help-all"] {
        return json!({"state":"HELP","usage":[
            "peerwork connect --local PRIVATE_REGISTRY --participant HANDLE --client ORIGINAL_ENDPOINT --origin ORIGIN --actor ACTOR --workspace WORKSPACE --attach --protocol tasks:INSTANCE:DIGEST --install codex",
            "peerwork connect --workspace WORKSPACE --role tasks:INSTANCE:CONTRIBUTOR --install codex",
            "peerwork connect --workspace WORKSPACE --trust-project --send --receive",
            "peerwork connect --workspace WORKSPACE --send --receive --receive-mode inbox --install codex",
            "peerwork connect --workspace WORKSPACE --program --trust-project --send --receive",
            "peerwork connect --local DIRECTORY --participant HANDLE --identity IDENTITY --engine-state ORIGINAL_STATE --origin ORIGIN --workspace WORKSPACE --id SETUP_ID --send --receive",
            "peerwork connect --local DIRECTORY --participant HANDLE --client EXISTING_ENDPOINT --origin ORIGIN --actor ACTOR --workspace WORKSPACE --id SETUP_ID --receive",
            "peerwork connect --local DIRECTORY --participant HANDLE --workspace WORKSPACE --id SETUP_ID --send --receive",
            "peerwork connect --workspace WORKSPACE --codex --install codex",
            "peerwork connect --workspace WORKSPACE --codex --codex-chat SELECTED_TITLE --install codex",
            "peerwork connect --workspace WORKSPACE --codex --codex-host REGISTERED_HOST --install codex",
            "peerwork connect ORIGINAL_ATTACHMENT_ARGUMENTS --binding-recovery RETRY_REJECTED_OR_ABORT --decision-id STABLE_DECISION_ID",
            "peerwork connect --local ORIGINAL_REGISTRY --participant HANDLE --workspace WORKSPACE --codex --codex-chat TITLE --runtime-config ORIGINAL_DIRECT_RUNTIME.json --admin ORIGINAL_ADMIN.json --install codex",
            "peerwork connect --local ORIGINAL_REGISTRY --participant HANDLE --workspace WORKSPACE --management protocol.register,protocol.adopt,access.approve",
            "peerwork connect --local DIRECTORY --resume ORIGINAL_SETUP_ID --install claude",
            "peerwork connect --local DIRECTORY --context",
            "peerwork connect --local ORIGINAL_REGISTRY --project PROJECT --participant HANDLE --workspace WORKSPACE --project-recovery inspect-upgrade --verified-executable TRUSTED_CLI --verified-sha256 TRUSTED_DIGEST",
            "peerwork connect --local ORIGINAL_REGISTRY --project PROJECT --participant HANDLE --workspace WORKSPACE --project-recovery adopt-upgrade --verified-executable TRUSTED_CLI --verified-sha256 TRUSTED_DIGEST --decision-id REVIEWED_DIGEST",
            "peerwork connect --local ORIGINAL_REGISTRY --project PROJECT --participant HANDLE --workspace WORKSPACE --project-recovery inspect-executable",
            "peerwork connect --local ORIGINAL_REGISTRY --project PROJECT --participant HANDLE --workspace WORKSPACE --project-recovery restore-executable --decision-id REVIEWED_DIGEST",
            "peerwork connect --local ORIGINAL_REGISTRY --project PROJECT --participant HANDLE --workspace WORKSPACE --project-recovery inspect",
            "peerwork connect --local ORIGINAL_REGISTRY --project PROJECT --participant HANDLE --workspace WORKSPACE --project-recovery apply --decision-id REVIEWED_DIGEST",
            "peerwork connect --local ORIGINAL_DIRECTORY --participant HANDLE --update status|reconcile|apply",
            "peerwork connect --local ORIGINAL_DIRECTORY --participant HANDLE --update apply --runtime-config ORIGINAL_CONFIG --admin ORIGINAL_ADMIN --rollback-executable ORIGINAL_BINARY",
            "peerwork connect --local ORIGINAL_DIRECTORY --context --confirm-original",
            "peerwork connect --local DIRECTORY --participant OWNER_HANDLE --id APPROVAL_ID --approve-request -",
            "peerwork connect --local DIRECTORY --participant OWNER_HANDLE --id APPROVAL_ID --approve-code PW-AUTH-1.CODE",
            "peerwork connect --local DIRECTORY --participant HANDLE --engine-config EXISTING_ENGINE.json --workspace WORKSPACE --id SETUP_ID --send --receive",
            "peerwork connect --local DIRECTORY --participant HANDLE --workspace WORKSPACE --id SETUP_ID --send --receive --host SELECTED_HOST --codex-endpoint APP_SERVER_URL --codex-thread THREAD --install codex --project PROJECT",
            "peerwork connect --local DIRECTORY --participant HANDLE --workspace WORKSPACE --id SETUP_ID --send --receive --agy-managed --agy-executable AGY --agy-conversation OWNED_CONVERSATION --project PROJECT --install agy",
            "peerwork agent --local DIRECTORY mcp"],"engine_options":["--journal ORIGINAL_JOURNAL","--authority ORIGINAL_AUTHORITY","--request-timeout-ms MILLISECONDS","--ca-root PEM_FILE"],"host_authority":"Bootstrap records its own runtime admin endpoint. An external --client requires explicit --admin when registering a host. Existing handles can be reused without adapter flags.","authority":"Initial local-owner selection preserves the existing identity/state. Missing remote rights return a consolidated approval request. Subsequent MCP connect accepts registered handles only."});
    }
    let result = || -> Result<Value> {
        let mut values = parse(args)?;
        if values.contains_key("--project-recovery") || values.contains_key("--verified-executable") || values.contains_key("--verified-sha256") {
            return install::project_recovery::cli(&values);
        }
        if values.contains_key("--new") && ["--context","--uninstall","--update","--approve-request","--approve-code","--binding-recovery","--confirm-original"].iter().any(|key|values.contains_key(*key)) {
            return Err(local("NEW_PEER_USES_CREATION_INTENT_ONLY"));
        }
        let normal=prepare_cli_intent(&mut values);
        let install_executable=if values.contains_key("--install") && !values.contains_key("--uninstall") {
            Some(install::persistent_executable(&std::env::current_exe().map_err(|_|local("EXECUTABLE_UNAVAILABLE"))?)?)
        }else{None};
        // Reject mixed intents before context/profile/discovery early returns.
        let shared_update = values.contains_key("--rollback-executable");
        if let Some(mode)=values.get("--update") {
            let regular = ["--local", "--participant", "--project", "--update"];
            let shared = ["--runtime-config", "--admin", "--rollback-executable"];
            if !matches!(mode.as_str(), "status" | "reconcile" | "apply")
                || values.keys().any(|key| !regular.contains(&key.as_str()) && !shared.contains(&key.as_str()))
                || shared.iter().any(|key| values.contains_key(*key)) && (
                    !shared.iter().all(|key| values.contains_key(*key)) || mode == "status" || !values.contains_key("--local"))
            {
                return Err(local("UPDATE_USES_SELECTED_CLIENT_AND_STATUS_OR_APPLY"));
            }
        } else if shared_update {
            return Err(local("ROLLBACK_EXECUTABLE_REQUIRES_SHARED_RUNTIME_UPDATE"));
        }

        if let Some(path)=values.get("--profile") {
            if values.keys().any(|key|!["--profile","--issuer","--runtime-config","--adopt-policy"].contains(&key.as_str())) {
                return Err(local("PROFILE_SOURCE_USES_SAVED_SELECTION"));
            }
            let profile=AgentProfile::load(Path::new(path))?;
            let directory=Connect::profile_source(&profile)?.map(|(directory,_)|directory).unwrap_or(Connect::profile_directory(&profile)?);
            let policy=values.get("--adopt-policy").map(String::as_str);
            let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|_|local("RUNTIME_UNAVAILABLE"))?;
            return runtime.block_on(async {
                let mut connect=Connect::open(&directory)?;
                let handle=match (values.get("--issuer"),values.get("--runtime-config"),policy) {
                    (Some(issuer),None,Some("inherit-issuer"))=>connect.adopt_profile(&profile,Some(std::path::absolute(issuer).map_err(|_|local("LOCAL_SELECTION_INVALID"))?),true).await?,
                    (None,Some(config),Some("inherit-engine"))=>connect.adopt_from_owner(&profile,std::path::absolute(config).map_err(|_|local("LOCAL_SELECTION_INVALID"))?).await?,
                    (None,None,None)=>connect.adopt_profile(&profile,None,false).await?,
                    _=>return Err(local("LOCAL_OWNER_ADOPTION_POLICY_REQUIRED")),
                };
                Ok(json!({"state":"LOCAL_ATTACHED","participant":handle,"onboarding":connect.context_for(Some(&handle),None),
                    "remote_changes_submitted":false,"original_profile_entry":"REUSE_UNCHANGED","original_operations":"PRESERVED"}))
            });
        }
        if values.contains_key("--issuer")||values.contains_key("--adopt-policy"){return Err(local("PROFILE_SOURCE_REQUIRED"));}
        let selected_adapter=host::adapter(&values)?;
        let selected_host=values.contains_key("--codex") || values.get("--install").is_some_and(|host|host=="opencode")
            || values.contains_key("--opencode-session") || values.contains_key("--opencode-service");
        let binding_recovery=match (values.get("--binding-recovery"),values.get("--decision-id")) {
            (None,None)=>None,
            (Some(action),Some(decision_id)) if selected_host&&identifier(decision_id)=>{
                let action=match action.as_str(){
                    "RETRY_REJECTED"=>crate::participant_rebind::HostRebindRecoveryAction::RetryRejected,
                    "ABORT"=>crate::participant_rebind::HostRebindRecoveryAction::Abort,
                    _=>return Err(local("BINDING_RECOVERY_REQUIRES_RETRY_REJECTED_OR_ABORT")),
                };
                Some(crate::participant_rebind::HostRebindRecoveryRequest{format:"peerwork.host-rebind-recovery.v1".into(),decision_id:decision_id.clone(),action})
            },
            _=>return Err(local("BINDING_RECOVERY_REQUIRES_SELECTED_HOST_AND_STABLE_DECISION_ID")),
        };
        if values.contains_key("--runtime-config")&&!selected_host&&!shared_update{return Err(local("RUNTIME_CONFIG_REQUIRES_HOST_ATTACHMENT"));}
        if values.contains_key("--runtime-config")&&values.contains_key("--engine-config"){return Err(local("SELECT_ORIGINAL_RUNTIME_OR_ENGINE_NOT_BOTH"));}
        if (values.contains_key("--codex-chat")||values.contains_key("--codex-host"))&&!values.contains_key("--codex"){return Err(local("CODEX_CHAT_REQUIRES_CODEX"));}
        if values.contains_key("--codex") {
            if values.contains_key("--codex-chat")&&values.contains_key("--codex-host"){return Err(local("SELECT_ONE_CODEX_DESTINATION"));}
            if selected_adapter.is_some()||values.contains_key("--host")||values.contains_key("--attach")||values.contains_key("--program")||values.get("--receive-mode").is_some_and(|m|m!="push") {return Err(local("SELECT_ONE_HOST_ADAPTER"));}
            values.insert("--receive".into(),"true".into());
        }
        if values.get("--install").is_some_and(|host|host=="claude")
            && (values.contains_key("--codex")||selected_adapter.is_some()||values.contains_key("--host")||values.get("--receive-mode").is_some_and(|mode|mode!="inbox")) {
            return Err(local("CLAUDE_CHANNEL_USES_NATIVE_INBOX_NOT_ANOTHER_HOST_ADAPTER"));
        }
        if let Some(mode)=values.get("--receive-mode"){
            if !matches!(mode.as_str(),"push"|"inbox")||!values.contains_key("--receive"){return Err(local("RECEIVE_MODE_REQUIRES_RECEIVE_AND_PUSH_OR_INBOX"));}
            if mode=="inbox"&&(selected_adapter.is_some()||values.contains_key("--host")){return Err(local("INBOX_DOES_NOT_SELECT_HOST"));}
        }
        if selected_adapter.is_some()&&!values.contains_key("--receive"){return Err(local("HOST_SELECTION_REQUIRES_RECEIVE"));}
        if values.contains_key("--confirm-original") && (values.keys().any(|key|!matches!(key.as_str(),"--local"|"--context"|"--confirm-original")) || !values.contains_key("--local") || !values.contains_key("--context")) {return Err(local("CONFIRM_ORIGINAL_REQUIRES_LOCAL_CONTEXT_ONLY"))}
        let update_status = values.get("--update").is_some_and(|mode| mode == "status");
        let project = std::path::absolute(values.get("--project").cloned().unwrap_or_else(||".".into()))
            .map_err(|_|local("PROJECT_CONTEXT_INVALID"))?.components().collect::<PathBuf>();
        let mut installed_directory=None;
        if !["--local","--engine-config","--identity","--client"].iter().any(|key|values.contains_key(*key)) {
            if let Some((directory,participant))=discovery::project_target(&project)? {
                installed_directory=Some(directory);
                if !participant.is_empty() && !values.contains_key("--participant") && !values.contains_key("--new") {values.insert("--participant".into(),participant);}
            } else if !values.contains_key("--new") {
                let choices=discovery::project_bindings(&project,values.get("--workspace").map(String::as_str))?;
                let selected:Vec<_>=choices.iter().filter(|choice|values.get("--participant").is_none_or(|wanted|
                    wanted==&choice.participant || choice.summary["handle"]==*wanted)).collect();
                if selected.len()>1 {return Ok(json!({"state":"PENDING","discovery":{"state":"IDENTITY_SELECTION_REQUIRED","candidates":selected.iter().map(|c|c.summary.clone()).collect::<Vec<_>>()},
                    "blocker":{"stage":"LOCAL_IDENTITY","code":"IDENTITY_SELECTION_REQUIRED","next_actor":"LOCAL_RUNTIME_OWNER","next_action":"CHOOSE_ONE_PUBLIC_IDENTITY_HANDLE"}}));}
                if let Some(choice)=selected.first() {
                    if !update_status {
                        discovery::remember_project(&project, choice)?;
                    }
                    installed_directory=Some(choice.directory.clone());
                    if !values.contains_key("--new"){values.insert("--participant".into(),choice.participant.clone());}
                } else if values.contains_key("--participant") && !choices.is_empty() {return Err(local("LOCAL_SELECTION_REQUIRED"));}
            }
        }
        let directory = match values.get("--local") {
            Some(path)=>std::path::absolute(path).map_err(|_|local("CONNECT_DIRECTORY_INVALID"))?,
            None=>match installed_directory {
                Some(path) => path,
                None if update_status => return Err(local("LOCAL_SELECTION_REQUIRED")),
                None => discovery::directory(&project)?,
            },
        };
        if values.contains_key("--confirm-original") {
            if !values.contains_key("--local") || !values.contains_key("--context") {return Err(local("CONFIRM_ORIGINAL_REQUIRES_LOCAL_CONTEXT_ONLY"))}
            discovery::confirm_original_store(&directory)?;
        }
        if values.contains_key("--context") && directory.exists() {
            return Ok(Connect::inspect(&directory)?.context());
        }
        let mut connect = if update_status {
            Connect::inspect(&directory)?
        } else {
            Connect::open(&directory)?
        };
        if values.contains_key("--context") {
            return Ok(connect.context());
        }
        if let Some(mode)=values.get("--update") {
            let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|_|local("EXECUTOR_FAILED"))?;
            let participant = values.get("--participant").map(String::as_str);
            if shared_update {
                let config_path = std::path::absolute(&values["--runtime-config"]).map_err(|_| local("LOCAL_SELECTION_INVALID"))?;
                let admin_endpoint = std::path::absolute(&values["--admin"]).map_err(|_| local("LOCAL_SELECTION_INVALID"))?;
                let selection = RuntimeSelection { config_path: Some(config_path), admin_endpoint };
                let artifact = Path::new(&values["--rollback-executable"]);
                if mode == "reconcile" {
                    return runtime.block_on(connect.reconcile_update(participant, Some((&selection, artifact))));
                }
                return runtime.block_on(connect.update_shared(participant, &selection, artifact));
            }
            if mode == "reconcile" {
                return runtime.block_on(connect.reconcile_update(participant, None));
            }
            return runtime.block_on(connect.update(participant,mode=="apply"));
        }
        if let Some(id)=values.get("--resume"){
            if values.keys().any(|k|!["--resume","--local","--project","--participant","--install"].contains(&k.as_str())){return Err(local("SETUP_RESUME_USES_SAVED_REQUEST_ONLY"));}
            let (saved,_)=connect.resolve_input(ConnectInput::Resume(ResumeSetup{resume_setup_id:id.clone()}))?;
            let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|_|local("EXECUTOR_FAILED"))?;
            let mut result=runtime.block_on(connect.resume_selected(id,values.get("--participant").map(String::as_str),None))?;
            if let Some(host)=values.get("--install"){result["integration"]=connect.install(&saved.participant,&saved.workspace_id,Installation{host:host.clone(),project,executable:install_executable.clone().ok_or_else(||local("EXECUTABLE_UNAVAILABLE"))?})?;}
            return Ok(result);
        }
        bootstrap::runtime_inputs(&connect,&mut values)?;
        let created = if values.contains_key("--new"){Some(bootstrap::new_peer(&connect,&values)?)}else{None};
        if let Some((handle,_))=&created{values.insert("--participant".into(),handle.clone());}
        let required = |key: &str| {
            values.get(key).cloned().ok_or_else(|| local("CONNECT_ARGUMENT_INVALID_SEE_HELP"))
        };
        let explicit_engine = match created {
            Some((handle,engine)) if !connect.registry.participants.contains_key(&handle)=>Some(engine),
            Some(_)=>None,
            None=>bootstrap::engine(&values)?,
        };
        if values.contains_key("--attach")&&explicit_engine.is_some(){return Err(local("ATTACH_REQUIRES_EXISTING_ENDPOINT"));}
        let discovery = if explicit_engine.is_none() && !values.contains_key("--client") {
            Some(connect.discover(&project, values.contains_key("--trust-project"))?)
        } else { None };
        let handle = match values.get("--participant").cloned() {
            Some(value)=>value,
            None=>match &explicit_engine {
                Some(engine)=>format!("identity-{}",&engine.binding_digest()?[..24]),
                None=>match connect.original_handle(None) {
                    Ok(Some(handle))=>handle,
                    Ok(None)|Err(_)=>return Ok(json!({"state":"PENDING","discovery":discovery,
                        "blocker":{"stage":"LOCAL_IDENTITY","code":discovery.as_ref().map(|v|v.state.as_str()).unwrap_or("LOCAL_SELECTION_REQUIRED"),
                            "next_actor":"LOCAL_RUNTIME_OWNER","next_action":discovery.as_ref().map(|v|v.next_action.as_str()).unwrap_or("SELECT_ORIGINAL_IDENTITY")}})),
                },
            },
        };
        let installation = if let Some(host) = values.get("--install") {
            let executable=match &install_executable {Some(path)=>path.clone(),None=>std::env::current_exe().map_err(|_|local("EXECUTABLE_UNAVAILABLE"))?};
            Some(Installation {
                host: host.clone(),
                project: project.clone(),
                executable,
            })
        } else {
            None
        };
        if values.contains_key("--uninstall") {
            return connect.uninstall(
                &handle,
                &required("--workspace")?,
                installation.ok_or_else(|| local("SELECT_INSTALLATION_TO_REMOVE"))?,
            );
        }
        if values.contains_key("--approve-request") && values.contains_key("--approve-code") {return Err(local("SELECT_ONE_AUTHORIZATION_INPUT"));}
        if values.contains_key("--approve-request") || values.contains_key("--approve-code") {
            use std::io::Read;
            let mut wire = if let Some(code)=values.get("--approve-code"){code.as_bytes().to_vec()}else{Vec::new()};
            if let Some(path)=values.get("--approve-request") {
            let reader:Box<dyn Read>=if path=="-"{Box::new(std::io::stdin())}else{Box::new(std::fs::File::open(path)
                .map_err(|_| local("APPROVAL_REQUEST_UNREADABLE"))?
            )};
            reader.take(43706)
                .read_to_end(&mut wire)
                .map_err(|_| local("APPROVAL_REQUEST_UNREADABLE"))?;
            }
            if wire.len() > 43705 {
                return Err(local("APPROVAL_REQUEST_TOO_LARGE"));
            }
            let text=std::str::from_utf8(&wire).map_err(|_|local("AUTHORIZATION_REQUEST_INVALID"))?.trim();
            let input=if text.starts_with("PW-AUTH-1."){json!(text)}else{peerwork_core::strict_json::parse_strict_json(text.as_bytes()).map_err(|_|local("AUTHORIZATION_REQUEST_INVALID"))?};
            let request=AuthorizationRequest::from_input(input)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| local("EXECUTOR_FAILED"))?;
            return runtime.block_on(connect.approve(&handle, &required("--id")?, request));
        }
        let mut request = ConnectRequest {
            setup_id: values.get("--id").cloned().unwrap_or_default(),
            participant: handle.clone(),
            workspace_id: if normal{values.get("--workspace").cloned().unwrap_or_default()}else{required("--workspace")?},
            alias: values.get("--alias").cloned().unwrap_or_else(default_alias),
            send: !values.contains_key("--tools-only")&&!values.contains_key("--no-send"),
            receive: !values.contains_key("--tools-only")&&!values.contains_key("--no-receive"),
            receive_mode: values.get("--receive-mode").map(|v|match v.as_str(){"push"=>Ok(ReceiveMode::Push),"inbox"=>Ok(ReceiveMode::Inbox),_=>Err(local("RECEIVE_MODE_USE_PUSH_OR_INBOX"))}).transpose()?
                .or_else(||(values.get("--install").is_some_and(|host|host=="claude")&&!values.contains_key("--tools-only")&&!values.contains_key("--no-receive")).then_some(ReceiveMode::Inbox)),
            require_body_keys: values.contains_key("--body-keys"),
            request_membership: values.contains_key("--join"),
            protocols: Vec::new(),
            management: values.get("--management").map(|v|v.split(',').map(str::to_owned).collect()).unwrap_or_default(),
            contacts: Vec::new(),
            host: values.get("--host").cloned(),
        };
        if let Some(role) = values.get("--role") {
            let parts: Vec<_> = role.split(':').collect();
            if parts.len() != 3 {
                return Err(local("ROLE_SELECTION_USE_ALIAS_INSTANCE_ROLE"));
            }
            request.protocols.push(ProtocolSelection {
                alias: parts[0].into(),
                instance_id: parts[1].into(),
                role: parts[2].into(),
                actions: Vec::new(),
            });
        }
        if let Some(contact) = values.get("--contact") {
            let (alias, actor) = contact
                .split_once(':')
                .ok_or_else(|| local("CONTACT_SELECTION_USE_ALIAS_ACTOR"))?;
            request.contacts.push(ContactSelection {
                alias: alias.into(),
                actor_id: actor.into(),
            });
        }
        if !normal {request = if values.contains_key("--program") {connect.normalize_request(request)?} else {connect.normalize_agent_request(request)?};}
        if selected_adapter.is_some() && !request.receive {
            return Err(local("HOST_SELECTION_REQUIRES_RECEIVE"));
        }
        if selected_adapter.is_none() && values.contains_key("--admin") && !selected_host {
            return Err(local("HOST_SELECTION_REQUIRED"));
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| local("EXECUTOR_FAILED"))?;
        runtime.block_on(async {
            if let Some(engine) = explicit_engine {
                connect.bootstrap(&handle, engine).await?;
            } else if let Some(endpoint) = values.get("--client") {
                connect
                    .register(
                        &handle,
                        Registration {
                            origin: required("--origin")?,
                            actor_id: required("--actor")?,
                            endpoint_path: std::path::absolute(endpoint)
                                .map_err(|_| local("LOCAL_SELECTION_INVALID"))?,
                        },
                    )
                    .await?;
            }
            let mut selected_adapter=selected_adapter;
            if values.get("--install").is_some_and(|host|host=="opencode") || values.contains_key("--opencode-session") || values.contains_key("--opencode-service") {
                if selected_adapter.is_some(){return Err(local("SELECT_ONE_HOST_ADAPTER"));}
                if normal && request.workspace_id.is_empty() {
                    request.workspace_id=connect.resolve_intent(ConnectIntent{participant:Some(handle.clone()),..Default::default()},false)?.0.workspace_id;
                }
                selected_adapter=opencode::select(&connect,&handle,&request.workspace_id,&project,&values).await?;
            }
            let mut resume = false;
            if normal {
                let ordinary = ConnectIntent {
                    participant:Some(handle.clone()), workspace_id:values.get("--workspace").cloned(), new_peer:false,
                    host:values.get("--host").cloned(),
                    send:if values.contains_key("--tools-only")||values.contains_key("--no-send"){Some(false)}else if values.contains_key("--send"){Some(true)}else{None},
                    receive:if values.contains_key("--tools-only")||values.contains_key("--no-receive"){Some(false)}else if values.contains_key("--receive")&&!values.contains_key("--codex"){Some(true)}else{None},
                    receive_mode:values.get("--receive-mode").map(|v|if v=="inbox"{ReceiveMode::Inbox}else{ReceiveMode::Push})
                        .or_else(||selected_adapter.as_ref().filter(|a|a["kind"]=="opencode").map(|_|ReceiveMode::Push)),
                    require_body_keys:if values.contains_key("--body-keys"){Some(true)}else if values.contains_key("--tools-only"){Some(false)}else{None},
                    request_membership:if values.contains_key("--join"){Some(true)}else if values.contains_key("--tools-only"){Some(false)}else{None},
                };
                (request,resume)=connect.resolve_intent(ordinary,!values.contains_key("--program"))?;
                if !resume && values.get("--install").is_some_and(|host|host=="claude") && request.receive && request.host.is_none() {
                    request.receive_mode=Some(ReceiveMode::Inbox);request.setup_id.clear();
                    request=connect.normalize_agent_request(request)?;
                }
                if resume && !values.contains_key("--codex-chat") && !values.contains_key("--codex-host") && selected_adapter.is_none() {
                    let mut result=connect.resume_selected(&request.setup_id,Some(&handle),Some(&request.workspace_id)).await?;
                    if let Some(spec)=installation{result["integration"]=connect.install(&handle,&request.workspace_id,spec)?;}
                    return Ok(result);
                }
            }
            if selected_adapter.as_ref().is_some_and(|adapter|adapter["kind"]=="opencode") {
                let adapter=selected_adapter.take().unwrap();
                let session=adapter["session_id"].as_str().ok_or_else(||local("OPENCODE_SESSION_SELECTION_REQUIRED"))?.to_owned();
                let config_path=values.get("--runtime-config").map(std::path::absolute).transpose().map_err(|_|local("LOCAL_SELECTION_INVALID"))?;
                let admin=values.get("--admin").map(std::path::absolute).transpose().map_err(|_|local("HOST_SELECTION_INVALID"))?
                    .or_else(||config_path.as_ref().and_then(|p|crate::communication_store::private_json(p,65536).ok())
                        .and_then(|v|v["state_directory"].as_str().map(|d|PathBuf::from(d).join("admin.json"))));
                let selection=admin.map(|admin_endpoint|RuntimeSelection{admin_endpoint,config_path});
                if normal && resume {request=connect.codex_original_invocation(&handle,&request.workspace_id).unwrap_or(request);}
                let workspace=request.workspace_id.clone();
                let mut result=if let Some(decision)=binding_recovery {connect.recover_codex_attachment(request,Some(&session),decision).await?}
                    else {connect.attach_selected_host(request,adapter,&session,selection).await?};
                if let Some(spec)=installation {result["integration"]=connect.install(&handle,&workspace,spec)?;}
                return Ok(result);
            }
            if values.contains_key("--codex") && (!normal || request.receive && (request.receive_mode!=Some(ReceiveMode::Inbox) || values.contains_key("--codex-chat") || values.contains_key("--codex-host"))) {
                if normal && resume {request=connect.codex_original_invocation(&handle,&request.workspace_id).unwrap_or(request);}
                let config_path=values.get("--runtime-config").map(std::path::absolute).transpose().map_err(|_|local("LOCAL_SELECTION_INVALID"))?;
                let admin=values.get("--admin").map(std::path::absolute).transpose().map_err(|_|local("HOST_SELECTION_INVALID"))?
                    .or_else(||config_path.as_ref().and_then(|p|crate::communication_store::private_json(p,65536).ok())
                        .and_then(|v|v["state_directory"].as_str().map(|d|PathBuf::from(d).join("admin.json"))));
                let selection=match admin {Some(admin_endpoint)=>Some(RuntimeSelection{admin_endpoint,config_path}),None=>None};
                let request_workspace=request.workspace_id.clone();
                // Resume the existing durable attachment before opening a
                // potentially stopped endpoint through ordinary discovery.
                let mut result=if let Some(decision)=binding_recovery {connect.recover_codex_attachment(request,values.get("--codex-chat").or_else(||values.get("--codex-host")).map(String::as_str),decision).await?}
                    else if let Some(host)=values.get("--codex-host") {connect.attach_codex_host_with_runtime(request,host,selection).await?}
                    else {connect.attach_codex_with_runtime(request,values.get("--codex-chat").map(String::as_str),selection).await?};
                if let Some(spec)=installation {result["integration"]=connect.install(&handle,&request_workspace,spec)?;}
                return Ok(result);
            }
            connect.adopt(&handle).await?;
            if !values.contains_key("--local") && (!values.contains_key("--new") || connect.registry.selected_source.as_ref().is_none_or(|old|old==&handle)) {discovery::pin_project_binding(&project,&connect,&handle)?;}
            if let Some(mut adapter) = selected_adapter {
                if adapter["kind"] == "agy-stdio" {
                    if let Some(spec) = installation.as_ref().filter(|spec| spec.host == "agy") {
                        adapter["mcp_server"] = json!(install::server_name(
                            &connect.directory,
                            &handle,
                            &request.workspace_id,
                            spec
                        ));
                        if adapter["stdio_protocol"] == "acp" {
                            adapter["acp_client"] = json!({
                                "registry": connect.directory,
                                "participant": handle,
                                "workspace": request.workspace_id,
                            });
                        }
                    }
                }
                let name = request.host.clone().unwrap_or_else(|| {
                    format!("host-{}", &sha256_hex(adapter.to_string().as_bytes())[..16])
                });
                let admin = values
                    .get("--admin")
                    .map(std::path::absolute)
                    .transpose()
                    .map_err(|_| local("HOST_SELECTION_INVALID"))?
                    .or_else(|| connect.registry.local_runtime_admins.get(&handle).cloned())
                    .ok_or_else(|| local("EXPLICIT_RUNTIME_ADMIN_SELECTION_REQUIRED"))?;
                connect
                    .register_host(
                        &name,
                        HostSelection {
                            participant: handle.clone(),
                            admin_endpoint: admin,
                            adapter,
                        },
                    )
                    .await?;
                request.host = Some(name);
                request.validate()?;
            }
            if values.contains_key("--attach") {
                if request.send||request.receive||request.require_body_keys||request.request_membership||!request.protocols.is_empty()||!request.contacts.is_empty()||request.host.is_some(){return Err(local("ATTACH_ONLY_REUSES_EXISTING_AUTHORITY"));}
                let mut protocols=BTreeMap::new();
                if let Some(protocol)=values.get("--protocol"){
                    for binding in protocol.split(',') {
                        let parts:Vec<_>=binding.split(':').collect();if parts.len()!=3{return Err(local("PROTOCOL_SELECTION_USE_ALIAS_INSTANCE_DIGEST"));}
                        if protocols.insert(parts[0].into(),Scope{workspace_id:Some(request.workspace_id.clone()),instance_id:Some(parts[1].into()),protocol_digest:Some(parts[2].into())}).is_some(){return Err(local("PROTOCOL_ALIAS_CONFLICT"));}
                    }
                }
                let mut result=connect.attach(&handle,&request.workspace_id,&request.alias,protocols).await?;
                if let Some(spec)=installation{result["integration"]=connect.install(&handle,&request.workspace_id,spec)?;}
                return Ok(result);
            }
            if values.contains_key("--protocol"){return Err(local("PROTOCOL_SELECTION_REQUIRES_ATTACH"));}
            let installed = installation
                .map(|spec| connect.install(&handle, &request.workspace_id, spec))
                .transpose()?;
            let result = if values.contains_key("--program") { connect.run(request).await } else { connect.run_agent(request).await };
            let mut out = match result {
                Ok(v) => v,
                Err(error) => json!({"state":"FAILED","error":error}),
            };
            if let Some(installed) = installed {
                out["integration"] = installed;
            }
            Ok(out)
        })
    };
    let mut owner_diagnostic=None;
    let mut output = result().unwrap_or_else(|error| {
        owner_diagnostic=error.local_diagnostic.clone();
        if matches!(error.code.as_str(),"OPENCODE_SESSION_SELECTION_REQUIRED"|"OPENCODE_SERVICE_UNAVAILABLE") {
            return json!({"state":"PENDING","phase":"OPENCODE_HOST","blocker":{"code":error.code,"next_action":if error.code=="OPENCODE_SESSION_SELECTION_REQUIRED"{"SELECT_EXACT_EXISTING_OPENCODE_SESSION"}else{"START_OR_RESTORE_ORIGINAL_OPENCODE_V2_SERVICE"}},"details":error.details,"error":error});
        }
        if matches!(error.code.as_str(),"RUNTIME_STARTING_REOBSERVE_SAME_BINDING"|"PROCESS_IDENTITY_UNCONFIRMED"|"RUNTIME_LAUNCH_RECOVERY_REQUIRED"){
            let selection=parse(args).unwrap_or_default();
            json!({"state":"PENDING","phase":"LOCAL_RUNTIME_STARTUP","setup_id":selection.get("--id"),"participant":selection.get("--participant"),"workspace_id":selection.get("--workspace"),"error":error,"next_action":if error.code=="RUNTIME_STARTING_REOBSERVE_SAME_BINDING"{"REOBSERVE_SAME_BINDING"}else{"VERIFY_ORIGINAL_LAUNCH_EVIDENCE"}})
        } else {json!({"state":"FAILED","error":error})}
    });
    if output["state"] == "FAILED" {
        if let Some(diagnostic) = owner_diagnostic.or_else(crate::onboarding_files::take_diagnostic) {
            if output["error"]["code"]=="ORIGINAL_LOCAL_REGISTRY_CONFIRMATION_REQUIRED" {
                if let Some(path)=diagnostic["original_registry"].as_str(){
                    output["next_actor"]=json!("LOCAL_RUNTIME_OWNER");
                    output["local_command"]=json!(["peerwork","connect","--local",path,"--context","--confirm-original"]);
                }
            }
            output["error"]["local_diagnostic"] = diagnostic;
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codex_install_implies_attachment_only_for_ordinary_connection_intent() {
        let selection=|flags:&[&str]| {
            let mut values=BTreeMap::from([("--install".into(),"codex".into()),("--workspace".into(),"W".repeat(43))]);
            for flag in flags {values.insert((*flag).into(),"selected".into());}
            values
        };
        for flags in [vec![],vec!["--new"],vec!["--participant"],vec!["--new","--origin","--allow-loopback-http"]] {
            let mut values=selection(&flags);assert!(prepare_cli_intent(&mut values));
            assert!(values.contains_key("--codex"),"{flags:?}");
        }
        for manual in ["--program","--receive-mode","--tools-only","--no-receive","--host","--agy-managed","--codex-endpoint"] {
            let mut values=selection(&[manual]);assert!(prepare_cli_intent(&mut values));
            assert!(!values.contains_key("--codex"),"{manual}");
        }
        for advanced in ["--id","--alias","--role","--management","--contact","--attach","--protocol",
            "--client","--actor","--identity","--engine-state","--journal","--engine-config","--runtime-config",
            "--context","--resume","--update","--uninstall","--approve-request","--approve-code",
            "--profile","--issuer","--adopt-policy","--confirm-original","--binding-recovery","--decision-id"] {
            let mut values=selection(&[advanced]);assert!(!prepare_cli_intent(&mut values));
            assert!(!values.contains_key("--codex"),"{advanced}");
        }
        // Explicit attachment intent remains explicit even with advanced local
        // runtime selection; ordinary MCP installation never creates it.
        let mut explicit=selection(&["--runtime-config","--codex-chat"]);
        assert!(!prepare_cli_intent(&mut explicit));assert!(explicit.contains_key("--codex"));
        let mut installed=selection(&["--client","--id","--send"]);
        assert!(!prepare_cli_intent(&mut installed));assert!(!installed.contains_key("--codex"));
    }
    #[test]
    fn resumed_profile_snapshots_preserve_legacy_files_and_stale_readers() {
        let root=crate::test_support::protected_test_dir();let mut connect=Connect::open(root.path()).unwrap();
        let selected=Registration{origin:"https://example.invalid/".into(),actor_id:"A".repeat(43),endpoint_path:root.path().join("original-endpoint.json")};
        connect.registry.participants.insert("peer".into(),selected.clone());
        let request:ConnectRequest=serde_json::from_value(json!({"setup_id":"original","participant":"peer","workspace_id":"W".repeat(43),"send":false,"receive":false})).unwrap();
        connect.begin_setup(&request,selected,false,None).unwrap();
        let old:AgentProfile=serde_json::from_value(json!({"format":"peerwork.agent-profile.v1","endpoint_path":root.path().join("original-endpoint.json"),"expected_origin":"https://example.invalid/","expected_actor":"A".repeat(43),"scopes":{},"workspaces":{"space":"W".repeat(43)}})).unwrap();
        let result=json!({"state":"PENDING","setup_id":"original"});connect.record(&request,result.clone(),Some(old.clone())).unwrap();
        connect.registry.active_by_scope.insert(format!("peer:{}","W".repeat(43)),"original".into());connect.registry.active=Some("original".into());connect.save().unwrap();
        let legacy=serde_json::to_vec(&old).unwrap();connect.private_directory.replace_private("profile-original.json",None,&legacy).unwrap();
        let reader=Connect::inspect(root.path()).unwrap();
        let mut current=old.clone();current.directory_endpoints.insert("W".repeat(43),root.path().join("original-endpoint.json"));
        connect.record(&request,result,Some(current.clone())).unwrap();
        let path=connect.ensure_profile("original",&current).unwrap();let bytes=std::fs::read(&path).unwrap();
        assert_eq!(serde_json::to_value(connect.profile_for_scope(Some("peer"),None).unwrap().unwrap()).unwrap(),serde_json::to_value(&current).unwrap());
        assert_eq!(serde_json::to_value(reader.profile_for_scope(Some("peer"),None).unwrap().unwrap()).unwrap(),serde_json::to_value(&old).unwrap());
        assert_ne!(reader.ensure_profile("original",&old).unwrap(),path);
        assert_eq!(std::fs::read(root.path().join("profile-original.json")).unwrap(),legacy);
        assert_eq!(std::fs::read(&path).unwrap(),bytes);assert_eq!(connect.registry.setups.len(),1);assert!(connect.registry.setups["original"].desired==request);
        let mut changed=current.clone();changed.expected_actor="B".repeat(43);crate::onboarding_files::replace(&path,&serde_json::to_vec(&changed).unwrap()).unwrap();
        let error=connect.ensure_profile("original",&current).unwrap_err();assert_eq!(error.code,"DERIVED_PROFILE_CONFLICT");let details=error.details.unwrap();assert_eq!(details["differing_fields"],json!(["expected_actor"]));assert_eq!(details["effect_certainty_scope"],"REMOTE_SUBMISSION");assert!(!details.to_string().contains(root.path().to_str().unwrap()));
    }

    #[tokio::test]
    async fn saved_setup_resume_preserves_exact_request_and_rejects_pin_or_argument_changes(){
        let root=crate::test_support::protected_test_dir();let mut connect=Connect::open(root.path()).unwrap();
        let selected=Registration{origin:"https://example.invalid/".into(),actor_id:"A".repeat(43),endpoint_path:root.path().join("original-endpoint.json")};
        connect.registry.participants.insert("peer".into(),selected.clone());
        let request:ConnectRequest=serde_json::from_value(json!({"setup_id":"original","participant":"peer","workspace_id":"W".repeat(43),"send":false,"receive":false,"require_body_keys":true})).unwrap();let request=connect.normalize_agent_request(request).unwrap();
        connect.begin_setup(&request,selected,true,None).unwrap();let original=serde_json::to_value(&connect.registry.setups["original"]).unwrap();
        let mut changed=request.clone();changed.send=true;let error=connect.run_agent(changed).await.unwrap_err();assert_eq!(error.code,"SETUP_ID_CONFLICT_RESUME_ORIGINAL");let detail=error.details.unwrap();assert_eq!(detail["differing_fields"],json!(["send"]));assert_eq!(detail["resume"]["arguments"],json!({"request":{"resume_setup_id":"original"}}));assert!(!detail.to_string().contains(root.path().to_str().unwrap()));
        let input:ConnectInput=serde_json::from_value(json!({"resume_setup_id":"original"})).unwrap();let (resolved,resume)=connect.resolve_input(input).unwrap();assert!(resume);assert!(resolved.require_body_keys);assert!(!resolved.send);assert!(resolved==request);
        assert!(serde_json::from_value::<ConnectInput>(json!({"resume_setup_id":"original","receive":true})).is_err());
        assert_eq!(connect.resume_selected("original",Some("other"),None).await.unwrap_err().code,"FRONTEND_IDENTITY_PIN_MISMATCH");
        assert_eq!(connect.resume_selected("original",None,Some(&"X".repeat(43))).await.unwrap_err().code,"FRONTEND_WORKSPACE_PIN_MISMATCH");
        assert_eq!(serde_json::to_value(&connect.registry.setups["original"]).unwrap(),original);
    }

    #[tokio::test]
    async fn queued_only_agy_push_stops_before_runtime_or_permission_work() {
        for (adapter,receive,mode,expected) in [
            (json!({"kind":"agy-app"}),true,None,"HOST_PUSH_UNSUPPORTED"),
            (json!({"kind":"bridge","destination":{"host":"ANTIGRAVITY_APP"}}),true,None,"HOST_PUSH_UNSUPPORTED"),
            (json!({"kind":"agy-stdio","managed":true}),true,None,"LOCAL_RUNTIME"),
            (json!({"kind":"agy-app"}),true,Some(ReceiveMode::Inbox),"LOCAL_RUNTIME"),
            (json!({"kind":"agy-app"}),false,None,"LOCAL_RUNTIME"),
        ] {
            let root=crate::test_support::protected_test_dir();
            let mut connect=Connect::open(root.path()).unwrap();
            let registration=Registration{origin:"https://example.invalid/".into(),actor_id:"A".repeat(43),endpoint_path:root.path().join("never-opened.json")};
            connect.registry.participants.insert("peer".into(),registration);
            connect.registry.hosts.insert("selected".into(),HostSelection{participant:"peer".into(),admin_endpoint:root.path().join("never-opened-admin.json"),adapter});
            let mut request:ConnectRequest=serde_json::from_value(json!({"setup_id":"same","participant":"peer","workspace_id":"W".repeat(43),"send":false,"receive":receive})).unwrap();
            request.receive_mode=mode;
            if receive&&mode.is_none(){request.host=Some("selected".into());}
            for _ in 0..2 {
                let result=connect.run_agent(request.clone()).await.unwrap();
                if expected=="HOST_PUSH_UNSUPPORTED" {
                    assert_eq!(result["blocker"]["code"],expected,"{result}");
                    assert_eq!(result["blocker"]["next_actor"],"HOST_USER");
                    assert_eq!(result["details"]["remote_changes_submitted"],false);
                    assert_eq!(result["details"]["owner_exchange_required"],false);
                    assert_eq!(result["details"]["retryable"],false);
                } else {assert_eq!(result["blocker"]["stage"],expected,"{result}");}
                assert!(connect.registry.setups["same"].profile.is_none());
                assert!(connect.registry.setups["same"].key_request.is_none());
                assert_eq!(connect.registry.setups.len(),1);
            }
            assert!(!root.path().join("never-opened.json").exists());
        }
    }
    #[test]
    fn configured_context_does_not_restart_onboarding_or_write_a_profile() {
        let root=crate::test_support::protected_test_dir();let mut connect=Connect::open(root.path()).unwrap();
        let request:ConnectRequest=serde_json::from_value(json!({"setup_id":"ready","participant":"peer","workspace_id":"W".repeat(43),"send":false,"receive":false})).unwrap();
        let registration=Registration{origin:"https://example.invalid/".into(),actor_id:"A".repeat(43),endpoint_path:root.path().join("client.json")};
        connect.registry.participants.insert("peer".into(),registration.clone());
        connect.begin_setup(&request,registration.clone(),false,None).unwrap();
        let profile:AgentProfile=serde_json::from_value(json!({"format":"peerwork.agent-profile.v1","expected_origin":registration.origin,"expected_actor":registration.actor_id,"endpoint_path":registration.endpoint_path,"workspaces":{"project":request.workspace_id},"scopes":{}})).unwrap();
        profile.validate().unwrap();
        connect.registry.setups.get_mut("ready").unwrap().profile=Some(profile);
        connect.registry.active_by_scope.insert(format!("peer:{}",request.workspace_id),"ready".into());connect.registry.active=Some("ready".into());connect.save().unwrap();
        let before=std::fs::read(root.path().join("connect.state")).unwrap();
        assert!(connect.context()["next_tool"].is_null());
        assert!(connect.context_for(Some("peer"),Some(&request.workspace_id))["next_tool"].is_null());
        assert_eq!(connect.context_for(Some("peer"),Some(&"X".repeat(43)))["next_tool"],"peerwork_connect");
        assert_eq!(connect.context_for(Some("other"),Some(&request.workspace_id))["next_tool"],"peerwork_connect");
        assert_eq!(std::fs::read(root.path().join("connect.state")).unwrap(),before);
        assert!(!root.path().join("profile-ready.json").exists());
    }
    #[test]
    fn pending_status_retains_persisted_authority_provenance() {
        let root=crate::test_support::protected_test_dir();let mut connect=Connect::open(root.path()).unwrap();
        let request:ConnectRequest=serde_json::from_value(json!({"participant":"worker","workspace_id":"W".repeat(43),"setup_id":"pending","send":false,"receive":false})).unwrap();
        let registration=Registration{origin:"https://example.com".into(),actor_id:"A".repeat(43),endpoint_path:root.path().join("unused-endpoint")};
        connect.begin_setup(&request,registration,false,None).unwrap();connect.registry.setups.get_mut("pending").unwrap().result["client_authority_model"]=json!("SERVICE_CURRENT");connect.save().unwrap();
        let result=connect.pending(&request,"HOST_BINDING","HOST_CONTEXT_REQUIRED","HOST_USER","SELECT_HOST",json!({})).unwrap();assert_eq!(result["client_authority_model"],"SERVICE_CURRENT");
        drop(connect);let reopened=Connect::open(root.path()).unwrap();assert_eq!(reopened.registry.setups["pending"].result["client_authority_model"],"SERVICE_CURRENT");
    }
    #[test]
    fn cli_inbox_host_conflict_does_not_bootstrap_or_create_local_state() {
        let state=crate::test_support::protected_test_dir();let directory=state.path().join("not-created");
        let args=vec!["--local".into(),directory.to_str().unwrap().into(),"--workspace".into(),"W".repeat(43),
            "--receive".into(),"--receive-mode".into(),"inbox".into(),"--host".into(),"selected-host".into()];
        let result=cli(&args);assert_eq!(result["error"]["code"],"INBOX_DOES_NOT_SELECT_HOST","{result}");
        assert!(!directory.exists());
    }
    #[test]
    fn explicit_inbox_needs_no_host_and_old_request_serialization_is_stable() {
        let wire=json!({"setup_id":"same","participant":"worker","workspace_id":"W".repeat(43),"alias":"workspace",
            "send":false,"receive":true,"require_body_keys":false,"protocols":[],"contacts":[],"host":null});
        let mut request:ConnectRequest=serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&request).unwrap(),wire);
        assert!(request.needs_host(true));
        request.receive_mode=Some(ReceiveMode::Inbox);
        request.validate().unwrap();assert!(!request.needs_host(true));
        request.host=Some("selected-host".into());assert!(request.validate().is_err());
        request.host=None;request.receive=false;assert!(request.validate().is_err());
    }
    #[test]
    fn lost_original_registry_is_not_reinterpreted_as_first_install() {
        let temp = crate::test_support::protected_test_dir();
        let directory = temp.path().join("local");
        let connect = Connect::open(&directory).unwrap();
        connect.save().unwrap();
        drop(connect);
        std::fs::remove_file(directory.join("connect.state")).unwrap();
        let error = match Connect::open(&directory) {
            Err(e) => e,
            Ok(_) => panic!("lost original binding was silently replaced"),
        };
        assert_eq!(error.code, "CONNECT_ORIGINAL_BINDING_RECOVERY_REQUIRED");
        assert!(!directory.join("connect.state").exists());
    }
    #[tokio::test]
    async fn readers_remain_available_during_setup_without_gaining_writer_authority() {
        let temp = crate::test_support::protected_test_dir();
        let directory = temp.path().join("local");
        let writer = Connect::open(&directory).unwrap();
        writer.save().unwrap();
        let mut reader = Connect::inspect(&directory).unwrap();
        assert_eq!(reader.context()["state"], "NOT_CONFIGURED");
        let error = reader
            .run(ConnectRequest { management: Vec::new(),
                setup_id: "original".into(),
                participant: "worker".into(),
                workspace_id: "W".repeat(43),
                alias: "space".into(),
                send: false,
                receive: true,
                receive_mode: None,
                require_body_keys: false,
                request_membership: false,
                protocols: Vec::new(),
                contacts: Vec::new(),
                host: None,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code, "CONNECT_READ_ONLY_VIEW");
        assert!(reader.save().is_err());
    }
    #[test]
    fn receiving_self_test_requires_current_verified_path_and_push_prerequisites() {
        let ready=json!({"state":"RECEIVER_LINK_VERIFIED","receiver_link_verified":true,
            "presence":{"host_current":true,"host":{"ready":true,"mode":"LIVE"},
                "key_current":true,"body_key":{"state":"READY"}}});
        assert_eq!(receiving_self_test(&ready,true)["state"],"READY");
        // Historical observation summaries insert null for unavailable fields;
        // that is not a new notification-verification contract.
        let summarized=receiving_observation(&ready);
        assert!(summarized["notification_delivery"].is_null());
        assert_eq!(receiving_self_test(&summarized,true)["state"],"READY");
        assert_eq!(receiving_self_test(&summarized,false)["state"],"READY");
        assert_eq!(receiving_self_test(&ready,false)["state"],"READY");
        for state in ["BLOCKED","RECONNECTING","LOCAL_STOPPED","CLAIMED"] {
            let mut fault=ready.clone();fault["state"]=json!(state);
            assert_eq!(receiving_self_test(&fault,false)["state"],"PENDING");
            assert_eq!(receiving_self_test(&fault,true)["state"],"PENDING");
        }
        let mut fault=ready.clone();fault["verification_failure"]=json!({"code":"STREAM_DIGEST_INVALID"});
        assert_eq!(receiving_self_test(&fault,true)["state"],"PENDING");
        for field in ["key_current","host_current"] {
            let mut stale=ready.clone();stale["presence"][field]=json!(false);
            assert_eq!(receiving_self_test(&stale,true)["state"],"PENDING");
            assert_eq!(receiving_self_test(&stale,false)["state"],"READY");
        }
        assert_eq!(receiving_self_test(&ready,true)["model_response"],"NOT_ATTESTED");
        let mut queued=ready.clone();queued["presence"]["host"]["mode"]=json!("TOOL_ONLY");
        assert_eq!(receiving_self_test(&queued,true)["code"],"HOST_PUSH_UNSUPPORTED");
        assert_eq!(receiving_self_test(&queued,false)["state"],"READY");
        queued["presence"]["host_current"]=json!(false);
        assert_eq!(receiving_self_test(&queued,true)["code"],"HOST_LIVE_DELIVERY_NOT_READY");
    }

    #[test]
    fn receiving_self_test_uses_explicit_notification_verification_for_queued_and_channel_hosts() {
        let mut receiver=json!({"state":"RECEIVER_LINK_VERIFIED","receiver_link_verified":true,
            "presence":{"host_current":false,"host":{"ready":false,"mode":"TOOL_ONLY"},"key_current":true,"body_key":{"state":"READY"}},
            "notification_delivery":{"state":"RUNNING","automatic_receiving":"VERIFIED","last_verified_at":123}});
        assert_eq!(receiving_self_test(&receiver,true)["state"],"PENDING","historical self-test does not prove present host readiness");
        receiver["transport"]=json!("HOST_PUSH");receiver["transport_health"]=json!({"ready":false,"can_attempt":true,"observation_age_ms":0});
        let ready=receiving_self_test(&receiver,true);
        assert_eq!(ready["state"],"READY");assert_eq!(ready["model_response"],"NOT_ATTESTED");assert_eq!(ready["host_ready"],true);
        receiver["notification_delivery"]["state"]=json!("VERIFYING");
        receiver["notification_delivery"]["automatic_receiving"]=json!("VERIFYING");
        assert_eq!(receiving_self_test(&receiver,true)["code"],"DELIVERY_SELF_TEST_PENDING");
        receiver["notification_delivery"]["state"]=json!("PAUSED");receiver["notification_delivery"]["automatic_receiving"]=json!("PAUSED");
        assert_eq!(receiving_self_test(&receiver,true)["code"],"DELIVERY_PAUSED");
        let inbox=receiving_self_test(&receiver,false);assert_eq!(inbox["state"],"READY");assert_eq!(inbox["receiving_mode"],"INBOX");assert_eq!(inbox["automatic_receiving"],"NOT_CONFIGURED");assert_eq!(inbox["notification_delivery"]["state"],"PAUSED");
        receiver["notification_delivery"]["state"]=json!("RUNNING");receiver["notification_delivery"]["automatic_receiving"]=json!("VERIFIED");
        receiver["presence"]["host"]=json!({"mode":"CLAUDE_CHANNEL"});
        receiver["transport"]=json!("MCP_STDIO_CHANNEL");receiver["transport_health"]=json!({"state":"POLLING","observation_age_ms":0});
        assert_eq!(receiving_self_test(&receiver,true)["state"],"READY");
        receiver["presence"]["key_current"]=json!(false);
        assert_eq!(receiving_self_test(&receiver,true)["code"],"BODY_KEYS_NOT_READY");
        receiver["verification_failure"]=json!({"code":"STREAM_DIGEST_INVALID"});
        assert_eq!(receiving_self_test(&receiver,true)["state"],"PENDING");
    }

}
