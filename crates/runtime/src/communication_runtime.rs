//! Resident hosting of the same participant engine used by Rust applications.
//! A credential selects one identity and narrowed scope; administration uses
//! a separate credential. Requests cannot select keys, profiles or state paths.
#[cfg(test)]
#[path = "communication_runtime_tests.rs"]
mod tests;
use crate::communication_local_channel as channel;
#[path = "communication_client.rs"]
mod client;
#[path = "communication_clients.rs"]
mod derived;
#[path = "communication_hosts.rs"]
mod hosts;
#[path = "communication_runtime_rebind.rs"]
mod resident_rebind;
#[path = "communication_runtime_activation.rs"]
mod activation;
use crate::{
    communication_host::{random_token, write_private},
    communication_store::{identifier, private_json},
    participant::{
        Capability, DeliveryReference, Invoke, MigrationSource, ParticipantClient,
        ParticipantConfig, ParticipantError, ProgramWatch, Result, ResultSelection, WatchOptions,
    },
    secure_state::{create_private_state_directory, SecureStateStore},
    KernelCancellationToken,
};
pub use client::RuntimeClient;
pub use crate::notification_delivery::activation::Activation as PresentationActivation;
pub(crate) use hosts::configuration_snapshot as host_configuration_snapshot;
pub(crate) use client::{canonical_binding,validate_binding};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
};

pub(crate) const CONNECT_FEATURES: [&str; 15] = [
    "compact-notifications-v1",
    "participant-connect-v1",
    "derived-client-generation-v1",
    "scoped-host-revocation-v1",
    "original-engine-binding-v1",
    "first-host-rebind-v1",
    "protocol-operation-routing-v1",
    "workspace-collaboration-v1",
    "workspace-event-delivery-v1",
    "workspace-client-authority-v1",
    "host-recovery-diagnostics-v1",
    "notification-redelivery-v1",
    "space-conversation-v1",
    "service-operation-policy-v1",
    "original-namespace-view-v1",
];
fn runtime_features() -> Vec<&'static str> {
    CONNECT_FEATURES.into_iter().chain([
        "host-observation-upload-deadline-v1", "current-delivery-observation-v1", "current-host-delivery-health-v1", "opencode-v2-host-v1", "harness-connection-context-v1", "presentation-activation-v1", "claude-session-activation-v1", "claude-native-auto-attach-v1", "receiving-lifecycle-recovery-v1","compact-handshake-recovery-v1","compact-fallback-backoff-v1",
        crate::delivery_health::PRESENTATION_PRESENCE_FEATURE,
        client::INSTANCE_ROUTING_PREFERENCE,
    ]).collect()
}
const REQUEST_FORMAT: &str = "peerwork.participant-request.v1";
const RESPONSE_FORMAT: &str = "peerwork.participant-response.v1";
const ENDPOINT_FORMAT: &str = "peerwork.participant-endpoint.v1";
const MAX_REQUEST: usize = 512 * 1024;
const MAX_RESPONSE: usize = 32 * 1024 * 1024 + 4096;
const MAX_WIRE_REQUEST: usize = MAX_REQUEST * 2 + 4096;
const MAX_WIRE_RESPONSE: usize = MAX_RESPONSE * 2 + 4096;
const HELLO_FORMAT: &str = "peerwork.participant-hello.v1";
const CHALLENGE_FORMAT: &str = "peerwork.participant-challenge.v1";
const AUTH_FORMAT: &str = "peerwork.participant-auth.v1";
const SEALED_REQUEST: &str = "peerwork.participant-sealed-request.v1";
const SEALED_RESPONSE: &str = "peerwork.participant-sealed-response.v1";
const HANDSHAKE_METHOD: &str = "PARTICIPANT_HANDSHAKE";
const MAX_CONNECTION_REQUESTS: usize = 256;
const MAX_CONNECTIONS: usize = 16;
const MAX_CALLS_PER_CONNECTION: usize = 4;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
// Leave room for a queued legitimate peer while unauthenticated slots expire.
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
fn local(code: &str) -> ParticipantError {
    ParticipantError::local(code, "LOCAL_IPC")
}
fn observation(mut error: ParticipantError) -> ParticipantError {
    error.effect_certainty = "UNKNOWN".into();
    error.recovery = "OBSERVE_OR_RECOVER_ORIGINAL_OPERATION".into();
    error
}
fn defaults_inflight() -> usize {
    4
}
fn defaults_pending() -> usize {
    64
}
fn defaults_bytes() -> usize {
    32 * 1024 * 1024
}
fn notification_view()->String{"fresh".into()}
fn notification_limit()->usize{8}
fn notification_bytes()->usize{16384}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineConfig {
    pub name: String,
    pub origin: String,
    pub expected_actor: String,
    #[serde(default)]
    pub authority: Option<String>,
    pub identity_path: PathBuf,
    pub state_directory: PathBuf,
    #[serde(default)]
    pub journal_path: Option<PathBuf>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    #[serde(default)]
    pub transport: crate::transport::TransportOptions,
    #[serde(default = "defaults_inflight")]
    pub max_inflight: usize,
    #[serde(default = "defaults_pending")]
    pub max_pending: usize,
    #[serde(default = "defaults_bytes")]
    pub max_stored_bytes: usize,
    #[serde(default)]
    pub migration_sources: Vec<MigrationSource>,
}
impl EngineConfig {
    /// Exact configuration provenance, independent of its installation label.
    pub(crate) fn binding_digest(&self) -> Result<String> {
        let mut value = serde_json::to_value(self).map_err(|_| local("ENGINE_CONFIG_INVALID"))?;
        value.as_object_mut().unwrap().remove("name");
        Ok(peerwork_core::crypto::sha256_hex(value.to_string().as_bytes()))
    }
    pub fn load(path: &Path) -> Result<Self> {
        serde_json::from_value(
            private_json(path, 65536).map_err(|_| local("ENGINE_CONFIG_NOT_PRIVATE"))?,
        )
        .map_err(|_| local("ENGINE_CONFIG_INVALID"))
    }
    pub fn participant_config(&self) -> ParticipantConfig {
        let mut options = ParticipantConfig::new(
            &self.origin,
            &self.expected_actor,
            &self.identity_path,
            &self.state_directory,
        );
        if let Some(path) = &self.journal_path {
            options.journal_path = path.clone();
        }
        options.allow_loopback_http = self.allow_loopback_http;
        options.authority = self.authority.clone();
        options.transport = self.transport.clone();
        options.max_inflight = self.max_inflight;
        options.max_pending = self.max_pending;
        options.max_stored_bytes = self.max_stored_bytes;
        options.migration_sources = self.migration_sources.clone();
        options
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub name: String,
    pub engine: String,
    pub capability: Capability,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub format: String,
    pub state_directory: PathBuf,
    pub engines: Vec<EngineConfig>,
    pub clients: Vec<ClientConfig>,
    #[serde(default)]
    pub hosts: Vec<crate::participant_dispatch::HostConfig>,
}
/// A stopped-runtime selection, resolved through the original local client
/// chain. It never creates a replacement namespace or expands a capability.
pub(crate) struct RebindClient {
    pub engine:String,
    pub namespace:String,
    pub capability:Capability,
    pub generation:Option<u64>,
}
const OWNER_PREFIX:&str="connect-owner-";
fn owner_name(engine:&str)->String {format!("{OWNER_PREFIX}{engine}")}
pub(crate) fn rebind_client(config:&RuntimeConfig,name:&str)->Result<RebindClient> {
    let mut roots=config.clients.clone();
    roots.extend(config.engines.iter().map(|engine|ClientConfig{name:owner_name(&engine.name),engine:engine.name.clone(),capability:Capability::service()}));
    derived::resolve_rebind_client(&config.state_directory,&roots,name)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptClient {
    source_binding:Value,
    workspace_ids:BTreeSet<String>,
    alias:String,
    policy:String,
}
pub(crate) fn initial_host_available(config:&RuntimeConfig,target:&crate::participant_dispatch::HostConfig)->Result<()> {
    hosts::initial_host_available(&config.state_directory,&config.hosts,target)
}
#[derive(Clone, Serialize, Deserialize)]
pub struct RuntimeReady {
    pub state: String,
    pub admin_endpoint: PathBuf,
    pub client_endpoints: BTreeMap<String, PathBuf>,
}
#[derive(Clone)]
struct Session {
    name: String,
    token: String,
    generation: Option<u64>,
    client: ParticipantClient,
    watches: Arc<tokio::sync::Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<ProgramWatch>>>>>,
}
struct Runtime {
    notifications: Arc<crate::communication_notifications::Hub>,
    control_address:SocketAddr,
    config:RuntimeConfig,
    rebind_tasks:tokio::sync::Mutex<BTreeMap<String,tokio::task::JoinHandle<()>>>,
    owners: BTreeMap<String, ParticipantClient>,
    engine_bindings: BTreeMap<String, String>,
    sessions: std::sync::RwLock<Vec<Session>>,
    derived: std::sync::Mutex<derived::Clients>,
    cleanup_active: std::sync::Mutex<BTreeSet<String>>,
    directory: PathBuf,
    address: SocketAddr,
    admin_token: String,
    hosts: tokio::sync::Mutex<hosts::Hosts>,
    cancel: KernelCancellationToken,
}

/// Shared by CLI and thin program clients. Business actions remain data
/// discovered from the selected protocol, not another handwritten catalog.
#[derive(Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientRequest {
    Delivery { mode:String, #[serde(default)] options:Option<WatchOptions> },
    PresentationStatus { options:WatchOptions },
    PresentationResume { options:WatchOptions, activation:PresentationActivation },
    NotificationPoll {
        options: WatchOptions,
        #[serde(default)] wait_ms: u64,
        #[serde(default)] activation: Option<PresentationActivation>,
        #[serde(default, skip_serializing_if = "Option::is_none")] session_receiving_verified: Option<bool>,
    },
    NotificationValidate { batch:String, revision:u64, #[serde(default)] options:Option<WatchOptions>, #[serde(default)] activation:Option<PresentationActivation> },
    NotificationObserve { batch:String },
    NotificationRead {
        #[serde(default)] batch:String,
        #[serde(default="notification_view")] view:String,
        #[serde(default)] options:Option<WatchOptions>,
        #[serde(default)] after:u64,
        #[serde(default)] cursor:Option<String>,
        #[serde(default="notification_limit")] limit:usize,
        #[serde(default="notification_bytes")] max_bytes:usize,
    },
    HostStatus,
    Derive {
        name: String,
        capability: Capability,
        #[serde(default)]
        expected_capability: Option<Capability>,
        #[serde(default)]
        source_binding: Option<Value>,
    },
    RevokeDerived {
        name: String,
        expected_binding: String,
    },
    DeliveryStatus {
        options: WatchOptions,
        item: DeliveryReference,
    },
    Watch {
        options: WatchOptions,
    },
    Unwatch {
        options: WatchOptions,
    },
    WatchNext {
        options: WatchOptions,
        wait_ms: u64,
    },
    WaitInbox {
        options: WatchOptions,
        #[serde(default)]
        after: u64,
        limit: usize,
        wait_ms: u64,
    },
    Inbox {
        options: WatchOptions,
        #[serde(default)]
        after: u64,
        limit: usize,
    },
    RecentReply { options: WatchOptions, item: DeliveryReference },
    Consume {
        options: WatchOptions,
        items: Vec<DeliveryReference>,
    },
    Invoke {
        request: Invoke,
        #[serde(default)]
        resolved_request: Option<Invoke>,
        #[serde(default)]
        protocol_route: bool,
        #[serde(default)]
        wait_ms: u64,
    },
    Request {
        request: Invoke,
    },
    ResolveExecution { request:Invoke },
    Operation {
        operation_id: String,
    },
    OperationResult {
        operation_id: String,
        selection: ResultSelection,
    },
    Recover {
        operation_id: String,
    },
    Operations {
        #[serde(default)]
        after: String,
        limit: usize,
    },
    Capabilities,
    Binding,
    Bindings,
}
impl ClientRequest {
    pub(crate) fn parse(value: Value) -> Result<Self> {
        // Non-unit variants use serde's deny_unknown_fields. The only unit
        // variant needs an explicit extra-field check; do not maintain a second
        // handwritten method/field catalog that can diverge from this enum.
        let request: Self =
            serde_json::from_value(value.clone()).map_err(|_| local("CLIENT_REQUEST_INVALID"))?;
        if matches!(request, Self::Capabilities | Self::Bindings | Self::Binding | Self::HostStatus)
            && value.as_object().is_none_or(|o| o.len() != 1)
        {
            return Err(local("CLIENT_REQUEST_INVALID"));
        }
        Ok(request)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    format: String,
    request_id: String,
    request: Value,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    format: String,
    address: SocketAddr,
    token: String,
    access: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    control_address:Option<SocketAddr>,
}
fn control_method(method:&str)->bool{matches!(method,"capabilities"|"binding"|"delivery"|"notification_validate"|"notification_observe"|"presentation_status"|"presentation_resume"|"presentation_activate"|"stop")}
fn equal(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |v, (a, b)| v | (a ^ b)) == 0
}
fn response(id: &str, out: Result<Value>) -> Value {
    match out {
        Ok(value) => json!({"format":RESPONSE_FORMAT,"request_id":id,"ok":true,"value":value}),
        Err(error) => json!({"format":RESPONSE_FORMAT,"request_id":id,"ok":false,"error":error}),
    }
}
impl Runtime {
    fn project_delivery(&self,session:&Session,observation:&mut Value,hosts:&[Value]) {
        let binding=&observation["binding"];let client=&session.client;
        let options:WatchOptions=serde_json::from_value(binding.clone()).expect("validated receiving binding");
        let host=crate::delivery_health::selected_host(binding,hosts,&session.name,session.generation);
        let channel_key=crate::communication_notifications::channel_key(&crate::communication_notifications::owner(client,&options),&options,session.generation);
        let channel=self.notifications.channel_observation(&channel_key);
        let transport=if options.host_destination.is_some(){"HOST_PUSH"}else if channel["state"]=="POLLING"{"MCP_STDIO_CHANNEL"}else{"NATIVE_INBOX"};
        let health=host.as_ref().map(crate::delivery_health::host_observation).unwrap_or_else(||{
            if transport=="MCP_STDIO_CHANNEL"{self.notifications.channel_observation(&channel_key)}
            else{json!({"state":"UNKNOWN","reason":"EXACT_HOST_NOT_OBSERVED"})}
        });
        let current=crate::delivery_health::evaluate(&observation["receiver"],&observation["notification"],transport,&health);
        observation["transport"]=json!(transport);observation["transport_health"]=health;
        observation["target"]=host.as_ref().map(|host|host["target"].clone()).unwrap_or(Value::Null);
        observation["host"]=host.unwrap_or_else(||json!({"state":"UNKNOWN"}));
        observation["current_delivery"]=current.clone();
        observation["receiving_binding"]=json!({"client_name":session.name,"client_generation":session.generation,"namespace":client.local_namespace(),"engine_digest":self.engine_bindings.get(client.state_binding()),"state_binding":client.state_binding()});
        crate::delivery_health::annotate_notification(&mut observation["notification"],&current);
    }

    fn credential(&self, id: &str) -> Option<String> {
        let sessions = self.sessions.read().ok()?;
        std::iter::once(self.admin_token.as_str())
            .chain(sessions.iter().map(|s| s.token.as_str()))
            .find(|key| equal(&channel::key_id(key), id))
            .map(str::to_owned)
    }
    fn adopt_client(&self,request:AdoptClient)->Result<Value> {
        if request.policy!="INHERIT_ENGINE_FOR_WORKSPACES" || request.workspace_ids.is_empty() || request.workspace_ids.len()>8 || request.workspace_ids.iter().any(|ws|!crate::workspace_urls::token(ws)) || !identifier(&request.alias) {
            return Err(local("LOCAL_OWNER_ADOPTION_POLICY_REQUIRED"));
        }
        let sessions=self.sessions.read().map_err(|_|local("CLIENT_REGISTRY_UNAVAILABLE"))?;
        let source=sessions.iter().find(|session| {
            let client=&session.client;
            request.source_binding["actor_id"]==client.actor_id() && request.source_binding["origin"]==client.origin()
                && request.source_binding["state_binding"]==client.state_binding()
                && request.source_binding["namespace"]==client.local_namespace()
                && request.source_binding["client_generation"]==json!(session.generation)
                && request.source_binding["engine_digest"]==json!(self.engine_bindings.get(client.state_binding()))
        }).ok_or_else(||local("ORIGINAL_RUNTIME_BINDING_CHANGED"))?;
        let engine=self.owners.iter().find(|(_,owner)|owner.state_binding()==source.client.state_binding()).map(|(name,_)|name)
            .ok_or_else(||local("HOST_RUNTIME_BINDING_MISMATCH"))?;
        let namespace=source.client.local_namespace().to_owned();
        let parent=sessions.iter().find(|session|session.name==owner_name(engine)).cloned().ok_or_else(||local("LOCAL_OWNER_ISSUER_UNAVAILABLE"))?;
        drop(sessions);
        let mut capability=parent.client.capability().clone();capability.allow_root=false;
        capability.workspace_ids=Some(request.workspace_ids);
        self.derive_client_at(&parent,&request.alias,capability,None,Some(namespace))
    }
    async fn request(self: &Arc<Self>, frame: Frame, credential: &str) -> Value {
        let id = &frame.request_id;
        if frame.format != REQUEST_FORMAT || !identifier(id) {
            return response(id, Err(local("IPC_FRAME_INVALID")));
        }
        if equal(credential, &self.admin_token) {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct AdminRequest {
                method: String,
                #[serde(default)]
                maintenance: bool,
                #[serde(default)]
                config: Option<crate::participant_dispatch::HostConfig>,
                #[serde(default)]
                expected_actor: Option<String>,
                #[serde(default)]
                expected_origin: Option<String>,
                #[serde(default)]
                rebind:Option<crate::participant_rebind::HostRebindRequest>,
                #[serde(default)]
                recovery:Option<crate::participant_rebind::HostRebindRecoveryRequest>,
                #[serde(default)]
                adoption:Option<AdoptClient>,
                #[serde(default)]
                activation:Option<activation::Intent>,
            }
            let value=async{match serde_json::from_value::<AdminRequest>(frame.request){
                Ok(request)if request.method=="presentation_activate" && request.activation.is_some() && request.config.is_none() && request.rebind.is_none() && request.recovery.is_none() && request.adoption.is_none()=>{
                    self.presentation_activate(request.activation.unwrap()).await
                },
                Ok(request)if request.activation.is_some()=>Err(local("ADMIN_COMMAND_INVALID")),
                Ok(request)if request.method=="client_adopt" && request.config.is_none() && request.rebind.is_none() && request.recovery.is_none() && request.adoption.is_some()=>{
                    self.adopt_client(request.adoption.unwrap())
                },
                Ok(request)if request.adoption.is_some()=>Err(local("ADMIN_COMMAND_INVALID")),
                Ok(request)if request.method=="host_rebind"&&request.config.is_none()&&request.rebind.is_some()=>{
                    self.start_resident_rebind(request.rebind.unwrap(),request.recovery).await
                },
                Ok(request)if request.method=="stop"&&request.config.is_none()&&request.rebind.is_none()&&request.recovery.is_none()=>{
                    if !request.maintenance {crate::runtime_startup::disable(&self.directory)?;}
                    Ok(json!({"state":"STOPPING"}))
                },
                Ok(request)if request.method=="status"&&request.config.is_none()&&request.rebind.is_none()&&request.recovery.is_none()=>{
                    let mut engines=Vec::new();for (name,owner) in &self.owners{engines.push(json!({"name":name,"actor_id":owner.actor_id(),"origin":owner.origin(),"state_binding":owner.state_binding(),"engine_digest":self.engine_bindings.get(owner.state_binding()),"metrics":owner.metrics().await?}));}
                    let (clients,generations)=self.client_snapshot()?;
                    let mut receivers=Vec::new();
                    for (name,client) in clients {let bindings=client.watch_bindings().await?;if !bindings.is_empty(){receivers.push(json!({"client":name,"client_generation":generations.get(&name),"actor_id":client.actor_id(),"origin":client.origin(),"state_binding":client.state_binding(),"engine_digest":self.engine_bindings.get(client.state_binding()),"bindings":bindings}));}}
                    let (hosts, host_configurations) = { let hosts = self.hosts.lock().await; (hosts.statuses(), hosts.configurations()) };
                    Ok(json!({"state":"LOCAL_READY","sdk_version":env!("CARGO_PKG_VERSION"),"optional_features":["resident-scope-rebind-v1","source-client-adoption-v1","host-observation-upload-deadline-v1","current-delivery-observation-v1","current-host-delivery-health-v1","automatic-runtime-startup-v1","opencode-v2-host-v1","harness-connection-context-v1","presentation-activation-v1","claude-session-activation-v1", "claude-native-auto-attach-v1","receiving-lifecycle-recovery-v1","compact-handshake-recovery-v1","compact-fallback-backoff-v1"],"engines":engines,"receivers":receivers,"hosts":hosts,"host_configurations":host_configurations,"pending_client_revocations":self.pending_revocation_status()?,"network_or_host_readiness":"NOT_ATTESTED"}))
                },
                Ok(request)if request.method=="host_ensure"&&request.config.is_some()&&request.rebind.is_none()&&request.recovery.is_none()=>{
                    let (clients,generations)=self.client_snapshot()?;
                    let config=request.config.unwrap();
                    if request.expected_actor.is_some()!=request.expected_origin.is_some(){return Err(local("HOST_IDENTITY_PIN_REQUIRED"));}
                    if let Some(actor)=request.expected_actor{
                        let origin=request.expected_origin.unwrap();
                        for source in &config.subscriptions{
                            let client: &ParticipantClient=clients.get(&source.client).ok_or_else(||local("HOST_CLIENT_NOT_FOUND"))?;
                            if client.actor_id()!=actor||client.origin()!=origin{return Err(local("HOST_IDENTITY_OR_ORIGIN_MISMATCH"));}
                        }
                    }
                    self.hosts.lock().await.ensure(config,&clients,&generations,&self.directory,self.cancel.clone()).await
                },_=>Err(local("ADMIN_COMMAND_INVALID")),
            }}.await;
            return response(id, value);
        }
        let session = self.sessions.read().ok().and_then(|sessions| {
            sessions
                .iter()
                .find(|session| equal(&session.token, credential))
                .cloned()
        });
        let Some(session) = session else {
            return response(id, Err(local("IPC_UNAUTHORIZED")));
        };
        let value=async{
            let request=ClientRequest::parse(frame.request)?;
            let client=&session.client;
            match request{
                ClientRequest::Delivery{mode,options}=>{
                    let mut value=self.notifications.control(client,options.as_ref(),&mode).await?;
                    if mode == "pause" && options.as_ref().is_none_or(|watch| watch.host_destination.is_none()) {
                        let observed_at = std::time::Instant::now();
                        for watch in client.watch_bindings().await.unwrap_or_default()
                            .into_iter().filter(|watch| watch.host_destination.is_none()) {
                            self.observe_presentation_presence(client, &watch, false, observed_at).await;
                        }
                    }
                    value["actor_id"]=json!(client.actor_id());value["origin"]=json!(client.origin());
                    if mode=="status" {
                        value["sdk_version"] = json!(env!("CARGO_PKG_VERSION"));
                        let hosts=self.hosts.lock().await.statuses();
                        if let Some(observations)=value["observations"].as_array_mut(){for observed in observations {
                            self.project_delivery(&session,observed,&hosts);
                        }}
                        if let Some(destinations)=value["destinations"].as_array(){
                            let projected=destinations.iter().map(|destination|{
                                let mut destination=destination.clone();
                                let current=value["observations"].as_array().into_iter().flatten().filter(|v|crate::communication_notifications::destination(&serde_json::from_value::<WatchOptions>(v["binding"].clone()).expect("validated watch"))==destination["destination_digest"].as_str().unwrap_or_default())
                                    .map(|v|&v["current_delivery"]).min_by_key(|v|if v["state"]=="READY"{2}else if v["state"]=="BLOCKED"{0}else{1});
                                if let Some(current)=current{crate::delivery_health::annotate_notification(&mut destination,current);}
                                destination
                            }).collect::<Vec<_>>();value["destinations"]=json!(projected);
                        }
                    }
                    if mode=="status"{crate::delivery_health::summarize(&mut value);}
                    Ok(value)
                },
                ClientRequest::PresentationStatus{options}=>self.presentation_status(client,&options).await,
                ClientRequest::PresentationResume{options,activation}=>self.presentation_resume(client,&options,&activation).await,
                ClientRequest::NotificationPoll{options,wait_ms,activation,session_receiving_verified}=>{
                    if options.host_destination.is_some() {
                        return Err(crate::host_recovery_policy::bound_receiver_error("LOCAL_IPC"));
                    }
                    let observed_at = std::time::Instant::now();
                    let admission=self.presentation_admit(client,&options,activation.as_ref()).await?;
                    // Admission already checks the authenticated watch and allows
                    // an unregistered projection only while its source is unmanaged.
                    let report = session_receiving_verified.filter(|_| wait_ms > 0
                        && wait_ms <= crate::delivery_health::PRESENTATION_WAIT_MS);
                    if let Some(verified) = report {
                        let ready = verified && self.notifications.store.status(
                            &crate::communication_notifications::owner(client, &options)
                        ).is_ok_and(|status| status["automatic_receiving"] == "VERIFIED");
                        self.observe_presentation_presence(client, &options, ready, observed_at).await;
                    }
                    let wake=self.notifications.wait_poll(client,&options,wait_ms,&admission).await;
                    if report.is_some() && wake.is_err() {
                        self.observe_presentation_presence(client, &options, false, observed_at).await;
                    }
                    // A completed notification can rearm within the existing
                    // freshness window without publishing an offline/online
                    // transition for every message. Without a new wait its
                    // last observation expires at the service.
                    let wake = wake?;
                    self.presentation_admit(client,&options,activation.as_ref()).await?;
                    let key=crate::communication_notifications::channel_key(&crate::communication_notifications::owner(client,&options),&options,session.generation);
                    self.notifications.note_channel(&key)?;
                    let mut value=match wake{Some((_,wake))=>json!({"state":"NOTIFICATION_DUE","batch":wake.batch,"revision":wake.revision,"attempt":wake.attempt,"self_test":wake.self_test}),None=>json!({"state":"WAITING_NATIVE_INBOX"})};
                    value["source_binding"]=crate::agent_delivery_status::binding(&json!({"actor_id":client.actor_id(),"origin":client.origin(),"receiving_binding":{"client_name":session.name,"client_generation":session.generation,"namespace":client.local_namespace(),"engine_digest":self.engine_bindings.get(client.state_binding()),"state_binding":client.state_binding()}}),&serde_json::to_value(&options).unwrap());
                    Ok(value)
                },
                ClientRequest::NotificationValidate{batch,revision,options,activation}=>{
                    #[cfg(test)]
                    if self.directory.join("fixture-notification-validation-unavailable").is_file() {
                        std::fs::write(self.directory.join("fixture-notification-validation-attempted"), b"").unwrap();
                        return Err(observation(local("IPC_OBSERVATION_TIMEOUT")));
                    }
                    #[cfg(test)]
                    if self.directory.join("fixture-notification-validation-held").is_file() {
                        std::fs::write(self.directory.join("fixture-notification-validation-attempted"), b"").unwrap();
                        while self.directory.join("fixture-notification-validation-held").is_file() {
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    }
                    let allowed=if let Some(options)=options.as_ref() {self.presentation_validate(client,options,activation.as_ref(),&batch,revision).await?}
                    else {if activation.is_some(){return Err(local("PRESENTATION_SOURCE_REQUIRED"));}let allowed=self.notifications.validate(client,&batch,revision).await?;self.presentation_legacy_validate(client).await?;allowed};
                    Ok(json!({"allowed":allowed}))
                },
                ClientRequest::NotificationObserve{batch}=>{
                    let mut value=self.notifications.observe(client,&batch).await?;
                    let options:WatchOptions=serde_json::from_value(value["binding"].clone()).map_err(|_|local("NOTIFICATION_BINDING_CHANGED"))?;
                    let receiver=client.inbox_metadata(&options).await?;
                    let mut observation=json!({"binding":options,"receiver":receiver,"notification":value});
                    self.project_delivery(&session,&mut observation,&self.hosts.lock().await.statuses());
                    value=observation["notification"].take();Ok(value)
                },
                ClientRequest::NotificationRead{batch,view,options,after,cursor,limit,max_bytes}=>self.notifications.read(client,&batch,&view,options.as_ref(),after,cursor.as_deref(),limit,max_bytes).await,
                request @ (ClientRequest::Inbox{..}|ClientRequest::Watch{..}|ClientRequest::WaitInbox{..})=>{
                    let options=match &request{ClientRequest::Inbox{options,..}|ClientRequest::Watch{options}|ClientRequest::WaitInbox{options,..}=>options.clone(),_=>unreachable!()};
                    let mut value=crate::participant_client_tools::call(client,&session.watches,request).await?;
                    value["notification_delivery"]=self.notifications.store.status(&crate::communication_notifications::owner(client,&options))?;
                    let mut observation=json!({"binding":options,"receiver":value,"notification":value["notification_delivery"]});
                    self.project_delivery(&session,&mut observation,&self.hosts.lock().await.statuses());
                    value=observation["receiver"].take();value["current_delivery"]=observation["current_delivery"].take();value["transport"]=observation["transport"].take();value["transport_health"]=observation["transport_health"].take();value["notification_delivery"]=observation["notification"].take();Ok(value)
                },
                ClientRequest::Derive{name,capability,expected_capability,source_binding}=>{
                    let runtime=self.clone();let parent=session.clone();
                    tokio::task::spawn_blocking(move||{
                        if let Some(binding)=source_binding {
                            let namespace=runtime.namespace_source(&parent,&binding)?;
                            runtime.derive_client_at(&parent,&name,capability,expected_capability,Some(namespace))
                        }else{runtime.derive_client(&parent,&name,capability,expected_capability)}
                    }).await.map_err(|_|local("CLIENT_DERIVATION_TASK_FAILED"))?
                },
                ClientRequest::RevokeDerived{name,expected_binding}=>{
                    let runtime=self.clone();let parent=session.clone();
                    let revoked=tokio::task::spawn_blocking(move||runtime.revoke_derived(&parent,&name,&expected_binding)).await.map_err(|_|local("CLIENT_REVOCATION_TASK_FAILED"))??;
                    let count=revoked.as_ref().map_or(0,|job|job.names().len());
                    let(cleaned,cleanup_error)=match revoked {Some(job)=>match self.cleanup_revocation(&job).await{Ok(done)=>(done,None),Err(e)=>(false,Some(e))},None=>(true,None)};
                    Ok(json!({"state":if cleaned{"LOCAL_CLIENTS_REVOKED"}else{"LOCAL_CLIENTS_REVOKED_CLEANUP_PENDING"},"count":count,"receiver_cleanup_pending":!cleaned,"cleanup_error":cleanup_error,"original_operations_retained":true,"remote_rights_revoked":false,"inflight_host_results":"RETAINED"}))
                },
                ClientRequest::HostStatus=>{
                    let hosts=tokio::time::timeout(Duration::from_secs(2),self.hosts.lock()).await.map_err(|_|local("HOST_STATUS_BUSY"))?;
                    let mut values=Vec::new();
                    for mut value in hosts.statuses(){
                        let selected=value["source_bindings"].as_array().map(|bindings|bindings.iter().filter(|b|b["client"]==session.name&&b.get("client_generation").and_then(Value::as_u64)==session.generation).cloned().collect::<Vec<_>>()).unwrap_or_default();
                        if selected.is_empty(){continue;}
                        if let Some(fields)=value.as_object_mut(){fields.retain(|key,_|["state","code","diagnostic","host_observation","delivery_obligations","dispatcher_running","restart_attempt","retry_after_ms","model_response","selection_id","destination_digest","target"].contains(&key.as_str()));}
                        let obligations=value["delivery_obligations"].as_array().map(|items|items.iter().filter(|item|selected.iter().any(|source|source["watch"]["workspace_id"]==item["workspace_id"]&&source["watch"]["mailbox_id"]==item["mailbox_id"])).cloned().collect::<Vec<_>>()).unwrap_or_default();
                        value["source_bindings"]=json!(selected);value["delivery_obligations"]=json!(obligations);values.push(value);
                    }
                    Ok(json!({"hosts":values,"scope":"SELECTED_CLIENT_GENERATION","model_response":"NOT_ATTESTED"}))
                },
                ClientRequest::Capabilities=>{
                    let(capability,policy)=client.capability().observation();
                    Ok(json!({"format":"peerwork.participant-capability.v1","sdk_version":env!("CARGO_PKG_VERSION"),"actor_id":client.actor_id(),"origin":client.origin(),"capability":capability,"operation_policy":policy,"admin":false,"maturity":"EXPERIMENTAL","features":runtime_features()}))
                },
                ClientRequest::Binding=>Ok(json!({"format":"peerwork.local-engine-binding.v1","actor_id":client.actor_id(),"origin":client.origin(),"state_binding":client.state_binding(),"engine_digest":self.engine_bindings.get(client.state_binding()),"namespace":client.local_namespace(),"client_generation":session.generation,"client_name":session.name,"features":runtime_features()})),
                request=>crate::participant_client_tools::call(client,&session.watches,request).await,
            }
        }.await;
        response(id, value)
    }
}
async fn read_frame<R: tokio::io::AsyncBufRead + Unpin>(
    read: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    loop {
        let available = read
            .fill_buf()
            .await
            .map_err(|_| local("IPC_DISCONNECTED"))?;
        if available.is_empty() {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(local("IPC_FRAME_INCOMPLETE"))
            };
        }
        let end = available.iter().position(|b| *b == b'\n').map(|n| n + 1);
        let count = end.unwrap_or(available.len());
        if bytes.len() + count > limit {
            return Err(local("IPC_FRAME_TOO_LARGE"));
        }
        bytes.extend_from_slice(&available[..count]);
        read.consume(count);
        if end.is_some() {
            return Ok(Some(bytes));
        }
    }
}
async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(write: &mut W, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| local("IPC_RESPONSE_INVALID"))?;
    if bytes.len() > MAX_WIRE_RESPONSE {
        return Err(local("IPC_RESPONSE_TOO_LARGE"));
    }
    bytes.push(b'\n');
    tokio::time::timeout(Duration::from_secs(3), write.write_all(&bytes))
        .await
        .map_err(|_| local("IPC_WRITE_TIMEOUT"))?
        .map_err(|_| local("IPC_DISCONNECTED"))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    format: String,
    key_id: String,
    client_nonce: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedFrame {
    format: String,
    payload: String,
}
pub(crate) struct Authenticated {
    credential: String,
    method: String,
}
fn opaque_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}
async fn accept_handshake<R: tokio::io::AsyncBufRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    read: &mut R,
    write: &mut W,
    runtime: &Runtime,
) -> Result<Authenticated> {
    let wire = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(read, 4096))
        .await
        .map_err(|_| local("IPC_HANDSHAKE_TIMEOUT"))??
        .ok_or_else(|| local("IPC_DISCONNECTED"))?;
    let hello: Hello = serde_json::from_value(
        peerwork_core::strict_json::parse_strict_json(&wire)
            .map_err(|_| local("IPC_UNAUTHORIZED"))?,
    )
    .map_err(|_| local("IPC_UNAUTHORIZED"))?;
    if hello.format != HELLO_FORMAT
        || !opaque_token(&hello.key_id)
        || !opaque_token(&hello.client_nonce)
    {
        return Err(local("IPC_UNAUTHORIZED"));
    }
    let credential = runtime
        .credential(&hello.key_id)
        .ok_or_else(|| local("IPC_UNAUTHORIZED"))?
        .to_string();
    let nonce = random_token().map_err(|_| local("ENTROPY_UNAVAILABLE"))?;
    // The challenge is authenticated before the client sends private data.
    let proof = channel::response_bounded(
        &credential,
        HANDSHAKE_METHOD,
        &wire,
        &json!({"format":CHALLENGE_FORMAT,"client_nonce":hello.client_nonce,"server_nonce":nonce}),
        4096,
    )
    .map_err(|_| local("IPC_CHANNEL_INVALID"))?;
    write_frame(write, &json!({"format":CHALLENGE_FORMAT,"payload":proof})).await?;
    let confirmation = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(read, 16384))
        .await
        .map_err(|_| local("IPC_HANDSHAKE_TIMEOUT"))??
        .ok_or_else(|| local("IPC_DISCONNECTED"))?;
    let confirmation: SealedFrame = serde_json::from_value(
        peerwork_core::strict_json::parse_strict_json(&confirmation)
            .map_err(|_| local("IPC_UNAUTHORIZED"))?,
    )
    .map_err(|_| local("IPC_UNAUTHORIZED"))?;
    if confirmation.format != AUTH_FORMAT {
        return Err(local("IPC_UNAUTHORIZED"));
    }
    let proof = channel::open_request_bounded(
        &credential,
        &format!("PARTICIPANT_AUTH:{nonce}"),
        confirmation.payload.as_bytes(),
        4096,
    )
    .map_err(|_| local("IPC_UNAUTHORIZED"))?;
    if proof != json!({"format":AUTH_FORMAT,"client_nonce":hello.client_nonce,"server_nonce":nonce})
    {
        return Err(local("IPC_UNAUTHORIZED"));
    }
    Ok(Authenticated {
        credential,
        method: format!("PARTICIPANT_RPC:{nonce}"),
    })
}
pub(crate) async fn client_handshake(
    stream: &mut BufReader<TcpStream>,
    credential: &str,
) -> Result<Authenticated> {
    // Confirmation and the sealed request are separate small frames. Do not
    // let Nagle wait for a delayed ACK between authenticated local messages.
    stream
        .get_ref()
        .set_nodelay(true)
        .map_err(|_| local("IPC_CHANNEL_INVALID"))?;
    let nonce = random_token().map_err(|_| local("ENTROPY_UNAVAILABLE"))?;
    let hello =
        json!({"format":HELLO_FORMAT,"key_id":channel::key_id(credential),"client_nonce":nonce});
    // Newline is part of the exact challenge transcript on both ends.
    let wire = serde_json::to_string(&hello).map_err(|_| local("IPC_FRAME_INVALID"))? + "\n";
    write_frame(stream.get_mut(), &hello).await?;
    let reply = tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, read_frame(stream, 16384))
        .await
        .map_err(|_| local("IPC_HANDSHAKE_TIMEOUT"))??
        .ok_or_else(|| local("IPC_DISCONNECTED"))?;
    let reply: SealedFrame = serde_json::from_value(
        peerwork_core::strict_json::parse_strict_json(&reply)
            .map_err(|_| local("IPC_PEER_UNVERIFIED"))?,
    )
    .map_err(|_| local("IPC_PEER_UNVERIFIED"))?;
    if reply.format != CHALLENGE_FORMAT {
        return Err(local("IPC_PEER_UNVERIFIED"));
    }
    let proof = channel::open_response_bounded(
        credential,
        HANDSHAKE_METHOD,
        wire.as_bytes(),
        reply.payload.as_bytes(),
        4096,
    )
    .map_err(|_| local("IPC_PEER_UNVERIFIED"))?;
    let server = proof["server_nonce"]
        .as_str()
        .filter(|n| opaque_token(n))
        .ok_or_else(|| local("IPC_PEER_UNVERIFIED"))?;
    if proof["format"] != CHALLENGE_FORMAT || proof["client_nonce"] != nonce {
        return Err(local("IPC_PEER_UNVERIFIED"));
    }
    let confirmation = channel::request_bounded(
        credential,
        &format!("PARTICIPANT_AUTH:{server}"),
        &json!({"format":AUTH_FORMAT,"client_nonce":nonce,"server_nonce":server}),
        4096,
    )
    .map_err(|_| local("IPC_CHANNEL_INVALID"))?;
    write_frame(
        stream.get_mut(),
        &json!({"format":AUTH_FORMAT,"payload":confirmation}),
    )
    .await?;
    Ok(Authenticated {
        credential: credential.into(),
        method: format!("PARTICIPANT_RPC:{server}"),
    })
}
pub(crate) fn encode_request(
    auth: &Authenticated,
    id: &str,
    request: Value,
) -> Result<(Value, String)> {
    let payload = channel::request_bounded(
        &auth.credential,
        &auth.method,
        &json!({"format":REQUEST_FORMAT,"request_id":id,"request":request}),
        MAX_REQUEST,
    )
    .map_err(|_| local("IPC_FRAME_TOO_LARGE"))?;
    Ok((json!({"format":SEALED_REQUEST,"payload":payload}), payload))
}
fn decode_request(auth: &Authenticated, wire: &[u8]) -> Result<(Frame, String)> {
    let outer: SealedFrame = serde_json::from_value(
        peerwork_core::strict_json::parse_strict_json(wire)
            .map_err(|_| local("IPC_FRAME_INVALID"))?,
    )
    .map_err(|_| local("IPC_FRAME_INVALID"))?;
    if outer.format != SEALED_REQUEST {
        return Err(local("IPC_UNAUTHORIZED"));
    }
    let value = channel::open_request_bounded(
        &auth.credential,
        &auth.method,
        outer.payload.as_bytes(),
        MAX_REQUEST,
    )
    .map_err(|_| local("IPC_UNAUTHORIZED"))?;
    let frame: Frame = serde_json::from_value(value).map_err(|_| local("IPC_FRAME_INVALID"))?;
    if frame.format != REQUEST_FORMAT || !identifier(&frame.request_id) {
        return Err(local("IPC_FRAME_INVALID"));
    }
    Ok((frame, outer.payload))
}
pub(crate) fn decode_response(
    auth: &Authenticated,
    id: &str,
    request: &str,
    wire: &[u8],
) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reply {
        format: String,
        request_id: String,
        payload: String,
    }
    let outer: Reply = serde_json::from_value(
        peerwork_core::strict_json::parse_strict_json(wire)
            .map_err(|_| local("IPC_RESPONSE_INVALID"))?,
    )
    .map_err(|_| local("IPC_RESPONSE_INVALID"))?;
    if outer.format != SEALED_RESPONSE || outer.request_id != id {
        return Err(local("IPC_RESPONSE_INVALID"));
    }
    let value = channel::open_response_bounded(
        &auth.credential,
        &auth.method,
        request.as_bytes(),
        outer.payload.as_bytes(),
        MAX_RESPONSE,
    )
    .map_err(|_| local("IPC_RESPONSE_INVALID"))?;
    if value["format"] != RESPONSE_FORMAT || value["request_id"] != id {
        return Err(local("IPC_RESPONSE_INVALID"));
    }
    Ok(value)
}
async fn connection(stream: TcpStream, runtime: Arc<Runtime>,control_only:bool) -> Result<()> {
    stream
        .set_nodelay(true)
        .map_err(|_| local("IPC_DISCONNECTED"))?;
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let auth = accept_handshake(&mut read, &mut write, &runtime).await?;
    let mut calls: JoinSet<(String, String, Value)> = JoinSet::new();
    let mut seen = BTreeSet::new();
    let mut eof = false;
    let mut buffer = Vec::new();
    loop {
        tokio::select! {
            _=runtime.cancel.cancelled()=>break,
            completed=calls.join_next(),if !calls.is_empty()=>{
                match completed{
                    Some(Ok((id,request,out)))=>{
                        let stop=out["ok"]==true&&out["value"]["state"]=="STOPPING";
                        let payload=channel::response_bounded(&auth.credential,&auth.method,request.as_bytes(),&out,MAX_RESPONSE).map_err(|_|local("IPC_RESPONSE_TOO_LARGE"))?;
                        let result=write_frame(&mut write,&json!({"format":SEALED_RESPONSE,"request_id":id,"payload":payload})).await;
                        if stop{runtime.cancel.cancel();}result?;
                    },Some(Err(_))=>return Err(local("IPC_CALL_FAILED")),_=>{},
                }
            },
            part=read.fill_buf(),if !eof&&calls.len()<MAX_CALLS_PER_CONNECTION=>{
                let available=part.map_err(|_|local("IPC_DISCONNECTED"))?;
                if available.is_empty(){eof=true;if !buffer.is_empty(){return Err(local("IPC_FRAME_INCOMPLETE"));}}
                else{
                    let end=available.iter().position(|b|*b==b'\n').map(|n|n+1);let count=end.unwrap_or(available.len());
                    if buffer.len()+count>MAX_WIRE_REQUEST{return Err(local("IPC_FRAME_TOO_LARGE"));}
                    buffer.extend_from_slice(&available[..count]);read.consume(count);
                    if end.is_some(){
                        let(frame,request)=decode_request(&auth,&buffer)?;buffer.clear();
                        if control_only&&!control_method(frame.request["method"].as_str().unwrap_or("")){return Err(local("CONTROL_METHOD_REJECTED"));}
                        if seen.len()>=MAX_CONNECTION_REQUESTS||!seen.insert(frame.request_id.clone()){return Err(local("IPC_REQUEST_ID_CONFLICT"));}
                        let id=frame.request_id.clone();let handler=runtime.clone();let credential=auth.credential.clone();calls.spawn(async move{let out=handler.request(frame,&credential).await;(id,request,out)});
                    }
                }
            },
        }
        if eof && calls.is_empty() {
            break;
        }
    }
    calls.abort_all();
    while calls.join_next().await.is_some() {}
    Ok(())
}
fn endpoint(path: &Path, address: SocketAddr, token: &str, access: &str) -> Result<()> {
    endpoint_control(path,address,token,access,None)
}
fn endpoint_control(path: &Path, address: SocketAddr, token: &str, access: &str,control_address:Option<SocketAddr>) -> Result<()> {
    if path.exists() {
        endpoint_json(path)?;
        std::fs::remove_file(path).map_err(|_| local("ENDPOINT_WRITE_FAILED"))?;
    }
    let wire = serde_json::to_vec(&Endpoint {
        format: ENDPOINT_FORMAT.into(),
        address,
        token: token.into(),
        access: access.into(),
        control_address,
    })
    .map_err(|_| local("ENDPOINT_WRITE_FAILED"))?;
    write_private(path, &wire).map_err(|_| local("ENDPOINT_WRITE_FAILED"))
}
/// Bounded IPC and participant engines. LOCAL_READY makes no delivery claim.
pub async fn serve(
    config: RuntimeConfig,
    cancel: KernelCancellationToken,
    ready: oneshot::Sender<Result<RuntimeReady>>,
) -> Result<()> {
    if config.format != "peerwork.participant-runtime.v1"
        || !config.state_directory.is_absolute()
        || config.engines.is_empty()
        || config.engines.len() > 8
        || config.clients.is_empty()
        || config.clients.len() > 32
    {
        return Err(local("RUNTIME_CONFIG_INVALID"));
    }
    create_private_state_directory(&config.state_directory)
        .map_err(|_| local("RUNTIME_STATE_NOT_PRIVATE"))?;
    let _lock = SecureStateStore::open(&config.state_directory.join("runtime.state"))
        .map_err(|_| local("RUNTIME_ALREADY_OWNED"))?;
    if crate::runtime_startup::read(&config.state_directory)?.is_some_and(|p| !p.automatic) {
        return Err(local("RUNTIME_AUTOMATIC_START_DISABLED"));
    }
    let mut owners = BTreeMap::new();
    let mut sessions = Vec::new();
    let mut names = BTreeSet::new();
    for engine in &config.engines {
        if !identifier(&engine.name) || !names.insert(engine.name.clone()) {
            return Err(local("ENGINE_NAME_INVALID"));
        }
    }
    let engines = names.clone();
    let internal_names:BTreeSet<_>=engines.iter().map(|engine|owner_name(engine)).collect();
    names.clear();
    for client in &config.clients {
        client.capability.validate()?;
        if !identifier(&client.name) || internal_names.contains(&client.name)
            || !names.insert(client.name.clone())
            || !engines.contains(&client.engine)
        {
            return Err(local("CLIENT_CONFIG_INVALID"));
        }
    }
    let initialized: Result<()> = async {
        for engine in &config.engines {
            owners.insert(
                engine.name.clone(),
                ParticipantClient::open(engine.participant_config()).await?,
            );
        }
        // Internal issuer sessions have no published credential. Only the
        // separately authenticated administrator can issue their scoped views.
        for (engine,owner) in &owners {
            let name=owner_name(engine);
            sessions.push(Session{name:name.clone(),token:random_token().map_err(|_|local("ENTROPY_UNAVAILABLE"))?,generation:None,
                client:owner.restrict(&name,Capability::service())?,watches:Default::default()});
        }
        for client in &config.clients {
            let owner = owners
                .get(&client.engine)
                .ok_or_else(|| local("CLIENT_CONFIG_INVALID"))?;
            sessions.push(Session {
                name: client.name.clone(),
                generation: None,
                watches: Default::default(),
                token: random_token().map_err(|_| local("ENTROPY_UNAVAILABLE"))?,
                client: owner.restrict(&client.name, client.capability.clone())?,
            });
        }
        Ok(())
    }
    .await;
    if let Err(error) = initialized {
        for owner in owners.values() {
            let _ = owner.close().await;
        }
        return Err(error);
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| local("IPC_BIND_FAILED"))?;
    let address = listener
        .local_addr()
        .map_err(|_| local("IPC_BIND_FAILED"))?;
    let control_listener=TcpListener::bind("127.0.0.1:0").await.map_err(|_|local("IPC_BIND_FAILED"))?;
    let control_address=control_listener.local_addr().map_err(|_|local("IPC_BIND_FAILED"))?;
    let derived = derived::Clients::open(&config.state_directory)?;
    derived.restore(&mut sessions)?;
    let admin_token = random_token().map_err(|_| local("ENTROPY_UNAVAILABLE"))?;
    let admin_endpoint = config.state_directory.join("admin.json");
    let mut paths = BTreeMap::new();
    let published: Result<()> = (|| {
        endpoint_control(&admin_endpoint, address, &admin_token, "ADMIN",Some(control_address))?;
        for session in &sessions {
            if internal_names.contains(&session.name){continue;}
            let path = config
                .state_directory
                .join(format!("client-{}.json", session.name));
            endpoint_control(&path, address, &session.token, "CLIENT",Some(control_address))?;
            paths.insert(session.name.clone(), path);
        }
        Ok(())
    })();
    if let Err(error) = published {
        for owner in owners.values() {
            let _ = owner.close().await;
        }
        return Err(error);
    }
    let clients = sessions
        .iter()
        .map(|session| (session.name.clone(), session.client.clone()))
        .collect();
    let generations = sessions
        .iter()
        .map(|s| (s.name.clone(), s.generation))
        .collect();
    let hosts = match hosts::Hosts::open(
        &config.state_directory,
        &config.hosts,
        &clients,
        &generations,
        cancel.clone(),
    ) {
        Ok(jobs) => jobs,
        Err(error) => {
            for owner in owners.values() {
                let _ = owner.close().await;
            }
            for path in paths.values().chain(std::iter::once(&admin_endpoint)) {
                let _ = std::fs::remove_file(path);
            }
            return Err(error);
        }
    };
    let pending_revocations = derived.pending();
    let runtime = Arc::new(Runtime {
        notifications:crate::communication_notifications::Hub::open(&config.state_directory)?,
        control_address,
        config:config.clone(),rebind_tasks:Default::default(),
        engine_bindings: config.engines.iter().map(|engine| {
            let owner = &owners[&engine.name];
            Ok((owner.state_binding().to_owned(), engine.binding_digest()?))
        }).collect::<Result<BTreeMap<_, _>>>()?,
        owners,
        sessions: std::sync::RwLock::new(sessions),
        derived: std::sync::Mutex::new(derived),
        cleanup_active: Default::default(),
        directory: config.state_directory.clone(),
        address,
        admin_token,
        hosts: tokio::sync::Mutex::new(hosts),
        cancel,
    });
    for job in pending_revocations {
        let _ = runtime.cleanup_revocation(&job).await;
    }
    runtime.resume_resident_rebinds().await?;
    let _ = ready.send(Ok(RuntimeReady {
        state: "LOCAL_READY".into(),
        admin_endpoint: admin_endpoint.clone(),
        client_endpoints: paths.clone(),
    }));
    let cleanup_job = tokio::spawn(runtime.clone().resume_revocations());
    let notification_job=tokio::spawn(runtime.notifications.clone().maintain(runtime.cancel.clone()));
    let mut connections = JoinSet::new();
    let mut control_connections=JoinSet::new();
    let mut intent_check = tokio::time::interval(Duration::from_secs(3));
    loop {
        tokio::select! {
            _=runtime.cancel.cancelled()=>break,
            _=intent_check.tick()=>{
                match crate::runtime_startup::read(&runtime.directory) {
                    Ok(Some(policy)) if !policy.automatic => runtime.cancel.cancel(),
                    Err(_) => runtime.cancel.cancel(),
                    _ => {},
                }
            },
            _=connections.join_next(),if !connections.is_empty()=>{},
            _=control_connections.join_next(),if !control_connections.is_empty()=>{},
            incoming=control_listener.accept(),if control_connections.len()<4=>{
                match incoming{Ok((stream,_))=>{let runtime=runtime.clone();control_connections.spawn(async move{let _=tokio::time::timeout(Duration::from_secs(15),connection(stream,runtime,true)).await;});},Err(_)=>{runtime.cancel.cancel();break;}}
            },
            incoming=listener.accept(),if connections.len()<MAX_CONNECTIONS=>{
                match incoming{Ok((stream,_))=>{let runtime=runtime.clone();connections.spawn(async move{let _=tokio::time::timeout(Duration::from_secs(300),connection(stream,runtime,false)).await;});},Err(_)=>{runtime.cancel.cancel();break;}}
            },
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    control_connections.abort_all();while control_connections.join_next().await.is_some(){}
    let aux_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let maintenance = std::mem::take(&mut *runtime.rebind_tasks.lock().await);
    for (_, mut task) in maintenance {
        if tokio::time::timeout_at(aux_deadline, &mut task).await.is_err() {
            task.abort();
            let _ = task.await;
        }
    }
    // A host call may already have reached the selected session. Finish its
    // evidence write while the owning engine remains available, bounded so a
    // wedged worker thread cannot block daemon shutdown indefinitely.
    let mut cleanup_job = cleanup_job;
    if tokio::time::timeout_at(aux_deadline, &mut cleanup_job).await.is_err() {
        cleanup_job.abort();
        let _ = cleanup_job.await;
    }
    let mut notification_job = notification_job;
    if tokio::time::timeout_at(aux_deadline, &mut notification_job).await.is_err() {
        notification_job.abort();
        let _ = notification_job.await;
    }
    runtime.hosts.lock().await.close().await;
    let mut close_error = None;
    let owner_deadline = tokio::time::Instant::now() + crate::participant::ENGINE_CLOSE_TIMEOUT;
    for owner in runtime.owners.values() {
        let remaining = owner_deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Err(error) = owner.close_with_timeout(remaining).await {
            close_error.get_or_insert(error);
        }
    }
    for path in paths.values().chain(std::iter::once(&admin_endpoint)) {
        let _ = std::fs::remove_file(path);
    }
    if let Some(error) = close_error {
        return Err(error);
    }
    Ok(())
}
/// Thin native local client. The daemon owns signing, recovery and remote pool.
/// Native frontends use RuntimeClient; the shared encrypted channel owns the
/// wire protocol rather than making each language reimplement its handshake.
fn load_endpoint(endpoint_path: &Path) -> Result<Endpoint> {
    let value = endpoint_json(endpoint_path)?;
    let endpoint: Endpoint =
        serde_json::from_value(value).map_err(|_| local("ENDPOINT_INVALID"))?;
    if endpoint.format != ENDPOINT_FORMAT
        || !endpoint.address.ip().is_loopback()
        || endpoint.token.len() != 43
    {
        return Err(local("ENDPOINT_INVALID"));
    }
    if !opaque_token(&endpoint.token) {
        return Err(local("ENDPOINT_INVALID"));
    }
    if endpoint.control_address.is_some_and(|address|!address.ip().is_loopback()||address.port()==0){return Err(local("ENDPOINT_INVALID"));}
    Ok(endpoint)
}
fn endpoint_json(path:&Path)->Result<Value> {
    let bytes=crate::secure_state::read_private_file_diagnosed(path,4096).map_err(|mut error| {
        let reason=error.details.as_ref().and_then(|d|d["local_diagnostic"]["reason"].as_str()).unwrap_or("");
        error.code=match reason {
            "NOT_FOUND"=>"ENDPOINT_NOT_FOUND",
            "PERMISSION_DENIED"=>"ENDPOINT_ACCESS_DENIED",
            "FILE_TOO_LARGE"=>"ENDPOINT_TOO_LARGE",
            "PATH_CHANGED"=>"ENDPOINT_CHANGED",
            "FILESYSTEM_ERROR"=>"ENDPOINT_READ_FAILED",
            _=>"ENDPOINT_NOT_PRIVATE",
        }.into();error.phase="LOCAL_IPC".into();error
    })?;
    peerwork_core::strict_json::parse_strict_json(&bytes).map_err(|_| {
        let mut error=crate::onboarding_files::path_error(path,"LOCAL_ENDPOINT","PARSE","INVALID_JSON");
        error.code="ENDPOINT_JSON_INVALID".into();error.phase="LOCAL_IPC".into();error
    })
}
/// Low-level local RPC, including the separately authorized admin interface.
pub async fn call(endpoint_path: &Path, request: Value) -> Result<Value> {
    let endpoint = load_endpoint(endpoint_path)?;
    call_endpoint(&endpoint, request).await
}
async fn call_endpoint(endpoint: &Endpoint, request: Value) -> Result<Value> {
    let address=if control_method(request["method"].as_str().unwrap_or("")){endpoint.control_address.unwrap_or(endpoint.address)}else{endpoint.address};
    let stream = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(address))
        .await
        .map_err(|_| local("RUNTIME_UNAVAILABLE"))?
        .map_err(|_| local("RUNTIME_UNAVAILABLE"))?;
    let mut stream = BufReader::new(stream);
    let auth = client_handshake(&mut stream, &endpoint.token)
        .await
        .map_err(observation)?;
    let id = random_token().map_err(|_| local("ENTROPY_UNAVAILABLE"))?;
    let (value, request) = encode_request(&auth, &id, request).map_err(observation)?;
    write_frame(stream.get_mut(), &value)
        .await
        .map_err(observation)?;
    let wire = tokio::time::timeout(
        Duration::from_secs(35),
        read_frame(&mut stream, MAX_WIRE_RESPONSE),
    )
    .await
    .map_err(|_| observation(local("IPC_OBSERVATION_TIMEOUT")))?
    .map_err(observation)?
    .ok_or_else(|| observation(local("IPC_DISCONNECTED")))?;
    decode_response(&auth, &id, &request, &wire).map_err(observation)
}

pub fn cli(args: &[String]) -> Value {
    fn run(args: &[String]) -> Result<Value> {
        if let [verb, config, request, recovery] = args {
            if verb == "recover-host-rebind" {
                return crate::participant_rebind::recovery_cli(
                    Path::new(config),
                    Path::new(request),
                    Path::new(recovery),
                );
            }
        }
        if let [verb, config, request] = args {
            if verb == "rebind-host" {
                return crate::participant_rebind::cli(Path::new(config), Path::new(request));
            }
        }
        if args.is_empty() || args == ["--help"] {
            return Ok(
                json!({"state":"HELP","maturity":"EXPERIMENTAL","runtime_dependencies":[],"usage":["peerwork runtime run CONFIG.json","peerwork runtime call CLIENT_ENDPOINT.json REQUEST.json","peerwork runtime admin ADMIN_ENDPOINT.json status|stop","peerwork runtime transfer-engine RUNTIME_CONFIG.json ENGINE_NAME NEW_STATE_DIRECTORY","peerwork runtime rebind-host RUNTIME_CONFIG.json REQUEST.json","peerwork runtime recover-host-rebind RUNTIME_CONFIG.json REQUEST.json RECOVERY.json","peerwork runtime import-node-delivery SELECTION.json","peerwork runtime legacy-evidence SELECTION.json RECORD_KEY"],"authority":"Client endpoints pin identity and capability; no request profile/key selection.","readiness":"LOCAL_READY is not a network/host delivery proof."}),
            );
        }
        if let [verb, path] = args {
            if verb == "import-node-delivery" {
                return crate::participant_legacy_delivery::import_all(
                    &crate::participant_legacy_delivery::load_selection(Path::new(path))?,
                );
            }
        }
        if let [verb, path, key] = args {
            if verb == "legacy-evidence" {
                return crate::participant_legacy_delivery::read_evidence(
                    &crate::participant_legacy_delivery::load_selection(Path::new(path))?,
                    key,
                );
            }
        }
        if let [verb, config, name, target] = args {
            if verb == "transfer-engine" {
                return crate::participant_transfer::transfer_engine(
                    Path::new(config),
                    name,
                    Path::new(target),
                );
            }
        }
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| local("EXECUTOR_FAILED"))?;
        let out = match args {
            [verb, path] if verb == "run" => {
                let config = serde_json::from_value(
                    private_json(Path::new(path), 65536)
                        .map_err(|_| local("RUNTIME_CONFIG_NOT_PRIVATE"))?,
                )
                .map_err(|_| local("RUNTIME_CONFIG_INVALID"))?;
                let cancel = KernelCancellationToken::new();
                let _interrupt = crate::interrupts::InterruptMonitor::start(cancel.clone())
                    .map_err(|_| local("SIGNAL_FAILED"))?;
                executor.block_on(async{let(tx,rx)=oneshot::channel();let service=serve(config,cancel,tx);tokio::pin!(service);tokio::pin!(rx);tokio::select!{
                    result=&mut service=>{result?;},
                    ready=&mut rx=>{let ready=ready.map_err(|_|local("RUNTIME_START_FAILED"))??;println!("{}",serde_json::to_string(&ready).map_err(|_|local("IPC_RESPONSE_INVALID"))?);service.await?;}
                }Ok(json!({"state":"STOPPED"}))})
            }
            [verb, path, input] if verb == "call" => {
                let request = private_json(Path::new(input), MAX_REQUEST)
                    .map_err(|_| local("REQUEST_NOT_PRIVATE"))?;
                executor.block_on(call(Path::new(path), request))
            }
            [verb, path, method]
                if verb == "admin" && matches!(method.as_str(), "status" | "stop") =>
            {
                if method == "stop" && Path::new(path).file_name().is_some_and(|name| name == "admin.json") {
                    if let Some(directory) = Path::new(path).parent() { crate::runtime_startup::disable(directory)?; }
                }
                let result=executor.block_on(call(Path::new(path), json!({"method":method})));
                if method=="stop" && result.is_err() && Path::new(path).file_name().is_some_and(|name|name=="admin.json") {
                    if let Some(directory)=Path::new(path).parent() {
                        // Persisting stop can let the runtime exit before its
                        // authenticated IPC reply. Report completion only after
                        // observing that the original writer fence is released.
                        if crate::runtime_startup::read(directory)?.is_some_and(|p|!p.automatic) {
                            for _ in 0..50 {
                                if let Ok(_writer)=SecureStateStore::open(&directory.join("runtime.state")) {
                                    if let Ok(_intent)=SecureStateStore::open(&directory.join("startup.state")) {
                                        if crate::runtime_startup::read(directory)?.is_some_and(|p|!p.automatic) {
                                            executor.shutdown_timeout(Duration::from_secs(1));
                                            return Ok(json!({"ok":true,"value":{"state":"STOPPED","automatic_startup":"DISABLED","confirmation":"ORIGINAL_WRITER_RELEASED"}}));
                                        }
                                        executor.shutdown_timeout(Duration::from_secs(1));
                                        return result;
                                    }
                                }
                                std::thread::sleep(Duration::from_millis(100));
                            }
                        }
                    }
                }
                result
            }
            _ => Err(local("RUNTIME_ARGUMENT_INVALID")),
        };
        executor.shutdown_timeout(Duration::from_secs(1));
        out
    }
    run(args).unwrap_or_else(|error| json!({"state":"FAILED","error":error}))
}
