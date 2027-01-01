//! Exact-byte HTTP transport. Sending a command requires a separate verified
//! prepared-command proof and durable journal binding before this is exposed.

use std::collections::VecDeque;
use reqwest::{redirect::Policy, Certificate, Client, Proxy, Url};
use std::time::{Duration,Instant};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use std::sync::{Arc,atomic::{AtomicU64,Ordering}};

// Leave room for multi-page scans so 20-40 page instance reads do not Belady-thrash,
// while isolating metadata/conversation validators in their own bounded LRU.
const MAX_VERIFIED_RECORD_PAGES: usize = 256;
const MAX_RECORD_PAGE_CACHE_BYTES: usize = 16 * 1024 * 1024;
const MAX_VERIFIED_METADATA_RESULTS: usize = 128;
const MAX_METADATA_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_AUTHOR_SCOPES: usize = 4;
const MAX_CACHED_RECORD_AUTHORS_PER_SCOPE: usize = 512;
const MAX_AUTHOR_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_WIRE_RECORD_AUTHORS: usize = 24;
const MIN_CACHED_AUTHOR_BYTES: usize = 512;
const MAX_CACHED_MESSAGES_PER_SCOPE: usize = 128;
const MAX_MESSAGE_CACHE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct RecordReadCache {
    record_pages: VecDeque<([u8; 32], Arc<VerifiedRecordPage>)>,
    metadata_results: VecDeque<([u8; 32], Arc<VerifiedRecordPage>)>,
    scopes: VecDeque<ScopedRecordCache>,
}

struct ScopedRecordCache {
    scope: [u8; 32],
    routes: VecDeque<RecordRoute>,
    authors: VecDeque<(String, Arc<str>)>,
    messages: VecDeque<(String, Arc<str>)>,
}

// A page can establish an immutable record's execution context. It cannot
// establish the current default binding, access rights or record contents.
struct RecordRoute {
    instance: String,
    record: String,
    context: String,
    protocol: String,
}

pub(crate) fn record_scope(receipt_key: &str, actor: &str, workspace: &str) -> [u8; 32] {
    peerwork_core::crypto::sha256(format!("{receipt_key}:{actor}:{workspace}").as_bytes())
}

impl ScopedRecordCache {
    fn index_routes(&mut self, value: &peerwork_core::wire_json::WireValue) {
        use peerwork_core::wire_json::WireValue;
        let Some(instance) = value.get("instance_id").and_then(WireValue::as_string) else { return };
        let Some(WireValue::Array(records)) = value.get("records") else { return };
        for row in records.iter().take(32) {
            let field = |name: &str| row.get(name).and_then(WireValue::as_string);
            let (Some(record), Some(context), Some(protocol)) =
                (field("record_id"), field("execution_context_id"), field("protocol_digest")) else { continue };
            if field("instance_id").as_ref() != Some(&instance)
                || !crate::workspace_urls::token(&instance)
                || !crate::workspace_urls::token(&record)
                || !crate::workspace_urls::token(&context)
                || !crate::participant_migration::digest(&protocol) { continue; }
            self.routes.retain(|r| r.instance != instance || r.record != record);
            if self.routes.len() >= 128 { self.routes.pop_front(); }
            self.routes.push_back(RecordRoute { instance: instance.clone(), record, context, protocol });
        }
    }
}

pub(crate) struct VerifiedRecordPage {
    pub(crate) validator: String,
    pub(crate) result: Arc<str>,
    history: Option<String>,
    author_digests: Vec<String>,
}

impl VerifiedRecordPage {
    pub(crate) fn note_unchanged(&self) {}
}

fn active_message_entries(result: &str) -> Vec<(String, String)> {
    use peerwork_core::{canonical::Path, crypto::{base64url, sha256},
        wire_json::{canonical_wire_value, parse_wire_json_bounded, WireValue}};
    let Ok(value) = parse_wire_json_bounded(result.as_bytes(), 32, 1024 * 1024) else { return Vec::new(); };
    let Some(WireValue::Array(items)) = value.get("messages") else { return Vec::new(); };
    let mut out = Vec::new();
    for item in items.iter().take(32) {
        if item.get("state").and_then(WireValue::as_string).as_deref() != Some("ACTIVE") { continue; }
        let Ok(canonical) = canonical_wire_value(item, Path::STRUCTURED) else { continue; };
        let digest = base64url(&sha256(canonical.as_bytes()));
        out.push((digest, canonical));
    }
    out
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct PersistedReadCache {
    v: u8,
    pages: Vec<(String, String, Option<String>, Vec<String>, String)>,
    scopes: Vec<PersistedScopeCache>,
    key_proofs: Vec<(String, serde_json::Value)>,
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct PersistedScopeCache {
    scope: String,
    routes: Vec<(String, String, String, String)>,
    authors: Vec<(String, String)>,
    messages: Vec<(String, String)>,
}

fn history_inventory(result: &str) -> Option<String> {
    use peerwork_core::{canonical::Path, crypto::{base64url, sha256},
        wire_json::{canonical_wire_value, parse_wire_json_bounded, WireValue}};
    let value = parse_wire_json_bounded(result.as_bytes(), 32, 1024 * 1024).ok()?;
    let WireValue::Array(items) = value.get("messages")? else { return None; };
    if !(1..=32).contains(&items.len()) { return None; }
    let mut inventory = Vec::with_capacity(items.len());
    let mut active = false;
    for item in items {
        active |= item.get("state").and_then(WireValue::as_string).as_deref() == Some("ACTIVE");
        let canonical = canonical_wire_value(item, Path::STRUCTURED).ok()?;
        inventory.push(base64url(&sha256(canonical.as_bytes())));
    }
    active.then(|| inventory.join("."))
}

#[derive(Default)]
struct TransportMetrics{requests:AtomicU64,discovery:AtomicU64,context:AtomicU64,elapsed_us:AtomicU64,phases:[PhaseMetric;12],send_phases:[PhaseMetric;12]}

#[derive(Default)]
struct PhaseMetric { count:AtomicU64, elapsed_us:AtomicU64, max_us:AtomicU64 }
#[derive(Clone,Copy)]
pub(crate) enum ClientPhase { SessionOpen, BodyPrepare, PacketPrepare, SavedLoad, HttpRoundtrip, ResponseVerifyStore, AdmissionReserve, RunningStore, CompletionStore, BodyKeySelection, BodySealSign, BodyPersist }
const PHASE_NAMES:[&str;12]=["session_open","body_prepare","packet_prepare","saved_load","http_roundtrip","response_verify_store","admission_reserve","running_store","completion_store","body_key_selection","body_seal_sign","body_persist"];
tokio::task_local! { static FOREGROUND_SEND: (); }
/// Only nested work actually awaited by this send belongs to its execution
/// scope. A separate watch/ACK task never inherits this task-local marker.
pub(crate) async fn track_foreground_send<F:std::future::Future>(future:F)->F::Output{
    FOREGROUND_SEND.scope((),future).await
}
pub(crate) struct PhaseTimer { metrics:Arc<TransportMetrics>, phase:ClientPhase, started:Instant, foreground_send:bool }
impl PhaseMetric {
    fn record(&self,elapsed:u64){
        self.elapsed_us.fetch_add(elapsed,Ordering::Relaxed);
        self.max_us.fetch_max(elapsed,Ordering::Relaxed);
        self.count.fetch_add(1,Ordering::Relaxed);
    }
}
impl Drop for PhaseTimer {
    fn drop(&mut self){
        let elapsed=self.started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        self.metrics.phases[self.phase as usize].record(elapsed);
        if self.foreground_send{self.metrics.send_phases[self.phase as usize].record(elapsed);}
    }
}

#[cfg(test)]
static TEST_DROP_NEXT_SECURE_POST_RESPONSE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(crate) fn test_drop_next_secure_post_response() {
    TEST_DROP_NEXT_SECURE_POST_RESPONSE.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub(crate) const MAX_DISCOVERY_BYTES: usize = 256 * 1024;
const MAX_COMMAND_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SECURE_JOURNAL_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid or unsupported server origin")]
    InvalidOrigin,
    #[error("invalid transport options, proxy or trust root")]
    InvalidTrust,
    #[error("HTTP client setup failed")]
    Setup,
    #[error("request was cancelled")]
    Cancelled,
    #[error("request timed out")]
    Timeout,
    #[error("network request failed")]
    Network,
    #[error("server response was redirected")]
    Redirect,
    #[error("server response exceeded size limit")]
    ResponseTooLarge,
    #[error("submitted command outcome is uncertain; reconcile saved intent")]
    SubmittedUncertain,
}

/// Invocation-local caller choices; never stored as workspace authority.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TransportOptions {
    pub request_timeout_ms: u64,
    pub additional_root_pem_files: Vec<std::path::PathBuf>,
}
impl Default for TransportOptions {
    fn default() -> Self { Self { request_timeout_ms: 15_000, additional_root_pem_files: Vec::new() } }
}
impl TransportOptions {
    pub const MAX_ROOT_FILES: usize = 16;
    pub const MAX_ROOT_FILE_BYTES: usize = 65_536;
    pub const MAX_ROOT_TOTAL_BYTES: usize = 262_144;
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.request_timeout_ms == 0
            || std::time::Instant::now().checked_add(Duration::from_millis(self.request_timeout_ms)).is_none()
            || self.additional_root_pem_files.len() > Self::MAX_ROOT_FILES
            || self.additional_root_pem_files.iter().any(|p| p.as_os_str().is_empty()) {
            return Err(TransportError::InvalidTrust);
        }
        Ok(())
    }
    fn roots(&self) -> Result<Vec<Certificate>, TransportError> {
        use std::io::Read;
        self.validate()?;
        let mut roots = Vec::new(); let mut total = 0usize;
        for path in &self.additional_root_pem_files {
            // Public CA inputs need no secret-file ownership rule, but special
            // files must never block a client or evade the streaming bound.
            let metadata = std::fs::metadata(path).map_err(|_| TransportError::InvalidTrust)?;
            if !metadata.is_file() || metadata.len() == 0 || metadata.len() > Self::MAX_ROOT_FILE_BYTES as u64 {
                return Err(TransportError::InvalidTrust);
            }
            let mut open = std::fs::OpenOptions::new(); open.read(true);
            #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; open.custom_flags(libc::O_NONBLOCK); }
            let file = open.open(path).map_err(|_| TransportError::InvalidTrust)?;
            let current = file.metadata().map_err(|_| TransportError::InvalidTrust)?;
            let remaining = Self::MAX_ROOT_TOTAL_BYTES.checked_sub(total).ok_or(TransportError::InvalidTrust)?;
            let bound = remaining.min(Self::MAX_ROOT_FILE_BYTES);
            if !current.is_file() || current.len() == 0 || current.len() > bound as u64 { return Err(TransportError::InvalidTrust); }
            let mut bytes = Vec::new();
            file.take((bound + 1) as u64).read_to_end(&mut bytes).map_err(|_| TransportError::InvalidTrust)?;
            if bytes.is_empty() || bytes.len() > bound { return Err(TransportError::InvalidTrust); }
            total = total.checked_add(bytes.len()).ok_or(TransportError::InvalidTrust)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| TransportError::InvalidTrust)?;
            let mut remaining_pem = text.trim();
            while !remaining_pem.is_empty() {
                if !remaining_pem.starts_with("-----BEGIN CERTIFICATE-----") { return Err(TransportError::InvalidTrust); }
                let end = remaining_pem.find("-----END CERTIFICATE-----").ok_or(TransportError::InvalidTrust)? + "-----END CERTIFICATE-----".len();
                remaining_pem = remaining_pem[end..].trim();
            }
            let parsed = Certificate::from_pem_bundle(&bytes).map_err(|_| TransportError::InvalidTrust)?;
            if parsed.is_empty() { return Err(TransportError::InvalidTrust); }
            roots.extend(parsed);
        }
        Ok(roots)
    }
}

pub struct TransportConfig {
    pub origin: String,
    pub timeout: Duration,
    pub allow_loopback_http: bool,
    pub additional_root_pem: Vec<Vec<u8>>,
    pub proxy: Option<String>,
    pub client_options: Option<TransportOptions>,
}

impl TransportConfig {
    pub fn with_options(mut self, options: TransportOptions) -> Self { self.client_options = Some(options); self }
    pub fn new(origin: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            timeout: Duration::from_secs(15),
            allow_loopback_http: false,
            additional_root_pem: Vec::new(),
            proxy: None,
            client_options: None,
        }
    }
}

#[derive(Debug)]
pub struct ExactHttpResponse {
    pub status: u16,
    /// Exact response bytes; never decoded or reserialized by the transport.
    pub wire: Vec<u8>,
}

#[derive(Clone)]
pub struct HttpTransport {
    origin: Url,
    client: Client,
    mailbox_stream_client: Client,
    header_timeout: Duration,
    metrics:Arc<TransportMetrics>,
    context_cache:Arc<std::sync::Mutex<Option<(String,peerwork_core::structure_context::VerifiedStructureContext,Instant,Instant)>>>,
    record_page: Arc<std::sync::Mutex<RecordReadCache>>,
    socket_commands: Arc<std::sync::Mutex<Option<crate::socket_commands::SocketCommands>>>,
    discovery_cache: Arc<std::sync::Mutex<Option<(String, Arc<[u8]>)>>>,
    mailbox_key_proof: Arc<std::sync::Mutex<VecDeque<([u8; 32], serde_json::Value)>>>,
    disk_cache: Arc<std::sync::Mutex<Option<(std::path::PathBuf, Option<Instant>)>>>,

    pub(crate) context_refresh: Arc<tokio::sync::Mutex<()>>,
    migration_source_clock:std::sync::Arc<std::sync::Mutex<Option<(u64,Instant)>>>,
    #[cfg(test)]
    journal_get_probe: std::sync::Arc<std::sync::Mutex<Option<Vec<String>>>>,
}

/// Canonical transport origin for local lifecycle pins only. Callers retain
/// their original config/history origin binding; no network request is made.
pub(crate) fn canonical_lifecycle_origin(origin: &str, allow_loopback_http: bool) -> Result<String, TransportError> {
    Ok(checked_origin(origin,allow_loopback_http)?.to_string())
}
fn checked_origin(origin:&str,allow_loopback_http:bool)->Result<Url,TransportError>{
    let origin=Url::parse(origin).map_err(|_|TransportError::InvalidOrigin)?;
    let loopback=matches!(origin.host_str(),Some("localhost"|"127.0.0.1"|"::1"));
    if !(origin.scheme()=="https" || allow_loopback_http&&loopback&&origin.scheme()=="http")
        || origin.host_str().is_none() || !origin.username().is_empty() || origin.password().is_some()
        || origin.path()!="/" || origin.query().is_some() || origin.fragment().is_some(){return Err(TransportError::InvalidOrigin);}
    Ok(origin)
}

/// Authorization timestamps estimated from a verified server anchor and local
/// monotonic elapsed time. This is not a new signed server-time proof, and its
/// expiry is never extended beyond that original anchor's authorization TTL.
pub(crate) struct AuthorizationWindow{issued:u64,lower:u64,expires:u64}
impl AuthorizationWindow{
    pub(crate) fn server_time_ms(&self)->u64{self.issued}
    pub(crate) fn server_time_lower_bound_ms(&self)->u64{self.lower}
    pub(crate) fn expires_at_ms(&self)->u64{self.expires}
}
impl HttpTransport {
    /// Carry later signed commands on this receiving socket while it lives.
    pub(crate) fn use_socket_commands(&self, commands: crate::socket_commands::SocketCommands) {
        if let Ok(mut current) = self.socket_commands.lock() { *current = Some(commands); }
    }
    /// None means the command did not run and HTTPS should carry it.
    async fn socket_exchange(&self, headers: &[(&'static str, String)], body: &[u8], lost: TransportError, cancelled: TransportError,
        cancel: &CancellationToken) -> Option<Result<ExactHttpResponse, TransportError>> {
        use crate::socket_commands::Exchange;
        let commands = self.socket_commands.lock().ok()?.clone()?;
        match commands.exchange(headers, body, self.header_timeout, cancel).await {
            Exchange::NotRun => None,
            Exchange::Cancelled => Some(Err(cancelled)),
            Exchange::Reply(response) => Some(Ok(response)),
            // Keep the socket handle in suspect quarantine so monotonic IDs and
            // dictionaries survive once inbound traffic proves the socket is live.
            Exchange::TimedOut => Some(Err(lost)),
            Exchange::Closed => {
                // Do not send another command into a closed socket, without
                // clearing a newer socket that has already replaced it.
                if let Ok(mut current) = self.socket_commands.lock() {
                    if current.as_ref().is_some_and(|active| active.same_connection(&commands)) {
                        *current = None;
                    }
                }
                Some(Err(lost))
            }
        }
    }

    pub(crate) async fn mailbox_socket(&self, token: &str, scoped: bool, connection_lease: bool, short: bool) -> Result<reqwest::Upgraded, TransportError> {
        if token.len()>8192||!token.is_ascii(){return Err(TransportError::InvalidTrust);}
        let url=self.endpoint("/api/workspace/v1/structure/communication/socket")?;
        let nonce=tungstenite::handshake::client::generate_key();
        let accept=tungstenite::handshake::derive_accept_key(nonce.as_bytes());
        let mut request=self.mailbox_stream_client.get(url)
            .version(reqwest::Version::HTTP_11).bearer_auth(token)
            .header("Connection","Upgrade").header("Upgrade","websocket")
            .header("Sec-WebSocket-Version","13").header("Sec-WebSocket-Key",nonce);
        if scoped { request=request.header("X-Peerwork-Compact-Subscriptions","1")
            .header("X-Peerwork-Delivery-Deflate","1"); }
        if scoped&&connection_lease { request=request.header("X-Peerwork-Connection-Lease","1"); }
        if scoped && connection_lease && short { request=request.header("X-Peerwork-Short-Renewal","1").header("X-Peerwork-Signed-Rotation","1").header("X-Peerwork-Combined-Probe","1").header("X-Peerwork-Scope-Rotation","1").header("X-Peerwork-Held-Presence","1").header("X-Peerwork-Socket-Commands","1"); }
        let request=request.send();
        let deadline=tokio::time::Instant::now()+self.header_timeout;
        let response=tokio::time::timeout_at(deadline,self.measured_send(request))
            .await.map_err(|_|TransportError::Timeout)?.map_err(map_network_error)?;
        let header=|name:&str|response.headers().get(name).and_then(|v|v.to_str().ok());
        if response.status()!=reqwest::StatusCode::SWITCHING_PROTOCOLS
            || !header("connection").is_some_and(|v|v.split(',').any(|part|part.trim().eq_ignore_ascii_case("upgrade")))
            || !header("upgrade").is_some_and(|v|v.eq_ignore_ascii_case("websocket"))
            || header("sec-websocket-accept")!=Some(accept.as_str())
            || header("sec-websocket-extensions").is_some()
        {
            return Err(TransportError::Network);
        }
        tokio::time::timeout_at(deadline,response.upgrade())
            .await.map_err(|_|TransportError::Timeout)?.map_err(map_network_error)
    }

    pub(crate) async fn delivery_stream(&self, token:&str, cancel:&CancellationToken)->Result<reqwest::Response,TransportError>{
        if token.len()>8192 || !token.is_ascii(){return Err(TransportError::InvalidTrust);}
        let url=self.endpoint("/api/workspace/v1/structure/delivery/stream")?;
        let response=tokio::select!{_=cancel.cancelled()=>return Err(TransportError::Cancelled),r=self.measured_send(self.client.get(url).bearer_auth(token).header("Accept","text/event-stream").timeout(Duration::from_secs(70)).send())=>r.map_err(map_network_error)?};
        if !response.status().is_success()||!response.headers().get("content-type").and_then(|v|v.to_str().ok()).is_some_and(|v|v.starts_with("text/event-stream")){return Err(TransportError::Network);}
        Ok(response)
    }
    pub(crate) async fn mailbox_stream(&self,token:&str,cancel:&CancellationToken)->Result<reqwest::Response,TransportError>{
        if token.len()>8192||!token.is_ascii(){return Err(TransportError::InvalidTrust);}
        let url=self.endpoint("/api/workspace/v1/structure/communication/stream")?;
        let send = self.measured_send(self.mailbox_stream_client.get(url)
            .bearer_auth(token).header("Accept", "text/event-stream").send());
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = tokio::time::timeout(self.header_timeout, send) => {
                result.map_err(|_| TransportError::Timeout)?.map_err(map_network_error)?
            }
        };
        if !response.status().is_success()||!response.headers().get("content-type").and_then(|v|v.to_str().ok()).is_some_and(|v|v.starts_with("text/event-stream")){return Err(TransportError::Network);}
        Ok(response)
    }
    pub(crate) fn invalidate_context(&self,key:&str){
        if let Ok(mut slot)=self.context_cache.lock(){if slot.as_ref().is_some_and(|(pin,_,_,_)|pin==key){*slot=None;}}
    }
    pub(crate) fn cached_context(&self,key:&str)->Option<AuthorizationWindow>{
        self.cached_context_at(key,Instant::now())
    }
    fn cached_context_at(&self,key:&str,now:Instant)->Option<AuthorizationWindow>{
        let slot=self.context_cache.lock().ok()?;
        let (pin,context,started,received)=slot.as_ref()?;
        let elapsed=u64::try_from(now.checked_duration_since(*started)?.as_millis()).ok()?;
        if pin!=key || elapsed>=540_000{return None;}
        // Request-start elapsed is an upper estimate: retain it for existing
        // issuance and conservative expiry. It is not an inbound lower bound.
        let issued=context.server_time_ms().checked_add(elapsed)?;
        let lower_elapsed=u64::try_from(now.checked_duration_since(*received)?.as_millis()).ok()?;
        let lower=context.server_time_ms().checked_add(lower_elapsed)?;
        let expires=context.expires_at_ms();
        if issued>=expires{return None;}Some(AuthorizationWindow{issued,lower,expires})
    }
    pub(crate) fn remember_context(&self,key:&str,context:&peerwork_core::structure_context::VerifiedStructureContext,started:Instant){
        // Recording after receipt verification is conservative: verification
        // time cannot make the lower bound run ahead of the signed observation.
        let received=Instant::now();
        if let Ok(mut slot)=self.context_cache.lock(){*slot=Some((key.into(),context.clone(),started,received));}
    }
    pub(crate) fn advance_context_from_receipt(&self,key:&str,context:&peerwork_core::structure_context::VerifiedStructureContext,started:Instant){
        if started.elapsed()>Duration::from_secs(30){return;}
        let received=Instant::now();
        if let Ok(mut slot)=self.context_cache.lock(){
            let should_advance=match slot.as_ref(){
                None=>true,
                Some((pin,prior,prior_started,_))=>pin!=key
                    || prior_started.elapsed()>=Duration::from_secs(540)
                    || context.server_time_ms()>=prior.server_time_ms(),
            };
            if should_advance{*slot=Some((key.into(),context.clone(),started,received));}
        }
    }
    async fn measured_send<F>(&self,future:F)->Result<reqwest::Response,reqwest::Error>
    where F:std::future::Future<Output=Result<reqwest::Response,reqwest::Error>>{
        self.metrics.requests.fetch_add(1,Ordering::Relaxed);let started=Instant::now();let out=future.await;
        self.metrics.elapsed_us.fetch_add(started.elapsed().as_micros().min(u64::MAX as u128) as u64,Ordering::Relaxed);out
    }
    pub(crate) fn phase(&self,phase:ClientPhase)->PhaseTimer{PhaseTimer{metrics:self.metrics.clone(),phase,started:Instant::now(),foreground_send:FOREGROUND_SEND.try_with(|_|true).unwrap_or(false)}}
    pub(crate) fn metrics(&self)->serde_json::Value{
        let values=|metrics:&[PhaseMetric]|->serde_json::Map<String,serde_json::Value>{PHASE_NAMES.iter().zip(metrics).map(|(name,metric)|((*name).into(),serde_json::json!({"count":metric.count.load(Ordering::Relaxed),"elapsed_us":metric.elapsed_us.load(Ordering::Relaxed),"max_us":metric.max_us.load(Ordering::Relaxed)}))).collect()};
        serde_json::json!({"scope":"SESSION_CUMULATIVE","http_requests_started":self.metrics.requests.load(Ordering::Relaxed),"discovery_requests":self.metrics.discovery.load(Ordering::Relaxed),"context_requests":self.metrics.context.load(Ordering::Relaxed),"http_response_headers_elapsed_us":self.metrics.elapsed_us.load(Ordering::Relaxed),"local_phases":values(&self.metrics.phases),"send_execution_phases":values(&self.metrics.send_phases),"send_execution_basis":"task-local structure.message.send execution and its awaited prerequisites only; separate ACK/watch tasks excluded; admission/running/completion store occur outside this scope","local_phase_basis":"monotonic completed spans, including failed/cancelled scope exits; concurrent/nested spans may overlap; maxima are lifetime, not delta maxima"})
    }
    pub fn new(mut config: TransportConfig) -> Result<Self, TransportError> {
        let extra_roots = if let Some(options) = &config.client_options {
            options.validate()?; config.timeout = Duration::from_millis(options.request_timeout_ms); options.roots()?
        } else { Vec::new() };
        let origin=checked_origin(&config.origin,config.allow_loopback_http)?;
        if config.timeout.is_zero() {
            return Err(TransportError::InvalidOrigin);
        }
        // This SDK-specific opt-in is shared by the language facades. Generic
        // HTTP_PROXY/HTTPS_PROXY/NO_PROXY remain ignored: changing the route
        // requires an explicit participant choice, including in a sandbox.
        let proxy = selected_proxy(config.proxy, std::env::var("PEERWORK_HTTP_PROXY"))?;
        let proxy = if let Some(proxy) = proxy {
            let url = Url::parse(&proxy).map_err(|_| TransportError::InvalidTrust)?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return Err(TransportError::InvalidTrust);
            }
            Some(Proxy::all(proxy).map_err(|_| TransportError::InvalidTrust)?)
        } else { None };
        let mut roots = extra_roots;
        for pem in config.additional_root_pem {
            roots.push(Certificate::from_pem(&pem).map_err(|_| TransportError::InvalidTrust)?);
        }
        let builder = || {
            let mut builder = Client::builder()
                .user_agent(concat!("peerwork-sdk/", env!("CARGO_PKG_VERSION")))
                .redirect(Policy::none())
                .no_proxy();
            if let Some(proxy) = &proxy {
                builder = builder.proxy(proxy.clone());
            }
            for certificate in &roots {
                builder = builder.add_root_certificate(certificate.clone());
            }
            builder
        };
        let client = builder().timeout(config.timeout).build().map_err(|_| TransportError::Setup)?;
        // Reqwest's request timeout includes the entire body. The mailbox
        // consumer enforces the authenticated grant deadline independently.
        let mailbox_stream_client = builder().connect_timeout(config.timeout)
            .build().map_err(|_| TransportError::Setup)?;
        Ok(Self {
            origin,
            client,
            mailbox_stream_client,
            header_timeout: config.timeout,
            metrics:Default::default(),
            context_cache:Default::default(),
            record_page:Default::default(),
            socket_commands:Default::default(),
            discovery_cache:Default::default(),
            mailbox_key_proof:Default::default(),
            disk_cache:Default::default(),
            context_refresh: Default::default(),
            migration_source_clock:Default::default(),
            #[cfg(test)]
            journal_get_probe: Default::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn fail_one_journal_get_and_record_proofs(&self) {
        *self.journal_get_probe.lock().unwrap() = Some(Vec::new());
    }

    #[cfg(test)]
    pub(crate) fn take_journal_get_probe_proofs(&self) -> Vec<String> {
        self.journal_get_probe.lock().unwrap().take().unwrap()
    }

    pub(crate) fn trusted_origin(&self) -> &str {
        self.origin.as_str()
    }

    fn observe_migration_source_time(&self,response:&reqwest::Response){
        if !response.status().is_success() && response.status().as_u16()!=304{return;}
        let value=response.headers().get("X-Peerwork-Server-Time").and_then(|h|h.to_str().ok()).and_then(|s|s.parse::<u64>().ok());
        if let Some(value)=value.filter(|v|*v>0&&*v<=9_007_199_254_680_991){if let Ok(mut clock)=self.migration_source_clock.lock(){*clock=Some((value,Instant::now()));}}
    }
    /// Fresh TLS-bound source time for one-way migration GET proofs only.
    /// Ordinary commands still require their signed structure context.
    pub(crate) fn migration_source_time_ms(&self)->Option<u64>{
        let clock=self.migration_source_clock.lock().ok()?;let (time,observed)=clock.as_ref()?;let elapsed=observed.elapsed().as_millis();if elapsed>60_000{return None;}time.checked_add(elapsed as u64)
    }

    pub async fn discovery(
        &self,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        self.metrics.discovery.fetch_add(1,Ordering::Relaxed);
        let url = self.endpoint("/api/workspace/v1/discovery")?;
        let cached=self.discovery_cache.lock().ok().and_then(|saved|saved.clone());
        let mut request=self.client.get(url).header("Cache-Control","no-cache").header("Accept-Encoding","deflate");
        if let Some((tag,_))=&cached { request=request.header("If-None-Match",tag); }
        let send=self.measured_send(request.send());
        let response=tokio::select!{
            _=cancel.cancelled()=>return Err(TransportError::Cancelled),
            result=send=>result.map_err(map_network_error)?,
        };
        let etag=response.headers().get("ETag").and_then(|v|v.to_str().ok())
            .filter(|v|v.strip_prefix("W/\"").and_then(|v|v.strip_suffix('"'))
                .is_some_and(|v|v.len()==64&&v.bytes().all(|b|b.is_ascii_hexdigit())))
            .map(str::to_owned);
        self.observe_migration_source_time(&response);
        if response.status().as_u16()==304 {
            if let Some((_,wire))=cached.filter(|(tag,_)|Some(tag)==etag.as_ref()) {
                return Ok(ExactHttpResponse{status:200,wire:wire.to_vec()});
            }
        }
        let (response,etag)=if response.status().as_u16()==304{
            let send=self.measured_send(self.client.get(self.endpoint("/api/workspace/v1/discovery")?)
                .header("Cache-Control","no-cache").header("Accept-Encoding","deflate").send());
            let fallback=tokio::select!{
                _=cancel.cancelled()=>return Err(TransportError::Cancelled),
                result=send=>result.map_err(map_network_error)?,
            };
            self.observe_migration_source_time(&fallback);
            (read_negotiated_json(fallback,MAX_DISCOVERY_BYTES,cancel).await?,None)
        }else{(read_negotiated_json(response,MAX_DISCOVERY_BYTES,cancel).await?,etag)};
        if response.status==200 &&
            peerwork_core::discovery::parse_discovery_wire(&response.wire,MAX_DISCOVERY_BYTES).is_ok(){
            if let Ok(mut saved)=self.discovery_cache.lock() {
                *saved=etag.map(|tag|(tag,Arc::from(response.wire.as_slice())));
            }
        }
        Ok(response)
    }

    pub(crate) fn cached_mailbox_key_proof(&self,scope:[u8;32])->Option<serde_json::Value>{
        let mut cache=self.mailbox_key_proof.lock().ok()?;
        let index=cache.iter().position(|(saved,_)|*saved==scope)?;
        let entry=cache.remove(index)?;
        let proof=entry.1.clone();
        cache.push_back(entry);
        Some(proof)
    }

    pub(crate) fn remember_mailbox_key_proof(&self,scope:[u8;32],proof:serde_json::Value){
        // Retain up to 16 workspace proofs so multi-workspace watches never
        // evict each other's known_head into full key-proof downloads.
        if let Ok(mut cache)=self.mailbox_key_proof.lock(){
            cache.retain(|(saved,_)|*saved!=scope);
            cache.push_back((scope,proof));
            while cache.len()>16{cache.pop_front();}
        }
        self.flush_disk_cache_if_due(true);
    }

    pub(crate) fn bind_disk_cache(&self, path: std::path::PathBuf) {
        let Ok(mut slot) = self.disk_cache.lock() else { return; };
        if slot.is_some() { return; }
        *slot = Some((path.clone(), None));
        drop(slot);
        let Ok(meta) = std::fs::symlink_metadata(&path) else { return; };
        if !meta.is_file() || meta.len() == 0 || meta.len() > 12 * 1024 * 1024 { return; }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 { return; }
        }
        let Ok(raw) = std::fs::read(&path) else { return; };
        let Ok(saved) = serde_json::from_slice::<PersistedReadCache>(&raw) else { return; };
        if saved.v != 1 { return; }
        let dec32 = |s: &str| -> Option<[u8; 32]> {
            peerwork_core::crypto::decode_base64url(s).ok()?.try_into().ok()
        };
        if let Ok(mut cache) = self.record_page.lock() {
            if cache.record_pages.is_empty() {
                let mut total = 0usize;
                for (k, validator, history, author_digests, result) in saved.pages.into_iter().take(MAX_VERIFIED_RECORD_PAGES) {
                    let Some(key) = dec32(&k) else { continue; };
                    if result.len() > 1024 * 1024 || total + result.len() > MAX_RECORD_PAGE_CACHE_BYTES { break; }
                    total += result.len();
                    cache.record_pages.push_back((key, Arc::new(VerifiedRecordPage {
                        validator, history, author_digests, result: Arc::from(result),
                    })));
                }
            }
            if cache.scopes.is_empty() {
                for sc in saved.scopes.into_iter().take(MAX_AUTHOR_SCOPES) {
                    let Some(scope) = dec32(&sc.scope) else { continue; };
                    let mut out = ScopedRecordCache {
                        scope, routes: VecDeque::new(), authors: VecDeque::new(), messages: VecDeque::new(),
                    };
                    for (instance, record, context, protocol) in sc.routes.into_iter().take(128) {
                        out.routes.push_back(RecordRoute { instance, record, context, protocol });
                    }
                    let mut auth_bytes = 0usize;
                    for (d, w) in sc.authors.into_iter().take(MAX_CACHED_RECORD_AUTHORS_PER_SCOPE) {
                        if auth_bytes + w.len() > MAX_AUTHOR_CACHE_BYTES { break; }
                        auth_bytes += w.len();
                        out.authors.push_back((d, Arc::from(w)));
                    }
                    let mut msg_bytes = 0usize;
                    for (d, m) in sc.messages.into_iter().take(MAX_CACHED_MESSAGES_PER_SCOPE) {
                        if msg_bytes + m.len() > MAX_MESSAGE_CACHE_BYTES { break; }
                        msg_bytes += m.len();
                        out.messages.push_back((d, Arc::from(m)));
                    }
                    cache.scopes.push_back(out);
                }
            }
        }
        if let Ok(mut proofs) = self.mailbox_key_proof.lock() {
            if proofs.is_empty() {
                for (k, v) in saved.key_proofs.into_iter().take(16) {
                    if let Some(scope) = dec32(&k) { proofs.push_back((scope, v)); }
                }
            }
        }
    }

    fn flush_disk_cache_if_due(&self, force: bool) {
        let path = {
            let Ok(mut slot) = self.disk_cache.lock() else { return; };
            let Some((path, last)) = slot.as_mut() else { return; };
            if !force && last.is_some_and(|at| at.elapsed() < Duration::from_secs(2)) { return; }
            *last = Some(Instant::now());
            path.clone()
        };
        let enc32 = |b: &[u8; 32]| peerwork_core::crypto::base64url(b);
        let mut snap = PersistedReadCache { v: 1, ..Default::default() };
        if let Ok(cache) = self.record_page.lock() {
            let mut page_bytes = 0usize;
            let mut rev_pages = Vec::new();
            for (k, p) in cache.record_pages.iter().rev().take(96) {
                if page_bytes + p.result.len() > 6 * 1024 * 1024 { break; }
                page_bytes += p.result.len();
                rev_pages.push((enc32(k), p.validator.clone(), p.history.clone(), p.author_digests.clone(), p.result.to_string()));
            }
            rev_pages.reverse();
            snap.pages = rev_pages;
            for sc in &cache.scopes {
                let routes = sc.routes.iter().map(|r| (r.instance.clone(), r.record.clone(), r.context.clone(), r.protocol.clone())).collect();
                let mut auth_bytes = 0usize;
                let mut rev_auth = Vec::new();
                for (d, w) in sc.authors.iter().rev().take(256) {
                    if auth_bytes + w.len() > 2 * 1024 * 1024 { break; }
                    auth_bytes += w.len();
                    rev_auth.push((d.clone(), w.to_string()));
                }
                rev_auth.reverse();
                let mut msg_bytes = 0usize;
                let mut rev_msg = Vec::new();
                for (d, m) in sc.messages.iter().rev().take(64) {
                    if msg_bytes + m.len() > 1024 * 1024 { break; }
                    msg_bytes += m.len();
                    rev_msg.push((d.clone(), m.to_string()));
                }
                rev_msg.reverse();
                snap.scopes.push(PersistedScopeCache { scope: enc32(&sc.scope), routes, authors: rev_auth, messages: rev_msg });
            }
        }
        if let Ok(proofs) = self.mailbox_key_proof.lock() {
            snap.key_proofs = proofs.iter().map(|(k, v)| (enc32(k), v.clone())).collect();
        }
        let Ok(bytes) = serde_json::to_vec(&snap) else { return; };
        if bytes.len() > 12 * 1024 * 1024 { return; }
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut fh) = opts.open(&tmp) {
            use std::io::Write;
            if fh.write_all(&bytes).is_ok() && fh.flush().is_ok() {
                drop(fh);
                let _ = std::fs::rename(&tmp, &path);
                return;
            }
        }
        let _ = std::fs::remove_file(&tmp);
    }

    /// One anonymous selected publication page; never a journal fallback.
    pub(crate) async fn get_publication(&self,query:&[(String,String)],cancel:&CancellationToken)->Result<ExactHttpResponse,TransportError>{
        if query.len()>8||query.iter().any(|(k,v)|k.len()>32||v.len()>8192){return Err(TransportError::InvalidOrigin);}
        let mut url=self.endpoint("/api/workspace/v1/structure/public")?;
        {let mut pairs=url.query_pairs_mut();for(k,v)in query{pairs.append_pair(k,v);}}
        let response=tokio::select!{_=cancel.cancelled()=>return Err(TransportError::Cancelled),result=self.measured_send(self.client.get(url).header("Cache-Control","no-store").send()) =>result.map_err(map_network_error)?};
        read_bounded(response,1_048_576,cancel).await
    }

    pub(crate) async fn guard_time_capabilities(&self,cancel:&CancellationToken)->Result<ExactHttpResponse,TransportError> {
        let url=self.endpoint("/api/workspace/v1/guard-time-capabilities")?;
        let response=tokio::select!{_=cancel.cancelled()=>return Err(TransportError::Cancelled),result=self.measured_send(self.client.get(url).send()) =>result.map_err(map_network_error)?};
        read_bounded(response,16384,cancel).await
    }

    pub(crate) async fn structure_context(&self, nonce: &str, cancel: &CancellationToken) -> Result<ExactHttpResponse, TransportError> {
        self.metrics.context.fetch_add(1,Ordering::Relaxed);
        if nonce.len()!=43 || !nonce.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'_' || b==b'-') {
            return Err(TransportError::InvalidOrigin);
        }
        let mut url=self.endpoint("/api/workspace/v1/structure/context")?;
        url.query_pairs_mut().append_pair("nonce",nonce);
        let response=tokio::select! {
            _=cancel.cancelled()=>return Err(TransportError::Cancelled),
            result=self.measured_send(self.client.get(url).header("Cache-Control","no-store").send()) =>result.map_err(map_network_error)?,
        };
        read_bounded(response,8192,cancel).await
    }

    pub(crate) async fn install_capabilities(&self, cancel: &CancellationToken) -> Result<ExactHttpResponse, TransportError> {
        let url = self.endpoint("/api/workspace/v1/install-capabilities")?;
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = self.measured_send(self.client.get(url).send()) => result.map_err(map_network_error)?,
        };
        read_bounded(response, 16_384, cancel).await
    }

    /// Bounded anonymous read-view artifacts only. Never falls back to journal access.
    pub(crate) async fn get_public_read_view(&self, workspace: &str, artifact: &str, parameter: &str, max_bytes: usize, cancel: &CancellationToken) -> Result<ExactHttpResponse, TransportError> {
        let token = |v: &str| v.len() == 43 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        let hash = |v: &str| v.len() == 64 && v.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let observe = artifact == "observe";
        let valid = if observe { token(parameter) && max_bytes <= 2*1024*1024 } else {
            (artifact.strip_prefix("nodes/").is_some_and(hash) || artifact.strip_prefix("commits/").is_some_and(hash)) && hash(parameter) && max_bytes <= 2*1024*1024+196608
        };
        if !token(workspace) || !valid { return Err(TransportError::InvalidOrigin); }
        let mut url = self.endpoint(&format!("/api/workspace/v1/public/workspaces/{workspace}/read-view/{artifact}"))?;
        url.query_pairs_mut().append_pair(if observe { "nonce" } else { "root" }, parameter);
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = self.measured_send(self.client.get(url).header("Cache-Control", "no-store").send()) => result.map_err(map_network_error)?,
        };
        read_bounded(response, max_bytes, cancel).await
    }

    /// Signed protected-profile reads; path construction is fixed and independently bounded.
    pub(crate) async fn get_secure_read_view(&self, workspace: &str, artifact: &str,
        parameter: &str, proof: &str, max_bytes: usize, cancel: &CancellationToken)
        -> Result<ExactHttpResponse,TransportError> {
        let token=|v:&str| v.len()==43 && v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-');
        let hash=|v:&str| v.len()==64 && v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b));
        let observe=artifact=="observe";
        let valid=if observe {token(parameter)&&max_bytes<=2*1024*1024} else {
            (artifact.strip_prefix("nodes/").is_some_and(hash)||artifact.strip_prefix("commits/").is_some_and(hash))
                &&hash(parameter)&&max_bytes<=2*1024*1024+196608};
        if !token(workspace)||!valid||proof.is_empty()||proof.len()>12000 {return Err(TransportError::InvalidOrigin)}
        let mut url=self.endpoint(&format!("/api/workspace/v1/secure/workspaces/{workspace}/read-view/{artifact}"))?;
        url.query_pairs_mut().append_pair(if observe {"nonce"} else {"root"},parameter);
        let response=tokio::select! {
            _=cancel.cancelled()=>return Err(TransportError::Cancelled),
            result=self.measured_send(self.client.get(url).header("X-Peerwork-Read",proof).header("Cache-Control","no-store").send()) =>result.map_err(map_network_error)?,
        };
        read_bounded(response,max_bytes,cancel).await
    }

    /// Owner/publisher-signed read-model artifact publication. The body has its own signed command ID.
    pub(crate) async fn post_read_view_publication(&self, body:&[u8], proof:&str,
        cancel:&CancellationToken) -> Result<ExactHttpResponse,TransportError> {
        if body.len()>8*1024*1024||proof.is_empty()||proof.len()>12000{return Err(TransportError::ResponseTooLarge)}
        let url=self.endpoint("/api/workspace/v1/read-model/publications")?;
        let response=tokio::select! {
            _=cancel.cancelled()=>return Err(TransportError::Cancelled),
            result=self.measured_send(self.client.post(url).header("X-Peerwork-Read",proof).header("Content-Type","application/json").body(body.to_vec()).send()) =>result.map_err(map_network_error)?,
        };
        read_bounded(response,2*1024*1024,cancel).await
    }

    /// System-maintained structure page with original encrypted author evidence.
    pub(crate) async fn get_secure_current_page(&self, workspace:&str, nonce:&str, query:&str,
        proof:&str, cancel:&CancellationToken) -> Result<ExactHttpResponse,TransportError> {
        let token=|v:&str|v.len()==43&&v.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-');
        if !token(workspace)||!token(nonce)||query.len()>6000||query.is_empty()||!query.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')||proof.is_empty()||proof.len()>16000{return Err(TransportError::InvalidOrigin)}
        let mut url=self.endpoint(&format!("/api/workspace/v1/secure/workspaces/{workspace}/current-page"))?;
        url.query_pairs_mut().append_pair("nonce",nonce).append_pair("query",query);
        let response=tokio::select! {
            _=cancel.cancelled()=>return Err(TransportError::Cancelled),
            result=self.measured_send(self.client.get(url).header("X-Peerwork-Read",proof).header("Cache-Control","no-store").send()) =>result.map_err(map_network_error)?,
        };
        read_bounded(response,8*1024*1024,cancel).await
    }

    /// Anonymous public catalog GET. A caller must validate projected listing
    /// fields separately and re-hash exact package bytes before selection.
    pub(crate) async fn get_public_catalog(
        &self,
        path: &str,
        query: &[(&str, &str)],
        max_response_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        if !matches!(path, "/api/protocol-catalog/v1/packages")
            && !path
                .strip_prefix("/api/protocol-catalog/v1/packages/by-digest/")
                .is_some_and(|digest| {
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
                })
        {
            return Err(TransportError::InvalidOrigin);
        }
        let mut url = self.endpoint(path)?;
        if !query.is_empty() {
            if path != "/api/protocol-catalog/v1/packages" {
                return Err(TransportError::InvalidOrigin);
            }
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        let send = self.measured_send(self.client.get(url).send());
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = send => result.map_err(map_network_error)?,
        };
        read_bounded(response, max_response_bytes, cancel).await
    }

    /// Bulk transfer is bound by a core-verified Owner command and digest.
    /// Never export a database credential or redirect a signed request.
    pub(crate) async fn migration_upload(&self,jws:&str,bytes:Vec<u8>,cancel:&CancellationToken)->Result<ExactHttpResponse,TransportError>{
        if jws.len()>32768||bytes.len()>64*1024*1024{return Err(TransportError::InvalidOrigin);}
        let request=self.measured_send(self.client.post(self.endpoint("/api/workspace/v1/structure/migration-upload")?).header("X-Peerwork-Migration-JWS",jws).header("Content-Type","application/octet-stream").body(bytes).send());
        let response=tokio::select!{_=cancel.cancelled()=>return Err(TransportError::SubmittedUncertain),result=request=>result.map_err(|_|TransportError::SubmittedUncertain)?};
        read_bounded(response,MAX_COMMAND_RESPONSE_BYTES,cancel).await
    }
    pub(crate) async fn migration_source(&self,jws:&str,cancel:&CancellationToken)->Result<(ExactHttpResponse,Vec<u8>),TransportError>{
        if jws.len()>32768{return Err(TransportError::InvalidOrigin);}
        let request=self.measured_send(self.client.post(self.endpoint("/api/workspace/v1/structure/migration-source")?).header("X-Peerwork-Migration-JWS",jws).send());
        let response=tokio::select!{_=cancel.cancelled()=>return Err(TransportError::Cancelled),result=request=>result.map_err(map_network_error)?};
        if !response.status().is_success(){return Ok((read_bounded(response,MAX_COMMAND_RESPONSE_BYTES,cancel).await?,vec![]));}
        let receipt=response.headers().get("X-Peerwork-Migration-Receipt").and_then(|v|v.to_str().ok()).filter(|s|s.len()<=32768).ok_or(TransportError::InvalidOrigin)?;
        let wire=peerwork_core::crypto::decode_base64url(receipt).map_err(|_|TransportError::InvalidOrigin)?;
        let bytes=read_bounded(response,64*1024*1024,cancel).await?;
        Ok((ExactHttpResponse{status:bytes.status,wire},bytes.wire))
    }

    /// A typed, non-mutating structure read cannot leave an uncertain business
    /// submission. Preserve timeout/network/cancellation causes instead of
    /// classifying every failed HTTP POST as SubmittedUncertain.
    pub(crate) async fn post_structure_read(&self,signed:&peerwork_core::prepared_command::SignedPreparedCommand,cancel:&CancellationToken,prefer_minimal:bool, cached:Option<&VerifiedRecordPage>,known_authors:&[(String, Arc<str>)],standalone_history:Option<&str>)->Result<ExactHttpResponse,TransportError> {
        if peerwork_core::structure_execution::operation_kind(signed.proof().action_id())!=Some(peerwork_core::structure_execution::StructureOperationKind::Read)
            || !valid_command_path(signed.proof().path()) || signed.http_body().is_empty() || signed.http_body().len()>262_144 {
            return Err(TransportError::InvalidOrigin);
        }
        let mut request=self.client.post(self.endpoint(signed.proof().path())?)
            .header("content-type","application/json");
        let mut headers=vec![("X-Peerwork-Diagnostics","authorization-v1".to_owned())];
        if prefer_minimal&&signed.proof().action_id()=="structure.instance.resolve" {
            headers.push(("prefer","return=minimal".to_owned()));
        }
        let page=peerwork_core::structure_execution::is_record_page_read(signed.proof().action_id());
        let conditional=page || peerwork_core::structure_execution::is_conditional_result_read(signed.proof().action_id());
        request=request.header("Accept-Encoding","deflate");
        let echo=SignedEcho::of(signed.http_body());
        if echo.is_some(){headers.push(("x-peerwork-elide-echo","1".to_owned()));}
        if page {
            use peerwork_core::structure_execution::{RECORD_CONTENT_MEDIA_TYPE, RECORD_PAGE_VALIDATOR};
            let mut accept=match cached.map(|p|p.validator.as_str()) {
                Some(validator)=>format!("{RECORD_CONTENT_MEDIA_TYPE}, {RECORD_PAGE_VALIDATOR}{validator}"),
                None=>format!("{RECORD_CONTENT_MEDIA_TYPE}, application/json"),
            };
            if !known_authors.is_empty() {
                let inventory=known_authors.iter().map(|(id,_)| id.as_str()).collect::<Vec<_>>().join(".");
                accept.push_str(", application/json; pw-record-authors=");
                accept.push_str(&inventory);
            }
            headers.push(("accept",accept));
        } else if let Some(saved)=cached.filter(|_|conditional) {
            let prefix=peerwork_core::structure_execution::RESULT_VALIDATOR;
            let mut accept=format!("{prefix}{}",saved.validator);
            if let Some(inventory)=standalone_history.or(saved.history.as_ref().map(String::as_str)) {
                accept.push_str(", application/json; pw-history=");
                accept.push_str(inventory);
            }
            headers.push(("accept",accept));
        } else if let Some(inventory)=standalone_history.filter(|_|signed.proof().action_id()=="structure.conversation.messages.read") {
            headers.push(("accept",format!("application/json, application/json; pw-history={inventory}")));
        }
        if signed.proof().path()=="/api/workspace/v1/commands" {
            // A read changes nothing, so a lost one is simply asked again.
            if let Some(Ok(response))=self.socket_exchange(&headers,signed.http_body(),TransportError::Network,TransportError::Cancelled,cancel).await {
                return SignedEcho::restore(echo.as_ref(),response);
            }
            if cancel.is_cancelled(){return Err(TransportError::Cancelled);}
        }
        for (name,value) in headers{request=request.header(name,value);}
        let send=self.measured_send(request.body(signed.http_body().to_vec()).send());
        let response=tokio::select!{_=cancel.cancelled()=>return Err(TransportError::Cancelled),result=send=>result.map_err(map_network_error)?};
        let response=read_negotiated_json(response,MAX_COMMAND_RESPONSE_BYTES,cancel).await
            .and_then(|value|SignedEcho::restore(echo.as_ref(),value))?;
        #[cfg(test)]
        if TEST_DROP_NEXT_SECURE_POST_RESPONSE.swap(false,std::sync::atomic::Ordering::SeqCst){return Err(TransportError::Network);}
        Ok(response)
    }

    pub(crate) fn verified_record_page(&self, key: [u8; 32]) -> Option<Arc<VerifiedRecordPage>> {
        let mut cache = self.record_page.lock().ok()?;
        if let Some(index) = cache.record_pages.iter().position(|(saved, _)| *saved == key) {
            let entry = cache.record_pages.remove(index)?;
            let page = entry.1.clone();
            cache.record_pages.push_back(entry);
            return Some(page);
        }
        let index = cache.metadata_results.iter().position(|(saved, _)| *saved == key)?;
        let entry = cache.metadata_results.remove(index)?;
        let page = entry.1.clone();
        cache.metadata_results.push_back(entry);
        Some(page)
    }

    pub(crate) fn verified_record_route(&self, scope: [u8; 32], instance: &str, record: &str) -> Option<(String, String)> {
        let cache = self.record_page.lock().ok()?;
        let scoped = cache.scopes.iter().find(|s| s.scope == scope)?;
        let route = scoped.routes.iter().rev().find(|r| r.instance == instance && r.record == record)?;
        Some((route.context.clone(), route.protocol.clone()))
    }

    #[cfg(test)]
    pub(crate) fn verified_record_authors(&self, scope: [u8; 32]) -> Vec<(String, Arc<str>)> {
        self.verified_record_authors_for_page(scope, None, false)
    }

    pub(crate) fn verified_record_authors_for_page(&self, scope: [u8; 32], cached: Option<&VerifiedRecordPage>, continuation: bool) -> Vec<(String, Arc<str>)> {
        let Ok(cache) = self.record_page.lock() else { return Vec::new(); };
        let Some(scoped) = cache.scopes.iter().find(|s| s.scope == scope) else { return Vec::new(); };
        if let Some(page) = cached {
            let mut selected = Vec::with_capacity(MAX_WIRE_RECORD_AUTHORS);
            for digest in page.author_digests.iter().take(MAX_WIRE_RECORD_AUTHORS) {
                if let Some(entry) = scoped.authors.iter().find(|(saved, _)| saved == digest) {
                    selected.push(entry.clone());
                }
            }
            if !continuation && selected.len() < 8 {
                for entry in scoped.authors.iter().rev() {
                    if selected.len() >= 8 { break; }
                    if !selected.iter().any(|(d, _)| d == &entry.0) {
                        selected.push(entry.clone());
                    }
                }
            }
            return selected;
        }
        if continuation && scoped.authors.len() > MAX_WIRE_RECORD_AUTHORS {
            return Vec::new();
        }
        scoped.authors.iter().rev().take(MAX_WIRE_RECORD_AUTHORS).cloned().collect()
    }

    #[cfg(test)]
    pub(crate) fn verified_standalone_message_history(&self, scope: [u8; 32]) -> Option<(String, String)> {
        self.verified_message_history_for_page(scope, None)
    }

    pub(crate) fn verified_message_history_for_page(&self, scope: [u8; 32], cached: Option<&VerifiedRecordPage>) -> Option<(String, String)> {
        let mut digests: Vec<String> = Vec::with_capacity(32);
        let mut bodies: Vec<String> = Vec::with_capacity(32);
        let mut bytes = 16usize;
        if let Some(page) = cached {
            for (digest, raw) in active_message_entries(&page.result) {
                if digests.len() >= 32 || bytes + raw.len() + 1 > 900_000 { break; }
                if !digests.iter().any(|d| d == &digest) {
                    bytes += raw.len() + 1;
                    digests.push(digest);
                    bodies.push(raw);
                }
            }
        }
        let cache = self.record_page.lock().ok()?;
        if let Some(scoped) = cache.scopes.iter().find(|s| s.scope == scope) {
            for (digest, raw) in scoped.messages.iter().rev() {
                if digests.len() >= 32 { break; }
                if digests.iter().any(|d| d == digest) { continue; }
                if bytes + raw.len() + 1 > 900_000 { break; }
                bytes += raw.len() + 1;
                digests.push(digest.clone());
                bodies.push(raw.to_string());
            }
        }
        if digests.is_empty() { return None; }
        Some((digests.join("."), format!("{{\"messages\":[{}]}}", bodies.join(","))))
    }

    pub(crate) fn remember_pushed_conversation_message(&self, scope: [u8; 32], message: &peerwork_core::wire_json::WireValue) {
        use peerwork_core::{canonical::Path, crypto::{base64url, sha256}, wire_json::{canonical_wire_value, WireValue}};
        if message.get("state").and_then(WireValue::as_string).as_deref() != Some("ACTIVE") { return; }
        let Ok(canonical) = canonical_wire_value(message, Path::STRUCTURED) else { return; };
        if canonical.len() > 512 * 1024 { return; }
        let digest = base64url(&sha256(canonical.as_bytes()));
        if let Ok(mut cache) = self.record_page.lock() {
            let mut scoped = cache.scopes.iter().position(|s| s.scope == scope)
                .and_then(|index| cache.scopes.remove(index))
                .unwrap_or_else(|| ScopedRecordCache { scope, routes: VecDeque::new(), authors: VecDeque::new(), messages: VecDeque::new() });
            scoped.messages.retain(|(saved, _)| saved != &digest);
            scoped.messages.push_back((digest, Arc::from(canonical)));
            while scoped.messages.len() > MAX_CACHED_MESSAGES_PER_SCOPE {
                scoped.messages.pop_front();
            }
            cache.scopes.push_back(scoped);
            while cache.scopes.len() > MAX_AUTHOR_SCOPES {
                cache.scopes.pop_front();
            }
            while cache.scopes.iter().flat_map(|s| &s.messages).map(|(_, raw)| raw.len()).sum::<usize>() > MAX_MESSAGE_CACHE_BYTES {
                let Some(oldest) = cache.scopes.iter_mut().find(|s| !s.messages.is_empty()) else { break; };
                oldest.messages.pop_front();
            }
        }
        self.flush_disk_cache_if_due(false);
    }

    pub(crate) fn remember_verified_read(&self, key: [u8; 32], author_scope: Option<[u8; 32]>, result: &str, history_read: bool) {
        self.remember_verified_read_typed(key, author_scope, result, !history_read, history_read);
    }

    pub(crate) fn remember_verified_read_typed(&self, key: [u8; 32], scope_opt: Option<[u8; 32]>, result: &str, is_record_page: bool, history_read: bool) {
        if result.len() > 1024 * 1024 { return; }
        let history = if history_read { history_inventory(result) } else { None };
        let active_messages = if history_read && scope_opt.is_some() { active_message_entries(result) } else { Vec::new() };
        let value = if is_record_page && scope_opt.is_some() {
            peerwork_core::wire_json::parse_wire_json_bounded(result.as_bytes(), 40, 1024 * 1024).ok()
        } else {
            None
        };
        if let Ok(mut cache) = self.record_page.lock() {
            let mut author_digests = Vec::new();
            let mut new_authors = Vec::new();
            if let Some(ref val) = value {
                if let Some(peerwork_core::wire_json::WireValue::Object(sources)) = val.get("sources") {
                    for (_, source) in sources {
                        let (Some(digest), Some(wire)) = (source.get("intent_digest").and_then(|v| v.as_string()),
                            source.get("author_intent").and_then(|v| v.as_string())) else { continue; };
                        if wire.len() < MIN_CACHED_AUTHOR_BYTES || wire.len() > MAX_AUTHOR_CACHE_BYTES
                            || digest != peerwork_core::crypto::sha256_hex(wire.as_bytes()) { continue; }
                        if author_digests.len() < MAX_WIRE_RECORD_AUTHORS && !author_digests.contains(&digest) {
                            author_digests.push(digest.clone());
                        }
                        new_authors.push((digest, wire));
                    }
                }
            }
            let validator = peerwork_core::crypto::base64url(&peerwork_core::crypto::sha256(result.as_bytes()));
            let entry = (key, Arc::new(VerifiedRecordPage { validator, history, author_digests, result: Arc::from(result) }));
            if is_record_page {
                cache.record_pages.retain(|(saved, _)| saved != &key);
                cache.record_pages.push_back(entry);
                while cache.record_pages.len() > MAX_VERIFIED_RECORD_PAGES
                    || cache.record_pages.iter().map(|(_, page)| page.result.len()).sum::<usize>() > MAX_RECORD_PAGE_CACHE_BYTES {
                    cache.record_pages.pop_front();
                }
            } else {
                cache.metadata_results.retain(|(saved, _)| saved != &key);
                cache.metadata_results.push_back(entry);
                while cache.metadata_results.len() > MAX_VERIFIED_METADATA_RESULTS
                    || cache.metadata_results.iter().map(|(_, page)| page.result.len() + page.history.as_ref().map_or(0, String::len)).sum::<usize>() > MAX_METADATA_CACHE_BYTES {
                    cache.metadata_results.pop_front();
                }
            }
            let Some(scope) = scope_opt else { return; };
            let mut scoped = cache.scopes.iter().position(|s| s.scope == scope)
                .and_then(|index| cache.scopes.remove(index))
                .unwrap_or_else(|| ScopedRecordCache { scope, routes: VecDeque::new(), authors: VecDeque::new(), messages: VecDeque::new() });
            if let Some(val) = value {
                scoped.index_routes(&val);
            }
            for (digest, wire) in new_authors {
                scoped.authors.retain(|(saved, _)| saved != &digest);
                scoped.authors.push_back((digest, Arc::from(wire)));
                while scoped.authors.len() > MAX_CACHED_RECORD_AUTHORS_PER_SCOPE {
                    scoped.authors.pop_front();
                }
            }
            for (digest, canonical) in active_messages {
                scoped.messages.retain(|(saved, _)| saved != &digest);
                scoped.messages.push_back((digest, Arc::from(canonical)));
                while scoped.messages.len() > MAX_CACHED_MESSAGES_PER_SCOPE {
                    scoped.messages.pop_front();
                }
            }
            cache.scopes.push_back(scoped);
            while cache.scopes.len() > MAX_AUTHOR_SCOPES {
                cache.scopes.pop_front();
            }
            while cache.scopes.iter().flat_map(|s| &s.authors).map(|(_, wire)| wire.len()).sum::<usize>() > MAX_AUTHOR_CACHE_BYTES {
                let Some(oldest) = cache.scopes.iter_mut().find(|s| !s.authors.is_empty()) else { break; };
                oldest.authors.pop_front();
            }
            while cache.scopes.iter().flat_map(|s| &s.messages).map(|(_, raw)| raw.len()).sum::<usize>() > MAX_MESSAGE_CACHE_BYTES {
                let Some(oldest) = cache.scopes.iter_mut().find(|s| !s.messages.is_empty()) else { break; };
                oldest.messages.pop_front();
            }
        }
        if is_record_page || history_read {
            let terminal = is_record_page && result.contains("\"next_cursor\":null");
            self.flush_disk_cache_if_due(terminal);
        }
    }

    /// Internal primitive only. The caller must first bind a core-authenticated
    /// prepared command to the exact pending SQLite row and pinned discovery.
    pub(crate) async fn post_exact(
        &self,
        path: &str,
        body: Vec<u8>,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        self.post_exact_with_preference(path, body, cancel, false).await
    }

    pub(crate) async fn post_exact_with_preference(
        &self,
        path: &str,
        body: Vec<u8>,
        cancel: &CancellationToken,
        prefer_minimal: bool,
    ) -> Result<ExactHttpResponse, TransportError> {
        if !valid_command_path(path) || body.is_empty() || body.len() > 262_144 {
            return Err(TransportError::InvalidOrigin);
        }
        let url = self.endpoint(path)?;
        let mut request = self
            .client
            .post(url)
            .header("content-type", "application/json");
        let mut headers = vec![("X-Peerwork-Diagnostics", "authorization-v1".to_owned())];
        let command = path == "/api/workspace/v1/commands";
        if command {
            request = request.header("Accept-Encoding", "deflate");
        }
        let echo = if command { SignedEcho::of(&body) } else { None };
        if echo.is_some() {
            headers.push(("x-peerwork-elide-echo", "1".to_owned()));
        }
        if prefer_minimal {
            // A server ignoring the preference returns the full signed result.
            headers.extend([("prefer", "return=minimal".to_owned()), ("X-Peerwork-Key-Head", "epoch-v1".to_owned()),
                ("X-Peerwork-Key-Proof", "digest-v1".to_owned())]);
        }
        if command {
            if let Some(result) = self.socket_exchange(&headers, &body, TransportError::SubmittedUncertain, TransportError::SubmittedUncertain, cancel).await {
                #[cfg(test)]
                if TEST_DROP_NEXT_SECURE_POST_RESPONSE.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    return Err(TransportError::SubmittedUncertain);
                }
                return result.and_then(|value| SignedEcho::restore(echo.as_ref(), value).map_err(|_| TransportError::SubmittedUncertain));
            }
        }
        for (name, value) in headers { request = request.header(name, value); }
        let send = self.measured_send(request.body(body).send());
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::SubmittedUncertain),
            result = send => result.map_err(|_| TransportError::SubmittedUncertain)?,
        };
        let response = if command {
            read_negotiated_json(response, MAX_COMMAND_RESPONSE_BYTES, cancel).await
                .and_then(|value| SignedEcho::restore(echo.as_ref(), value))
        } else {
            read_bounded(response, MAX_COMMAND_RESPONSE_BYTES, cancel).await
        }.map_err(|_| TransportError::SubmittedUncertain)?;
        #[cfg(test)]
        if TEST_DROP_NEXT_SECURE_POST_RESPONSE.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err(TransportError::SubmittedUncertain);
        }
        Ok(response)
    }

    /// Submit a persisted exact admission packet with a fresh signed control
    /// proof for this route. Once sending starts, cancellation/network loss is
    /// uncertain and the caller must inspect signed control evidence first.
    pub(crate) async fn post_secure_admission_exact(
        &self,
        path: &str,
        body: Vec<u8>,
        read_proof: &str,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        if !valid_admission_post_path(path)
            || body.is_empty()
            || body.len() > 220_000
            || read_proof.is_empty()
            || read_proof.len() > 12000
        {
            return Err(TransportError::InvalidOrigin);
        }
        let url = self.endpoint(path)?;
        let send = self.measured_send(self
            .client
            .post(url)
            .header("content-type", "application/json")
            .header("X-Peerwork-Read", read_proof)
            .body(body)
            .send());
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::SubmittedUncertain),
            result = send => result.map_err(|_| TransportError::SubmittedUncertain)?,
        };
        read_bounded(response, MAX_COMMAND_RESPONSE_BYTES, cancel)
            .await
            .map_err(|_| TransportError::SubmittedUncertain)
    }

    /// Exact authenticated secure-journal GET. The caller supplies a fresh
    /// signed read proof bound to this complete canonical path and configured
    /// origin. The returned bytes are untrusted until full journal replay.
    pub(crate) async fn get_secure_journal_exact(
        &self,
        path: &str,
        read_proof: &str,
        max_response_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        if max_response_bytes == 0 || max_response_bytes > MAX_SECURE_JOURNAL_RESPONSE_BYTES {
            return Err(TransportError::ResponseTooLarge);
        }
        let workspace = path
            .strip_prefix("/api/workspace/v1/secure/workspaces/")
            .and_then(|tail| tail.split_once("/journal?"));
        if !workspace.is_some_and(|(id, query)| {
            id.len() == 43
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                && !query.is_empty()
                && !query.contains('#')
                && !query.contains('?')
                && !query.contains('/')
        }) || path.len() > 2048
            || read_proof.is_empty()
            || read_proof.len() > 12000
        {
            return Err(TransportError::InvalidOrigin);
        }
        let url = self.endpoint(path)?;
        #[cfg(test)]
        {
            if let Some(proofs) = self.journal_get_probe.lock().unwrap().as_mut() {
                proofs.push(peerwork_core::crypto::sha256_hex(read_proof.as_bytes()));
                if proofs.len() == 1 {
                    return Err(TransportError::Network);
                }
            }
        }
        let send = self.measured_send(self
            .client
            .get(url)
            .header("X-Peerwork-Read", read_proof)
            .send());
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = send => result.map_err(map_network_error)?,
        };
        self.observe_migration_source_time(&response);
        read_bounded(response, max_response_bytes, cancel).await
    }

    /// Anonymous journal bytes. Only the shared signed replay can authorize content.
    pub(crate) async fn get_public_journal_exact(&self, workspace:&str, after:u64, cancel:&CancellationToken)->Result<ExactHttpResponse,TransportError>{
        if !valid_identity_token(workspace){return Err(TransportError::InvalidOrigin)}
        let path=format!("/api/workspace/v1/public/secure/workspaces/{workspace}/journal?after={after}&limit=50");
        let send=self.measured_send(self.client.get(self.endpoint(&path)?).send());
        let response=tokio::select!{_ = cancel.cancelled()=>return Err(TransportError::Cancelled),result=send=>result.map_err(map_network_error)?};
        read_bounded(response,8*1024*1024,cancel).await
    }

    /// Exact actor-authenticated PUBLIC workspace administration snapshot.
    /// The response is ordinary JSON; callers must compare it to the
    /// compiler-derived artifact and command-bound signed receipts.
    pub(crate) async fn get_public_workspace_snapshot(
        &self,
        workspace_id: &str,
        read_proof: &str,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        let path = format!("/api/workspace/v1/admin/workspaces/{workspace_id}");
        if !valid_identity_token(workspace_id)
            || read_proof.is_empty()
            || read_proof.len() > 12_000
        {
            return Err(TransportError::InvalidOrigin);
        }
        let url = self.endpoint(&path)?;
        let send = self.measured_send(self
            .client
            .get(url)
            .header("X-Peerwork-Read", read_proof)
            .send());
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = send => result.map_err(|_| TransportError::Network)?,
        };
        read_bounded(response, MAX_COMMAND_RESPONSE_BYTES, cancel).await
    }

    /// Exact authenticated admission control GET. The signed read proof must
    /// bind this same path and configured origin; returned service labels are
    /// untrusted until signed artifacts and saved pins verify.
    pub(crate) async fn get_secure_invitation_exact(
        &self,
        path: &str,
        read_proof: &str,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        let id = path.strip_prefix("/api/workspace/v1/secure/invitations/");
        if !id.is_some_and(|id| {
            id.len() == 43
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        }) || read_proof.is_empty()
            || read_proof.len() > 12000
        {
            return Err(TransportError::InvalidOrigin);
        }
        let url = self.endpoint(path)?;
        let send = self.measured_send(self
            .client
            .get(url)
            .header("connection", "close")
            .header("X-Peerwork-Read", read_proof)
            .send());
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = send => result.map_err(map_network_error)?,
        };
        read_bounded(response, 220_000, cancel).await
    }

    /// Fixed-origin exact browser request read; never accepts a caller URL.
    pub(crate) async fn get_browser_approval_request(&self, workspace:&str, request:&str, proof:&str, cancel:&CancellationToken)->Result<ExactHttpResponse,TransportError> {
        let valid=|v:&str|v.len()==43 && v.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_'));
        if !valid(workspace)||!valid(request)||proof.is_empty()||proof.len()>12000 { return Err(TransportError::InvalidOrigin); }
        let path=format!("/api/workspace/v1/admin/workspaces/{workspace}/browser-requests/{request}");
        let send=self.measured_send(self.client.get(self.endpoint(&path)?).header("X-Peerwork-Read",proof).send());
        let response=tokio::select! { _=cancel.cancelled()=>return Err(TransportError::Cancelled), result=send=>result.map_err(map_network_error)?, };
        read_bounded(response,262_144,cancel).await
    }

    /// Exact authenticated identity-directory read. A directory response is
    /// still untrusted until its signed chain and local continuity pin verify.
    pub(crate) async fn get_secure_identity_keys_exact(
        &self,
        path: &str,
        read_proof: &str,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        let actor = path.strip_prefix("/api/workspace/v1/secure/identity-keys/");
        if !actor.is_some_and(valid_identity_token)
            || read_proof.is_empty()
            || read_proof.len() > 12_000
        {
            return Err(TransportError::InvalidOrigin);
        }
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = self.measured_send(self.client.get(self.endpoint(path)?)
                .header("X-Peerwork-Read", read_proof).send()) =>
                result.map_err(map_network_error)?,
        };
        // A valid 128-entry history can exceed a single small control item.
        // Each published entry is capped at 8 KiB by the service route.
        read_bounded(response, 2 * 1024 * 1024, cancel).await
    }

    /// Authenticated recipient-scoped grant list. The response remains
    /// untrusted until every selected signed grant, policy, and journal
    /// checkpoint is reverified by the private activation consumer.
    pub(crate) async fn get_secure_key_grants_exact(
        &self,
        path: &str,
        read_proof: &str,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        let workspace = path
            .strip_prefix("/api/workspace/v1/secure/workspaces/")
            .and_then(|tail| tail.strip_suffix("/key-grants"));
        if !workspace.is_some_and(valid_identity_token)
            || read_proof.is_empty()
            || read_proof.len() > 12_000
        {
            return Err(TransportError::InvalidOrigin);
        }
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = self.measured_send(self.client.get(self.endpoint(path)?)
                .header("X-Peerwork-Read", read_proof).send()) =>
                result.map_err(map_network_error)?,
        };
        read_bounded(response, 2 * 1024 * 1024, cancel).await
    }

    /// Submit a previously protected exact signed v1 directory entry.
    /// Failure after sending begins leaves its outcome uncertain.
    pub(crate) async fn post_secure_identity_key_exact(
        &self,
        body: Vec<u8>,
        read_proof: &str,
        cancel: &CancellationToken,
    ) -> Result<ExactHttpResponse, TransportError> {
        if body.is_empty()
            || body.len() > 8_192
            || read_proof.is_empty()
            || read_proof.len() > 12_000
        {
            return Err(TransportError::InvalidOrigin);
        }
        let path = "/api/workspace/v1/secure/identity-keys";
        let response = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::SubmittedUncertain),
            result = self.measured_send(self.client.post(self.endpoint(path)?)
                .header("content-type", "application/json")
                .header("X-Peerwork-Read", read_proof)
                .body(body).send()) =>
                result.map_err(|_| TransportError::SubmittedUncertain)?,
        };
        read_bounded(response, MAX_COMMAND_RESPONSE_BYTES, cancel)
            .await
            .map_err(|_| TransportError::SubmittedUncertain)
    }

    fn endpoint(&self, path: &str) -> Result<Url, TransportError> {
        self.origin
            .join(path)
            .map_err(|_| TransportError::InvalidOrigin)
    }
}

fn selected_proxy(
    configured: Option<String>,
    environment: Result<String, std::env::VarError>,
) -> Result<Option<String>, TransportError> {
    match configured {
        Some(proxy) => Ok(Some(proxy)),
        None => match environment {
            Ok(proxy) => Ok(Some(proxy)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(TransportError::InvalidTrust),
        },
    }
}

fn valid_identity_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_command_path(path: &str) -> bool {
    matches!(
        path,
        "/api/workspace/v1/commands"
            | "/api/workspace/v1/catalog/upload"
            | "/api/workspace/v1/private/packages/upload"
            | "/api/workspace/v1/secure/workspaces"
    ) || path
        .strip_prefix("/api/workspace/v1/browser/sessions/")
        .and_then(|tail| tail.strip_suffix("/commands"))
        .is_some_and(|id| {
            id.len() == 43
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
        || path
            .strip_prefix("/api/workspace/v1/secure/workspaces/")
            .and_then(|tail| tail.strip_suffix("/commits"))
            .is_some_and(|id| {
                id.len() == 43
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            })
}

fn valid_admission_post_path(path: &str) -> bool {
    if path == "/api/workspace/v1/secure/invitations" {
        return true;
    }
    path.strip_prefix("/api/workspace/v1/secure/invitations/")
        .and_then(|tail| {
            tail.strip_suffix("/decision")
                .or_else(|| tail.strip_suffix("/key-grants"))
                .or_else(|| tail.strip_suffix("/receipt"))
        })
        .is_some_and(|id| {
            id.len() == 43
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

fn map_network_error(error: reqwest::Error) -> TransportError {
    if error.is_timeout() {
        TransportError::Timeout
    } else {
        TransportError::Network
    }
}

// Only discovery and record pages opt in. Keep the same independent limit on
// transferred and decoded bytes. Signature checks consume the original JSON.
/// The result of a write or mailbox control repeats the signed command it
/// answers. The service may send a tag in its place. The tag is a digest of that command, so nothing written earlier
/// can contain it. Restoring gives the exact original bytes before any parsing
/// or verification, and a service that ignores the offer needs no restoring.
struct SignedEcho {
    signed: String,
    tag: String,
}

impl SignedEcho {
    fn of(body: &[u8]) -> Option<Self> {
        #[derive(serde::Deserialize)]
        struct Envelope { jws: String }
        let signed = serde_json::from_slice::<Envelope>(body).ok()?.jws;
        // Only text that JSON never escapes can be restored byte for byte.
        if signed.is_empty() || !signed.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
            return None;
        }
        let digest = peerwork_core::crypto::base64url(&peerwork_core::crypto::sha256(signed.as_bytes()));
        Some(Self { tag: format!("~{}", &digest[..16]), signed })
    }

    fn restore(echo: Option<&Self>, mut response: ExactHttpResponse) -> Result<ExactHttpResponse, TransportError> {
        let Some(echo) = echo else { return Ok(response); };
        // Not text, or nothing elided: the ordinary reader judges it unchanged.
        let Ok(text) = std::str::from_utf8(&response.wire) else { return Ok(response); };
        let copies = text.matches(&echo.tag).count();
        if copies == 0 { return Ok(response); }
        if text.len().saturating_add(copies.saturating_mul(echo.signed.len())) > MAX_COMMAND_RESPONSE_BYTES {
            return Err(TransportError::Network);
        }
        response.wire = text.replace(&echo.tag, &echo.signed).into_bytes();
        Ok(response)
    }
}

async fn read_negotiated_json(
    response: reqwest::Response,
    limit: usize,
    cancel: &CancellationToken,
) -> Result<ExactHttpResponse, TransportError> {
    let mut codings = response.headers().get_all("content-encoding").iter();
    let compressed = match codings.next() {
        None => false,
        Some(v) if v.as_bytes().eq_ignore_ascii_case(b"identity") => false,
        Some(v) if v.as_bytes().eq_ignore_ascii_case(b"deflate") => true,
        _ => return Err(TransportError::Network),
    };
    if codings.next().is_some() {
        return Err(TransportError::Network);
    }
    let mut result = read_bounded(response, limit, cancel).await?;
    if compressed {
        result.wire = inflate_json(&result.wire, limit, cancel).await?;
    }
    Ok(result)
}

pub(crate) async fn inflate_json(
    mut input: &[u8],
    limit: usize,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, TransportError> {
    use miniz_oxide::inflate::{core::{decompress, inflate_flags, DecompressorOxide}, TINFLStatus};
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
        | inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER;
    let mut state = Box::<DecompressorOxide>::default();
    let mut output = Vec::new();
    loop {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        let offset = output.len();
        let next = (offset + offset.clamp(4096, 65536)).min(limit);
        if next > output.capacity() {
            let capacity = (output.capacity() * 2).max(next).min(limit);
            output.reserve_exact(capacity - offset);
        }
        output.resize(next, 0);
        let (status, consumed, written) = decompress(&mut state, input, &mut output, offset, flags);
        input = &input[consumed..];
        output.truncate(offset + written);
        match status {
            TINFLStatus::Done if input.is_empty() => return Ok(output),
            TINFLStatus::HasMoreOutput if output.len() >= limit => return Err(TransportError::ResponseTooLarge),
            TINFLStatus::HasMoreOutput if written > 0 => tokio::task::yield_now().await,
            _ => return Err(TransportError::Network),
        }
    }
}

async fn read_bounded(
    mut response: reqwest::Response,
    limit: usize,
    cancel: &CancellationToken,
) -> Result<ExactHttpResponse, TransportError> {
    if response.status().is_redirection() {
        return Err(TransportError::Redirect);
    }
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(TransportError::ResponseTooLarge);
    }
    let status = response.status().as_u16();
    let mut wire = Vec::new();
    loop {
        let chunk = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled),
            result = response.chunk() => result.map_err(map_network_error)?,
        };
        match chunk {
            Some(chunk) if chunk.len() > limit.saturating_sub(wire.len()) => {
                return Err(TransportError::ResponseTooLarge);
            }
            Some(chunk) => wire.extend_from_slice(&chunk),
            None => return Ok(ExactHttpResponse { status, wire }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn an_elided_command_is_restored_byte_for_byte_and_bounded() {
        let reply = |wire: &str| ExactHttpResponse { status: reqwest::StatusCode::OK.into(), wire: wire.as_bytes().to_vec() };
        let echo = SignedEcho::of(br#"{"jws":"aaa.bbb.ccc","detached_body":"x"}"#).unwrap();
        // The service computes the same tag; see workspace-echo.test.js.
        assert_eq!(echo.tag, "~zoh6juzga6MpwYi5");
        let original = r#"{"result":{"author_intent":"aaa.bbb.ccc","copy":"aaa.bbb.ccc"}}"#;
        let elided = original.replace("aaa.bbb.ccc", &echo.tag);
        assert_eq!(SignedEcho::restore(Some(&echo), reply(&elided)).unwrap().wire, original.as_bytes());
        // An older service sends the full text, and errors pass through.
        assert_eq!(SignedEcho::restore(Some(&echo), reply(original)).unwrap().wire, original.as_bytes());
        assert_eq!(SignedEcho::restore(None, reply(&elided)).unwrap().wire, elided.as_bytes());
        let long = SignedEcho { signed: "a".repeat(200_000), tag: echo.tag.clone() };
        assert!(SignedEcho::restore(Some(&long), reply(&echo.tag.repeat(1000))).is_err());
        assert!(SignedEcho::of(br#"{"jws":"a\"b"}"#).is_none());
        assert!(SignedEcho::of(b"not json").is_none());
    }

    #[tokio::test]
    async fn lost_socket_command_does_not_clear_a_newer_socket() {
        let transport = HttpTransport::new(TransportConfig::new("https://example.invalid")).unwrap();
        let (out_old, mut rx_old) = tokio::sync::mpsc::channel(4);
        let (out_new, rx_new) = tokio::sync::mpsc::channel(4);
        let old = crate::socket_commands::SocketCommands::new(out_old);
        let newer = crate::socket_commands::SocketCommands::new(out_new);
        transport.use_socket_commands(old);
        let cmd = serde_json::json!({"action_id":"structure.mailbox.ack","workspace_id":"W"}).to_string();
        let body = serde_json::json!({"jws":format!("e30.{}.{}",peerwork_core::crypto::base64url(cmd.as_bytes()),peerwork_core::crypto::base64url(&[7;64]))}).to_string().into_bytes();
        let cancel = CancellationToken::new();
        let lost_fut = transport.socket_exchange(&[], &body, TransportError::SubmittedUncertain, TransportError::Cancelled, &cancel);
        let replace = async {
            let pending = rx_old.recv().await.unwrap();
            // A newer receiving socket replaces the old one before the old reply fails.
            transport.use_socket_commands(newer.clone());
            drop(pending.reply);
        };
        let (result, ()) = tokio::join!(lost_fut, replace);
        assert!(matches!(result, Some(Err(TransportError::SubmittedUncertain))));
        // The newer socket remains active for subsequent commands.
        let active = transport.socket_commands.lock().unwrap().clone();
        assert!(active.is_some_and(|current| current.same_connection(&newer)));
        drop(rx_new);
    }

    #[tokio::test]
    async fn timed_out_socket_command_quarantines_without_clearing_live_socket_handle() {
        let mut cfg = TransportConfig::new("https://example.invalid");
        cfg.timeout = Duration::from_millis(40);
        let transport = HttpTransport::new(cfg).unwrap();
        let (out, mut rx) = tokio::sync::mpsc::channel(4);
        let sc = crate::socket_commands::SocketCommands::new(out);
        transport.use_socket_commands(sc.clone());
        let cmd = serde_json::json!({"action_id":"structure.mailbox.ack","workspace_id":"W"}).to_string();
        let body = serde_json::json!({"jws":format!("e30.{}.{}",peerwork_core::crypto::base64url(cmd.as_bytes()),peerwork_core::crypto::base64url(&[7;64]))}).to_string().into_bytes();
        let cancel = CancellationToken::new();

        // Hold the oneshot open so exchange times out instead of closing.
        let timed_out = async {
            transport.socket_exchange(&[], &body, TransportError::Network, TransportError::Cancelled, &cancel).await
        };
        let hold = async {
            let pending = rx.recv().await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            pending
        };
        let (res, _held) = tokio::join!(timed_out, hold);
        assert!(matches!(res, Some(Err(TransportError::Network))));
        assert!(sc.is_suspect(), "timeout quarantines the socket handle");
        assert!(transport.socket_commands.lock().unwrap().as_ref().is_some_and(|active| active.same_connection(&sc)),
            "timeout must not clear self.socket_commands so monotonic IDs and bases survive");
        // While suspect, socket_exchange immediately yields None (0ms HTTPS fallback).
        assert!(transport.socket_exchange(&[], &body, TransportError::Network, TransportError::Cancelled, &cancel).await.is_none());
        // Inbound proof of life unquarantines the same socket handle.
        sc.note_inbound();
        assert!(!sc.is_suspect());
    }

    #[tokio::test]
    async fn send_phase_scope_excludes_interleaved_and_spawned_work_and_survives_cancellation(){
        let transport=HttpTransport::new(TransportConfig::new("https://example.invalid")).unwrap();
        tokio::join!(
            track_foreground_send(async{let _phase=transport.phase(ClientPhase::BodyPrepare);tokio::task::yield_now().await;}),
            async{let _phase=transport.phase(ClientPhase::BodyPrepare);tokio::task::yield_now().await;}
        );
        assert_eq!(transport.metrics()["local_phases"]["body_prepare"]["count"],2);
        assert_eq!(transport.metrics()["send_execution_phases"]["body_prepare"]["count"],1);
        let other=transport.clone();
        track_foreground_send(async{
            let _phase=transport.phase(ClientPhase::BodyPrepare);
            tokio::spawn(async move{let _phase=other.phase(ClientPhase::BodyPrepare);tokio::task::yield_now().await;}).await.unwrap();
        }).await;
        let(tx,rx)=tokio::sync::oneshot::channel();
        let mut pending=Box::pin(track_foreground_send(async{
            let _phase=transport.phase(ClientPhase::BodyPrepare);
            let _=tx.send(());
            std::future::pending::<()>().await;
        }));
        tokio::select!{_=pending.as_mut()=>panic!("pending scope unexpectedly finished"),_=rx=>{}}
        drop(pending);
        // Scope restoration and timer Drop must work even when the whole
        // caller future is cancelled, not just on the successful branch.
        drop(transport.phase(ClientPhase::BodyPrepare));
        assert_eq!(transport.metrics()["local_phases"]["body_prepare"]["count"],6);
        assert_eq!(transport.metrics()["send_execution_phases"]["body_prepare"]["count"],3);
        assert_eq!(transport.metrics()["send_execution_phases"]["http_roundtrip"]["count"],0);
    }

    #[test]
    fn authorization_cache_advances_monotonically_without_extending_verified_expiry(){
        use ed25519_dalek::{Signer,SigningKey};
        use peerwork_core::crypto::base64url;
        let signing=SigningKey::from_bytes(&[7u8;32]);let key=base64url(signing.verifying_key().as_bytes());
        let nonce=base64url(&[1u8;32]);let time=1230000000000u64;
        let header=base64url(serde_json::json!({"alg":"EdDSA","typ":peerwork_core::structure_context::CONTEXT_TYPE,"kid":key}).to_string().as_bytes());
        let payload=base64url(serde_json::json!({"v":1,"audience":"test","profile":"backend-structure-v1","nonce":nonce,"idempotency":"BUSINESS_INTENT_V1","assurance":"BACKEND_CURRENT_STATE","authorization_ttl_ms":600000,"server_time_ms":time}).to_string().as_bytes());
        let input=format!("{header}.{payload}");let signature=base64url(&signing.sign(input.as_bytes()).to_bytes());
        let wire=serde_json::json!({"context":format!("{input}.{signature}")}).to_string();
        let context=peerwork_core::structure_context::verify_structure_context(wire.as_bytes(),&nonce,&"test".encode_utf16().collect::<Vec<_>>(),&key).unwrap();
        let transport=HttpTransport::new(local_config("http://127.0.0.1:1".into())).unwrap();
        assert!(transport.cached_context(&key).is_none());
        transport.remember_context(&key,&context,Instant::now()-Duration::from_secs(45));
        let shared=transport.clone();let window=shared.cached_context(&key).unwrap();
        assert!((time+45000..time+46000).contains(&window.server_time_ms()));
        assert_eq!(window.expires_at_ms(),time+600000);
        assert!(shared.cached_context("another-service-key").is_none());
        transport.remember_context(&key,&context,Instant::now()-Duration::from_secs(540));
        assert!(shared.cached_context(&key).is_none(),"a cached anchor cannot extend itself");
    }

    #[test]
    fn slow_signed_context_keeps_inbound_lower_bound_independent_of_wall_clock_skew(){
        use ed25519_dalek::{Signer,SigningKey};
        use peerwork_core::crypto::base64url;
        let signing=SigningKey::from_bytes(&[7u8;32]);let key=base64url(signing.verifying_key().as_bytes());
        let nonce=base64url(&[1u8;32]);let now=Instant::now();
        // Arbitrarily distant service epochs exercise either sign of wall-clock
        // skew. No OS clock is consulted or changed by this calculation.
        for time in [1u64,1_230_000_000_000,4_000_000_000_000] {
            let header=base64url(serde_json::json!({"alg":"EdDSA","typ":peerwork_core::structure_context::CONTEXT_TYPE,"kid":key}).to_string().as_bytes());
            let payload=base64url(serde_json::json!({"v":1,"audience":"test","profile":"backend-structure-v1","nonce":nonce,"idempotency":"BUSINESS_INTENT_V1","assurance":"BACKEND_CURRENT_STATE","authorization_ttl_ms":600000,"server_time_ms":time}).to_string().as_bytes());
            let input=format!("{header}.{payload}");let signature=base64url(&signing.sign(input.as_bytes()).to_bytes());
            let wire=serde_json::json!({"context":format!("{input}.{signature}")}).to_string();
            let context=peerwork_core::structure_context::verify_structure_context(wire.as_bytes(),&nonce,&"test".encode_utf16().collect::<Vec<_>>(),&key).unwrap();
            let transport=HttpTransport::new(local_config("http://127.0.0.1:1".into())).unwrap();
            *transport.context_cache.lock().unwrap()=Some((key.clone(),context,now-Duration::from_millis(27500),now-Duration::from_millis(500)));
            let clock=transport.cached_context_at(&key,now).unwrap();
            assert_eq!(clock.server_time_ms(),time+27500,"issuance estimate is unchanged");
            assert_eq!(clock.server_time_lower_bound_ms(),time+500);
            assert_eq!(clock.expires_at_ms(),time+600000);
            let frame_time=time+600;
            assert!(frame_time<clock.server_time_ms().saturating_sub(1000),"old lower bound rejects a timely frame after slow context setup");
            assert!(frame_time>=clock.server_time_lower_bound_ms().saturating_sub(1000));
            assert!(frame_time<clock.expires_at_ms());
            let later=transport.cached_context_at(&key,now+Duration::from_secs(1)).unwrap();
            assert_eq!(later.server_time_lower_bound_ms(),time+1500);
            assert_eq!(later.server_time_ms(),time+28500);
            assert!(transport.cached_context_at(&key,now+Duration::from_secs(540)).is_none());
        }
    }

    #[tokio::test]
    async fn migration_source_clock_uses_service_time_and_monotonic_expiry(){
        let (origin,server)=one_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Peerwork-Server-Time: 1230000000000\r\nConnection: close\r\n\r\n{}").await;
        let transport=HttpTransport::new(local_config(origin)).unwrap();assert!(transport.migration_source_time_ms().is_none());transport.discovery(&CancellationToken::new()).await.unwrap();server.await.unwrap();let now=transport.migration_source_time_ms().unwrap();assert!((1230000000000..1230000002000).contains(&now));
        *transport.migration_source_clock.lock().unwrap()=Some((1230000000000,Instant::now()-Duration::from_secs(61)));assert!(transport.migration_source_time_ms().is_none());
    }
    #[tokio::test]
    async fn migration_source_clock_rejects_missing_invalid_and_error_response_headers(){
        for response in [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".as_slice(),b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Peerwork-Server-Time: -1\r\nConnection: close\r\n\r\n{}",b"HTTP/1.1 503 Unavailable\r\nContent-Length: 2\r\nX-Peerwork-Server-Time: 1230000000000\r\nConnection: close\r\n\r\n{}"]{let (origin,server)=one_response(response).await;let transport=HttpTransport::new(local_config(origin)).unwrap();transport.discovery(&CancellationToken::new()).await.unwrap();server.await.unwrap();assert!(transport.migration_source_time_ms().is_none());}
    }

    #[test]
    fn explicit_proxy_selection_is_opt_in_and_config_takes_precedence() {
        assert_eq!(selected_proxy(None, Err(std::env::VarError::NotPresent)).unwrap(), None);
        assert_eq!(selected_proxy(None, Ok("http://127.0.0.1:1234".into())).unwrap(),
            Some("http://127.0.0.1:1234".into()));
        assert_eq!(selected_proxy(Some("http://127.0.0.1:4321".into()),
            Ok("http://127.0.0.1:1234".into())).unwrap(),
            Some("http://127.0.0.1:4321".into()));
        assert!(matches!(selected_proxy(None, Err(std::env::VarError::NotUnicode(
            std::ffi::OsString::from("invalid")))), Err(TransportError::InvalidTrust)));
    }

    async fn one_response(response: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}/", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 2048];
            let _ = socket.read(&mut request).await.unwrap();
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        (origin, task)
    }

    fn local_config(origin: String) -> TransportConfig {
        let mut config = TransportConfig::new(origin);
        config.allow_loopback_http = true;
        config
    }

    #[tokio::test]
    async fn mailbox_stream_bounds_headers_and_keeps_the_body_open() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = local_config(format!("http://{}/", listener.local_addr().unwrap()));
        config.timeout = Duration::from_millis(200);
        let (body_ready, release_body) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 2048];
            socket.read(&mut request).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 4\r\nConnection: close\r\n\r\n").await.unwrap();
            release_body.await.unwrap();
            socket.write_all(b"data").await.unwrap();
            let (_slow_headers, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let transport = HttpTransport::new(config).unwrap();
        let cancel = CancellationToken::new();
        let response = transport.mailbox_stream("token", &cancel).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        body_ready.send(()).unwrap();
        assert_eq!(&response.bytes().await.unwrap()[..], b"data");
        assert!(matches!(
            transport.mailbox_stream("token", &cancel).await,
            Err(TransportError::Timeout)
        ));
        server.abort();
    }

    #[test]
    fn verified_routes_are_bounded_and_isolated() {
        let http = HttpTransport::new(local_config("http://127.0.0.1:9000/".into())).unwrap();
        let instance="I".repeat(43);
        let context="C".repeat(43);
        let protocol="a".repeat(64);
        let scope=record_scope("key","actor","space");
        let id=|i| format!("{i:043}");
        for i in 0..129 {
            let page=serde_json::json!({"instance_id":instance,"records":[{"instance_id":instance,
                "record_id":id(i),"execution_context_id":context,"protocol_digest":protocol}]});
            http.remember_verified_read([0;32],Some(scope),&page.to_string(),false);
        }
        assert!(http.verified_record_route(scope,&instance,&id(0)).is_none());
        assert_eq!(http.verified_record_route(scope,&instance,&id(1)),Some((context.clone(),protocol.clone())));
        assert!(http.verified_record_route(scope,"other",&id(1)).is_none());
        for other in [record_scope("key","other","space"),record_scope("changed","actor","space"),record_scope("key","actor","other")] {
            assert!(http.verified_record_route(other,&instance,&id(1)).is_none());
        }
        // Up to 4 workspace scopes coexist without wiping each other; a 5th evicts the LRU scope.
        for s in [[1;32],[2;32],[3;32]] {
            http.remember_verified_read([0;32],Some(s),"{}",false);
        }
        assert_eq!(http.verified_record_route(scope,&instance,&id(1)),Some((context,protocol)));
        http.remember_verified_read([0;32],Some([4;32]),"{}",false);
        assert!(http.verified_record_route(scope,&instance,&id(1)).is_none());
    }

    #[test]
    fn verified_pages_respect_count_and_total_byte_bounds() {
        let http = HttpTransport::new(local_config("http://127.0.0.1:9000/".into())).unwrap();
        let key = |i: u16| {
            let mut k = [0u8; 32];
            k[..2].copy_from_slice(&i.to_le_bytes());
            k
        };
        for i in 0..=256 {
            http.remember_verified_read(key(i), Some([1; 32]), "{}", false);
        }
        assert!(http.verified_record_page(key(0)).is_none());
        assert!(http.verified_record_page(key(1)).is_some());
        http.remember_verified_read(key(257), Some([1; 32]), "{}", false);
        assert!(http.verified_record_page(key(2)).is_none());
        assert!(http.verified_record_page(key(1)).is_some());
        let large = format!(r#""{}""#, "x".repeat(1024 * 1024 - 2));
        // Metadata cache stays isolated from record-page cache and bounded at 4 MiB.
        http.remember_verified_read_typed(key(900), Some([1; 32]), "{}", false, false);
        for i in 258..276 {
            http.remember_verified_read(key(i), Some([1; 32]), &large, false);
        }
        assert!(http.verified_record_page(key(258)).is_none());
        assert_eq!(http.record_page.lock().unwrap().record_pages.len(), 16);
        assert_eq!(&*http.verified_record_page(key(260)).unwrap().result, large);
        assert!(http.verified_record_page(key(900)).is_some(), "record-page scans must not evict metadata validators");
    }

    #[test]
    fn verified_authors_admit_512b_intents_retain_4_scopes_and_cap_wire_header_at_24_newest() {
        let http = HttpTransport::new(local_config("http://127.0.0.1:9000/".into())).unwrap();
        let scope_a = record_scope("key", "actor", "space-a");
        let small = "s".repeat(400);
        let small_digest = peerwork_core::crypto::sha256_hex(small.as_bytes());
        http.remember_verified_read([1; 32], Some(scope_a),
            &serde_json::json!({"sources":{"s":{"intent_digest":small_digest,"author_intent":small}}}).to_string(), false);
        assert!(http.verified_record_authors(scope_a).is_empty(), "<512 B author intents stay inline");

        let mut digests = Vec::new();
        for i in 0..40usize {
            let wire = format!("author-{i:03}-{}", "a".repeat(600));
            let digest = peerwork_core::crypto::sha256_hex(wire.as_bytes());
            digests.push(digest.clone());
            let page = serde_json::json!({"sources":{"a":{"intent_digest":digest,"author_intent":wire}}});
            http.remember_verified_read([2; 32], Some(scope_a), &page.to_string(), false);
        }
        let wire_authors = http.verified_record_authors(scope_a);
        assert_eq!(wire_authors.len(), 24, "outbound pw-record-authors inventory must never exceed 24 digests");
        let returned_digests: Vec<String> = wire_authors.into_iter().map(|(d, _)| d).collect();
        let expected_newest: Vec<String> = digests[16..40].iter().rev().cloned().collect();
        assert_eq!(returned_digests, expected_newest, "wire slice must take the 24 most-recent digests");

        // Three additional workspace scopes retain scope_a's authors without wiping.
        for label in ["space-b", "space-c", "space-d"] {
            let other = record_scope("key", "actor", label);
            let wire = format!("{label}-{}", "b".repeat(600));
            let digest = peerwork_core::crypto::sha256_hex(wire.as_bytes());
            let page = serde_json::json!({"sources":{"a":{"intent_digest":digest,"author_intent":wire}}});
            http.remember_verified_read([3; 32], Some(other), &page.to_string(), false);
            assert_eq!(http.verified_record_authors(other).len(), 1);
        }
        assert_eq!(http.verified_record_authors(scope_a).len(), 24);

        // Per-page author selection sends the page's own cached digests on re-reads
        // and suppresses blind 24-tail headers on uncached cold continuations.
        let p0_digest = digests[0].clone();
        let p0_wire = format!("author-000-{}", "a".repeat(600));
        let p0 = serde_json::json!({"sources":{"a":{"intent_digest":p0_digest,"author_intent":p0_wire}}});
        http.remember_verified_read([99; 32], Some(scope_a), &p0.to_string(), false);
        let cached_p0 = http.verified_record_page([99; 32]).unwrap();
        let page_authors = http.verified_record_authors_for_page(scope_a, Some(&cached_p0), true);
        assert_eq!(page_authors.len(), 1);
        assert_eq!(page_authors[0].0, p0_digest);
        assert!(http.verified_record_authors_for_page(scope_a, None, true).is_empty(),
            "cold multi-page continuation must not send unrelated newest-24 tail");
        assert_eq!(http.verified_record_authors_for_page(scope_a, None, false).len(), 24,
            "cold first page still sends newest-24 tail");

        // History reuse persists past >=2 unchanged hits and across standalone queries in the same scope.
        let mid1 = "M".repeat(43);
        let mid2 = "N".repeat(43);
        let hist_json = serde_json::json!({"messages":[
            {"message_id":mid1,"state":"ACTIVE","content":"hello"},
            {"message_id":mid2,"state":"ACTIVE","content":"world"}
        ]}).to_string();
        http.remember_verified_read_typed([77; 32], Some(scope_a), &hist_json, false, true);
        let cached_hist = http.verified_record_page([77; 32]).unwrap();
        for _ in 0..5 {
            cached_hist.note_unchanged();
        }
        assert!(cached_hist.history.is_some(), "pw-history must remain active after >2 unchanged hits");
        let (standalone_hdr, standalone_base) = http.verified_standalone_message_history(scope_a).unwrap();
        assert!(standalone_hdr.contains('.'));
        assert!(standalone_base.contains(&mid1) && standalone_base.contains(&mid2));
        assert!(http.verified_standalone_message_history(record_scope("key", "actor", "space-b")).is_none());
    }

    #[tokio::test]
    async fn negotiated_json_requires_one_complete_bounded_zlib_stream() {
        let cancel = CancellationToken::new();
        for length in [4096, 65536, 65537, 262144] {
            let plain = vec![b'x'; length];
            let encoded = miniz_oxide::deflate::compress_to_vec_zlib(&plain, 3);
            assert_eq!(inflate_json(&encoded, length, &cancel).await.unwrap(), plain);
            assert!(matches!(inflate_json(&encoded, length - 1, &cancel).await, Err(TransportError::ResponseTooLarge)));
            let mut corrupt = encoded.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            let doubled = encoded.repeat(2);
            for invalid in [&encoded[..encoded.len()-1], &corrupt, &doubled] {
                assert!(matches!(inflate_json(invalid, length, &cancel).await, Err(TransportError::Network)));
            }
        }
        cancel.cancel();
        assert!(matches!(inflate_json(&[], 4096, &cancel).await, Err(TransportError::Cancelled)));
    }

    #[tokio::test]
    async fn discovery_negotiates_deflate_and_restores_exact_json() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}/", listener.local_addr().unwrap());
        let plain = br#"{"original": "signed bytes"}"#;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
                assert!(request.len() < 8192);
            }
            assert!(String::from_utf8(request).unwrap().to_lowercase().contains("accept-encoding: deflate\r\n"));
            let bytes = miniz_oxide::deflate::compress_to_vec_zlib(plain, 3);
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n", bytes.len()).as_bytes()).await.unwrap();
            socket.write_all(&bytes).await.unwrap();
        });
        let http = HttpTransport::new(local_config(origin)).unwrap();
        assert_eq!(http.discovery(&CancellationToken::new()).await.unwrap().wire, plain);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn discovery_preserves_wire_bytes_without_following_redirect() {
        let (origin, server) =
            one_response(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n{\"raw\":\"\\ud800\"}\n")
                .await;
        let transport = HttpTransport::new(local_config(origin)).unwrap();
        let response = transport
            .discovery(&CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.wire, b"{\"raw\":\"\\ud800\"}\n");
        server.await.unwrap();

        let (origin, server) = one_response(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/leak\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let transport = HttpTransport::new(local_config(origin)).unwrap();
        assert!(matches!(
            transport.discovery(&CancellationToken::new()).await,
            Err(TransportError::Redirect)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn discovery_rejects_over_limit_before_reading_body() {
        let (origin, server) =
            one_response(b"HTTP/1.1 200 OK\r\nContent-Length: 262145\r\n\r\n").await;
        let transport = HttpTransport::new(local_config(origin)).unwrap();
        assert!(matches!(
            transport.discovery(&CancellationToken::new()).await,
            Err(TransportError::ResponseTooLarge)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn command_deflate_preserves_exact_json_and_uncertain_outcomes() {
        let plain = br#"{"result": "signed bytes"}"#;
        for broken in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}/", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await.unwrap());
                    assert!(request.len() < 8192);
                }
                assert!(String::from_utf8(request).unwrap().to_lowercase().contains("accept-encoding: deflate\r\n"));
                let mut body = [0; 2];
                socket.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"{}");
                let mut bytes = miniz_oxide::deflate::compress_to_vec_zlib(plain, 3);
                if broken { bytes.pop(); }
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n", bytes.len()).as_bytes()).await.unwrap();
                socket.write_all(&bytes).await.unwrap();
            });
            let transport = HttpTransport::new(local_config(origin)).unwrap();
            let result = transport.post_exact("/api/workspace/v1/commands", b"{}".to_vec(), &CancellationToken::new()).await;
            if broken {
                assert!(matches!(result, Err(TransportError::SubmittedUncertain)));
            } else {
                assert_eq!(result.unwrap().wire, plain);
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn cancellation_after_post_reaches_server_is_uncertain() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}/", listener.local_addr().unwrap());
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 2048];
            let count = socket.read(&mut request).await.unwrap();
            assert!(request[..count].starts_with(b"POST /api/workspace/v1/commands "));
            seen_tx.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let transport = HttpTransport::new(local_config(origin)).unwrap();
        let cancel = CancellationToken::new();
        let pending = transport.post_exact(
            "/api/workspace/v1/commands",
            b"{\"jws\":\"saved\"}".to_vec(),
            &cancel,
        );
        tokio::pin!(pending);
        tokio::select! {
            _ = &mut pending => panic!("server did not answer"),
            _ = seen_rx => cancel.cancel(),
        }
        assert!(matches!(
            pending.await,
            Err(TransportError::SubmittedUncertain)
        ));
        server.await.unwrap();
    }

    #[test]
    fn origin_refuses_credentials_and_non_loopback_cleartext() {
        assert!(matches!(
            HttpTransport::new(TransportConfig::new("http://example.com/")),
            Err(TransportError::InvalidOrigin)
        ));
        assert!(matches!(
            HttpTransport::new(TransportConfig::new("https://user:pass@example.com/")),
            Err(TransportError::InvalidOrigin)
        ));
    }

    #[test]
    fn bootstrap_post_route_is_exactly_allowlisted() {
        assert!(valid_command_path("/api/workspace/v1/secure/workspaces"));
        for path in [
            "/api/workspace/v1/secure/workspaces/",
            "/api/workspace/v1/secure/workspaces?x=1",
            "/api/workspace/v1/secure/workspaces/other",
            "/api/workspace/v1/secure/invitations",
        ] {
            assert!(!valid_command_path(path), "{path}");
        }
    }

    #[test]
    fn admission_write_routes_require_exact_token_and_signed_control_primitive() {
        let id = "a".repeat(43);
        for path in [
            "/api/workspace/v1/secure/invitations".to_owned(),
            format!("/api/workspace/v1/secure/invitations/{id}/decision"),
            format!("/api/workspace/v1/secure/invitations/{id}/key-grants"),
            format!("/api/workspace/v1/secure/invitations/{id}/receipt"),
        ] {
            assert!(valid_admission_post_path(&path));
            assert!(!valid_command_path(&path));
        }
        for path in [
            format!("/api/workspace/v1/secure/invitations/{id}/receipt?x=1"),
            format!("/api/workspace/v1/secure/invitations/{id}/decision?x=1"),
            "/api/workspace/v1/secure/invitations/short/decision".to_owned(),
        ] {
            assert!(!valid_admission_post_path(&path));
        }
    }
}

#[cfg(test)]
mod lifecycle_origin_contract_tests {
    use super::*;
    #[test]
    fn lifecycle_origin_is_canonical_without_rebinding_input() {
        let raw = String::from("http://127.0.0.1:34635");
        assert_eq!(canonical_lifecycle_origin(&raw, true).unwrap(), "http://127.0.0.1:34635/");
        assert_eq!(canonical_lifecycle_origin(&(raw.clone() + "/"), true).unwrap(), canonical_lifecycle_origin(&raw, true).unwrap());
        assert_eq!(raw, "http://127.0.0.1:34635");
        assert!(canonical_lifecycle_origin(&raw, false).is_err());
        assert!(canonical_lifecycle_origin("https://example.com/path", false).is_err());
        assert!(canonical_lifecycle_origin("https://user@example.com/", false).is_err());
    }
}

#[cfg(test)]
mod lifecycle_origin_reopen_tests {
use crate::secure_lifecycle::SecureLifecycle;
use peerwork_core::crypto::base64url;

#[test]
fn canonical_lifecycle_reopen_preserves_existing_bytes() {
    let directory = crate::test_support::protected_test_dir();
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap(); }
    let path = directory.path().join("lifecycle.state");
    let actor = base64url(&[31; 32]);
    let key = base64url(&[32; 32]);
    let workspace = base64url(&[33; 32]);
    assert!(SecureLifecycle::open(&path, "http://127.0.0.1:34635", &actor, &workspace, &actor, &key).is_err());
    assert!(!path.exists());
    drop(SecureLifecycle::open(&path, "http://127.0.0.1:34635/", &actor, &workspace, &actor, &key).unwrap());
    let before = std::fs::read(&path).unwrap(); // Fresh test state contains pins only, no epoch keys.
    drop(SecureLifecycle::open(&path, "http://127.0.0.1:34635/", &actor, &workspace, &actor, &key).unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn mailbox_key_proof_lru_and_merged_page_message_history_retain_cross_query_state() {
    let mut cfg = super::TransportConfig::new("http://127.0.0.1:1");
    cfg.allow_loopback_http = true;
    let transport = super::HttpTransport::new(cfg).unwrap();
    for i in 0u8..17 {
        transport.remember_mailbox_key_proof([i; 32], serde_json::json!({"i": i}));
    }
    assert!(transport.cached_mailbox_key_proof([0u8; 32]).is_none(), "17th scope evicts oldest");
    for i in 1u8..17 {
        assert_eq!(transport.cached_mailbox_key_proof([i; 32]), Some(serde_json::json!({"i": i})));
    }

    // Single-message pages now have immediate 1-digest pw-history backing, and merge cross-query active messages in the same workspace scope.
    let scope = [42u8; 32];
    let page1_key = [1u8; 32];
    let page2_key = [2u8; 32];
    let msg1 = r#"{"messages":[{"id":"m1","sequence":1,"state":"ACTIVE"}]}"#;
    let msg2 = r#"{"messages":[{"id":"m2","sequence":2,"state":"ACTIVE"}]}"#;
    transport.remember_verified_read_typed(page1_key, Some(scope), msg1, false, true);
    let cached1 = transport.verified_record_page(page1_key).unwrap();
    assert!(cached1.history.is_some());
    assert_eq!(transport.verified_message_history_for_page(scope, Some(&cached1)).unwrap().0.split('.').count(), 1);
    transport.remember_verified_read_typed(page2_key, Some(scope), msg2, false, true);
    let (inv, synthetic) = transport.verified_message_history_for_page(scope, Some(&cached1)).unwrap();
    assert_eq!(inv.split('.').count(), 2);
    assert!(synthetic.contains(r#""id":"m1""#) && synthetic.contains(r#""id":"m2""#));

    // Pushed conversation message delivery populates pw-history immediately, and disk cache reloads across restart.
    let pushed = peerwork_core::wire_json::parse_wire_json_bounded(
        br#"{"id":"m3","sequence":3,"state":"ACTIVE"}"#, 8, 1024,
    ).unwrap();
    transport.remember_pushed_conversation_message(scope, &pushed);
    let (inv3, syn3) = transport.verified_message_history_for_page(scope, None).unwrap();
    assert_eq!(inv3.split('.').count(), 3);
    assert!(syn3.contains(r#""id":"m3""#));

    let dir = crate::test_support::protected_test_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cache_path = dir.path().join("origin.read-cache.json");
    transport.bind_disk_cache(cache_path.clone());
    transport.remember_verified_read(
        [9u8; 32],
        Some(scope),
        r#"{"records":[],"next_cursor":null}"#,
        false,
    );
    let mut cfg2 = super::TransportConfig::new("http://127.0.0.1:1");
    cfg2.allow_loopback_http = true;
    let restarted = super::HttpTransport::new(cfg2).unwrap();
    restarted.bind_disk_cache(cache_path);
    assert!(restarted.verified_record_page([9u8; 32]).is_some(), "restarted transport reloads record pages");
    assert_eq!(restarted.cached_mailbox_key_proof([1u8; 32]), Some(serde_json::json!({"i": 1})), "restarted transport reloads mailbox_key_proof");
    assert_eq!(restarted.verified_message_history_for_page(scope, None).unwrap().0.split('.').count(), 3, "restarted transport reloads message history");

    // Monotonic receipt-time context advancement refreshes authorization window without extending backwards.
    let c1 = peerwork_core::structure_context::VerifiedStructureContext::from_verified_receipt_time(1_800_000_000_000).unwrap();
    let c0 = peerwork_core::structure_context::VerifiedStructureContext::from_verified_receipt_time(1_799_999_000_000).unwrap();
    restarted.advance_context_from_receipt("receipt-k", &c1, std::time::Instant::now());
    assert!(restarted.cached_context("receipt-k").unwrap().server_time_lower_bound_ms() >= 1_800_000_000_000);
    restarted.advance_context_from_receipt("receipt-k", &c0, std::time::Instant::now());
    assert!(restarted.cached_context("receipt-k").unwrap().server_time_lower_bound_ms() >= 1_800_000_000_000);
}

}

#[cfg(test)]
mod transport_options_tests {
    use super::*;
    #[test]
    fn defaults_and_invalid_inputs_remain_checked() {
        let default: TransportOptions = serde_json::from_str("{}").unwrap();
        assert_eq!(default, TransportOptions::default()); assert_eq!(default.request_timeout_ms, 15_000);
        assert!(serde_json::from_str::<TransportOptions>(r#"{"request_timeout_ms":-1}"#).is_err());
        assert!(serde_json::from_str::<TransportOptions>(r#"{"unknown":1}"#).is_err());
        assert!(TransportOptions { request_timeout_ms: 0, ..default.clone() }.validate().is_err());
        // Platform representability is checked, with no invented daily ceiling.
        assert!(TransportOptions { request_timeout_ms: 86_400_001, ..default.clone() }.validate().is_ok());
        let _ = TransportOptions { request_timeout_ms: u64::MAX, ..default.clone() }.validate();
        assert!(TransportOptions { additional_root_pem_files: vec!["x".into();17], ..default.clone() }.validate().is_err());
        assert!(TransportOptions { additional_root_pem_files: vec!["".into()], ..default }.validate().is_err());
    }
    #[test]
    fn certificate_files_fail_closed_under_actual_read_bounds() {
        let root = tempfile::tempdir().unwrap();
        for (name, bytes) in [("empty",Vec::new()),("bad",b"not a certificate".to_vec()),("large",vec![b' ';65_537])] {
            let path = root.path().join(name);std::fs::write(&path,bytes).unwrap();
            assert!(TransportOptions { additional_root_pem_files:vec![path], ..Default::default() }.roots().is_err());
        }
        assert!(TransportOptions { additional_root_pem_files:vec![root.path().into()], ..Default::default() }.roots().is_err());
    }
    #[tokio::test]
    #[ignore = "requires the task-local actual HTTPS fixture"]
    async fn local_https_preserves_validation_and_selected_deadline() {
        let origin=std::env::var("PEERWORK_TLS_ORIGIN").unwrap();let ca=std::env::var("PEERWORK_TLS_CA").unwrap();
        let cancel=CancellationToken::new();
        let no_ca=HttpTransport::new(TransportConfig::new(&origin)).unwrap();
        assert!(no_ca.discovery(&cancel).await.is_err());
        let options=TransportOptions { request_timeout_ms:2_000,additional_root_pem_files:vec![ca.clone().into()] };
        let good=HttpTransport::new(TransportConfig::new(&origin).with_options(options.clone())).unwrap();
        assert_eq!(good.discovery(&cancel).await.unwrap().wire,b"{\"ok\":true}");
        let wrong=origin.replace("localhost","127.0.0.1");
        let wrong=HttpTransport::new(TransportConfig::new(&wrong).with_options(options.clone())).unwrap();
        assert!(wrong.discovery(&cancel).await.is_err());
        let short=HttpTransport::new(TransportConfig::new(&origin).with_options(TransportOptions { request_timeout_ms:40,..options.clone() })).unwrap();
        assert!(matches!(short.discovery(&cancel).await,Err(TransportError::Timeout)));
        assert_eq!(good.discovery(&cancel).await.unwrap().wire,b"{\"ok\":true}");
        let root=tempfile::tempdir().unwrap();let cert=std::fs::read(ca).unwrap();
        let mut padded=cert;padded.resize(65_536,b' ');
        let files=(0..5).map(|i| {let p=root.path().join(i.to_string());std::fs::write(&p,&padded).unwrap();p}).collect();
        assert!(TransportOptions { additional_root_pem_files:files,..options }.roots().is_err());
        println!("HTTPS_RESULT untrusted=REFUSED explicitCA=PASS hostname=REFUSED selected40ms=TIMEOUT recovery=PASS aggregateCA=REFUSED");
    }
}
