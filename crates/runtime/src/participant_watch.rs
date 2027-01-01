//! One engine-owned mailbox driver: shared SSE, durable local custody and
//! independent fenced control work. No model process or nested executor.
use crate::{
    kernel_access::{KernelAccess, KernelPublicError},
    kernel_client::StructureIntentOutcome,
    kernel_identity::KernelIdentity,
    participant::{Capability, Invoke, ParticipantError, Result, Scope},
    participant_inbox::InboxStore,
    participant_compact_receiving::{self,CompactChannel},
    transport::HttpTransport,
    KernelCancellationToken,
};
use peerwork_core::{
    communication::{
        verify_mailbox_frame_detailed, FramePins, MailboxPins, VerifiedMailboxPage, MAX_FRAME_BYTES,
    },
    crypto::{decode_base64url, sha256, sha256_hex},
    wire_json::{canonical_wire_value, parse_wire_json_bounded, WireValue},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch};
fn error(code: &str) -> ParticipantError {
    ParticipantError {
        local_diagnostic: None, details: None, code: code.into(),
        phase: "MAILBOX_WATCH".into(),
        effect_certainty: "UNKNOWN".into(),
        recovery: "RETAIN_ORIGINAL_BINDING_AND_RECONNECT".into(),
        operation_id: None,
    }
}
fn token(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WatchOptions {
    pub workspace_id: String,
    pub mailbox_id: String,
    pub membership_id: String,
    /// Stable application endpoint, not an Agent role or a guessed conversation.
    pub consumer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_destination: Option<String>,
}
impl WatchOptions {
    pub fn validate(&self) -> Result<()> {
        if ![&self.workspace_id, &self.mailbox_id, &self.membership_id]
            .iter()
            .all(|v| token(v))
            || !crate::communication_store::identifier(&self.consumer_id)
            || self
                .host_destination
                .as_deref()
                .is_some_and(|v| !crate::participant_migration::digest(v))
        {
            return Err(error("WATCH_OPTIONS_INVALID"));
        }
        Ok(())
    }
    pub(crate) fn key(&self) -> String {
        format!("{}:{}", self.workspace_id, self.mailbox_id)
    }
    pub(crate) fn authorize(&self, cap: &Capability) -> Result<()> {
        self.validate()?;
        for action in [
            "structure.mailbox.get",
            "structure.mailbox.claim",
            "structure.mailbox.inbox.read",
            "structure.mailbox.pulse",
            "structure.mailbox.ack",
        ] {
            cap.authorize(&Invoke::new(
                "watch",
                action,
                Scope {
                    workspace_id: Some(self.workspace_id.clone()),
                    ..Default::default()
                },
                json!({"mailbox_id":self.mailbox_id}),
            ))?;
        }
        if self.host_destination.is_some() {
            cap.authorize(&Invoke::new(
                "watch-host-report",
                "structure.mailbox.report",
                Scope {
                    workspace_id: Some(self.workspace_id.clone()),
                    ..Default::default()
                },
                json!({"mailbox_id":self.mailbox_id}),
            ))?;
        }
        Ok(())
    }
    pub(crate) fn destination(&self, actor: &str, origin: &str, namespace: &str) -> String {
        if let Some(digest) = &self.host_destination {
            return digest.clone();
        }
        sha256_hex(
            json!([
                "peerwork.program-consumer.v1",
                actor,
                origin,
                namespace,
                self.consumer_id
            ])
            .to_string()
            .as_bytes(),
        )
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryReference {
    pub sequence: u64,
    pub delivery_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchSnapshot {
    pub reporting_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledgment_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_failure: Option<Value>,
    pub presence: Value,
    pub workspace_id: String,
    pub mailbox_id: String,
    pub generation: u64,
    pub state: String,
    pub receiver_link_verified: bool,
    pub model_response: String,
    pub code: Option<String>,
    pub checkpoint: u64,
    pub control_checkpoint: Option<u64>,
    pub items: Vec<Value>,
    pub next_after: Option<u64>,
    pub receiver_ack_pending: bool,
    pub application_ack_pending: bool,
    pub stream_id: Option<String>,
    pub disconnects: u64,
}
#[derive(Clone)]
pub(crate) struct Binding {
    pub namespace: String,
    pub options: WatchOptions,
    pub receiver: String,
    pub claim_id: String,
    pub claim_wire: Option<String>,
    pub pins: Option<MailboxPins>,
}
#[derive(Clone)]
pub(crate) struct MailSession {
    pub transport: HttpTransport,
    pub audience: Vec<u16>,
    pub service_key: String,
    pub conversation_format: bool,
    pub compact_receiving: bool,
    pub compact_batch_renewal: bool,
    pub compact_scoped_subscriptions: bool,
    pub compact_connection_lease: bool,
}
impl MailSession {
    fn clock(&self) -> Result<crate::transport::AuthorizationWindow> {
        self.transport
            .cached_context(&self.service_key)
            .ok_or_else(|| error("AUTHORIZATION_ANCHOR_EXPIRED"))
    }
}
pub(crate) enum Command {
    Resident {
        request: crate::participant_rebind::resident::Request,
        reply: oneshot::Sender<Result<Option<crate::participant_rebind::resident::Snapshot>>>,
    },
    Bindings {
        namespace: String,
        capability: Capability,
        reply: oneshot::Sender<Result<Vec<WatchOptions>>>,
    },
    Host {
        local_live:Arc<std::sync::atomic::AtomicBool>,
        namespace: String,
        options: WatchOptions,
        operation: crate::participant_inbox::HostOperation,
        reply: oneshot::Sender<Result<crate::participant_inbox::HostReply>>,
    },
    Stop {
        namespace: String,
        options: WatchOptions,
        reply: oneshot::Sender<Result<()>>,
    },
    Attach {
        local_live:Arc<std::sync::atomic::AtomicBool>,
        namespace: String,
        options: WatchOptions,
        internal_observer: bool,
        reply: oneshot::Sender<Result<mpsc::Receiver<()>>>,
    },
    Snapshot {
        namespace: String,
        options: WatchOptions,
        after: u64,
        limit: usize,
        reply: oneshot::Sender<Result<WatchSnapshot>>,
    },
    RecentReply {
        namespace: String,
        options: WatchOptions,
        item: DeliveryReference,
        reply: oneshot::Sender<Result<Value>>,
    },
    Metadata {
        namespace: String,
        options: WatchOptions,
        reply: oneshot::Sender<Result<Value>>,
    },
    Consume {
        namespace: String,
        options: WatchOptions,
        items: Vec<DeliveryReference>,
        queued: Instant,
        reply: oneshot::Sender<Result<Value>>,
    },
}
pub(crate) fn reject(command: Command, e: ParticipantError) {
    match command {
        Command::RecentReply {reply,..} | Command::Metadata {reply,..} => {let _=reply.send(Err(e));},
        Command::Resident { reply, .. } => { let _ = reply.send(Err(e)); },
        Command::Bindings { reply, .. } => {
            let _ = reply.send(Err(e));
        }
        Command::Host { reply, .. } => {
            let _ = reply.send(Err(e));
        }
        Command::Stop { reply, .. } => {
            let _ = reply.send(Err(e));
        }
        Command::Attach { reply, .. } => {
            let _ = reply.send(Err(e));
        }
        Command::Snapshot { reply, .. } => {
            let _ = reply.send(Err(e));
        }
        Command::Consume { reply, .. } => {
            let _ = reply.send(Err(e));
        }
    }
}

#[derive(Default)]
struct CatchUp {
    after: Option<u64>,
    through: u64,
    items: usize,
    complete: bool,
}

impl CatchUp {
    fn begin(&mut self, after: u64) {
        if self.after.is_none() || self.complete {
            *self = Self { after: Some(after), through: after, ..Self::default() };
        }
    }

    // Only count pages after signature verification and local commit. The
    // signed mailbox frontier cannot attest delivery to a host or model.
    fn stored(&mut self, through: u64, frontier: u64, more: bool, items: usize) {
        if self.after.is_none() || self.complete { return; }
        if through > self.through { self.items = self.items.saturating_add(items); }
        self.through = through;
        self.complete = !more && through >= frontier;
    }

    fn report(&self) -> Value {
        let Some(after) = self.after else { return Value::Null };
        json!({"state":if self.complete {"CAUGHT_UP"} else {"RECOVERING"},
            "after_sequence":after,"through_sequence":self.through,
            "recovered_items":self.items,"missed_host_wakes":"UNKNOWN"})
    }
}

// Keep routing coordinates only for recent verified inbox selections. Never
// copy a message body, summary, attachment or caller-supplied target.
#[derive(Default)]
struct ReplyWindow(std::collections::VecDeque<(Instant,u64,String,Value)>);
impl ReplyWindow {
    fn observe(&mut self, item: &Value, workspace: &str, now: Instant) {
        let (Some(seq),Some(delivery))=(item["sequence"].as_u64(),item["delivery_id"].as_str()) else{return};
        self.0.retain(|(expiry,n,_,_)| *expiry>now && *n!=seq);
        let opened=&item["opened_message"];
        if opened["state"]!="OPENED" || opened["message_kind"]!="SPACE_CONVERSATION"
            || opened["assurance"]!="AUTHOR_SIGNATURE_AND_AEAD" || opened["workspace_id"]!=workspace {return;}
        let mut route=json!({});
        for field in ["state","message_kind","assurance","workspace_id","message_id","sender","conversation_id","thread_root","context"] {
            route[field]=opened[field].clone();
        }
        if self.0.len()>=64 { self.0.pop_front(); }
        self.0.push_back((now+Duration::from_secs(120),seq,delivery.to_owned(),route));
    }
    fn resolve(&mut self,item:&DeliveryReference,now:Instant)->Option<Value>{
        self.0.retain(|(expiry,_,_,_)| *expiry>now);
        self.0.iter().find(|(_,seq,id,_)| *seq==item.sequence && *id==item.delivery_id)
            .map(|(_,_,_,route)|route.clone())
    }
}

struct Slot {
    replies: ReplyWindow,
    enabled: bool,
    binding: Binding,
    signals: Vec<mpsc::Sender<()>>,
    observer_signals: Vec<mpsc::Sender<()>>,
    generation: u64,
    state: String,
    code: Option<String>,
    link_verified: bool,
    stream_id: Option<String>,
    disconnects: u64,
    catch_up: CatchUp,
    lease_until: Option<Instant>,
    connection_lease: bool,
    hold: Hold,
    published_presence_version: Option<u64>,
    published_ordered_ready: Option<bool>,
    next_control: Instant,
    retry_at: Instant,
    failures: u8,
    busy: bool,
    control_cancel: Option<KernelCancellationToken>,
    blocked: bool,
    receive_fault: Option<Value>,
    time_retries: u8,
    pulse_busy: bool,
    lifecycle: u64,
    pulse_retry_at: Instant,
    last_pulse_tag: Option<[u8;16]>,
    last_pulse_issued: u64,
    compact_renewals: u64,
    signed_renewals: u64,
    signed_renewal_reasons: std::collections::BTreeMap<&'static str,u64>,
    key_lookup_reasons: std::collections::BTreeMap<&'static str,u64>,
    pulse_failures: u8,
    pulse_cancel: Option<KernelCancellationToken>,
    presence: crate::participant_presence::Presence,
    next_keys: Instant,
    full_keys_at: Option<Instant>,
    key_misses: u8,
    key_hint: Value,
    key_head_changed_pending: bool,
    last_key_probe: Option<Instant>,
    report_retry: Instant,
    report_code: Option<String>,
    ack_code: Option<String>,
    prefer_consumed_ack: bool,
    custody_ack_not_before: Option<Instant>,
}
fn compact_pulse_issued_ms(candidate_ms: u64, last_pulse_issued: u64) -> u64 {
    if last_pulse_issued > candidate_ms && last_pulse_issued - candidate_ms <= 1_500 {
        last_pulse_issued
    } else {
        candidate_ms
    }
}

fn same_key_hint(left: &Value, right: &Value) -> bool {
    match (left.as_object(), right.as_object()) {
        (Some(a), Some(b))
            if a.contains_key("usable")
                && b.contains_key("usable")
                && a.contains_key("intent_digest")
                && b.contains_key("intent_digest") =>
        {
            a.get("usable") == b.get("usable")
                && a.get("intent_digest") == b.get("intent_digest")
                && match (a.get("key_id"), b.get("key_id")) {
                    (Some(x), Some(y)) => x == y,
                    _ => true,
                }
                && match (a.get("epoch"), b.get("epoch")) {
                    (Some(x), Some(y)) => x == y,
                    _ => true,
                }
        }
        _ => left == right,
    }
}

fn authenticated_time_fault(diagnostic: &Value) -> bool {
    diagnostic["code"] == "STREAM_TIME_WINDOW_INVALID"
        && diagnostic["phase"] == "FRAME_VERIFICATION"
        && diagnostic["scope_authenticated"] == true
}
impl Slot {
    fn retry_time_fault(&mut self, diagnostic: &Value) -> bool {
        if !authenticated_time_fault(diagnostic) || self.receive_fault.is_some() { return false; }
        self.time_retries = self.time_retries.saturating_add(1);
        self.link_verified = false;
        self.state("RECONNECTING", Some("STREAM_TIME_WINDOW_INVALID".into()));
        true
    }
    // Called only after the session's signed context and service binding verify.
    // Old time-only quarantine is retryable; no delivery/checkpoint is changed.
    fn recover_time_fault_after_signed_context(&mut self, store: &InboxStore) -> Result<()> {
        if !self.receive_fault.as_ref().is_some_and(authenticated_time_fault) { return Ok(()); }
        store.reset_receive_probe(&self.binding.options.workspace_id, &self.binding.options.mailbox_id)?;
        let diagnostic = self.receive_fault.take().unwrap();
        self.retry_time_fault(&diagnostic);
        self.next_control = Instant::now();
        Ok(())
    }

    fn host_observed(&mut self, value: Value, observed_at: Instant) -> Result<()> {
        let before = self.presence.version;
        self.presence.host_observed(value, observed_at)?;
        self.next_control = if before != self.presence.version { Instant::now() }
            else { self.presence.next_pulse(self.next_control) };
        self.notify();
        Ok(())
    }
    fn confirm_connection_lease(&mut self, until: Instant) {
        // The server only raises lease_until. A probe near the signed grant
        // boundary can carry less time than an already confirmed mailbox
        // pulse after subtracting the probe's propagation reserve.
        self.connection_lease = true;
        self.lease_until = Some(self.lease_until.map_or(until, |prior| prior.max(until)));
    }

    /// A held renewal was accepted. The proof read moves behind the hold, unless
    /// the service has just named a different key head.
    fn confirm_hold(&mut self, until: Instant, now: Instant) {
        self.hold.until = Some(until);
        self.hold.renew_at = Some(now + until.saturating_duration_since(now) * 3 / 4);
        self.hold.host = self.presence.host_current();
        self.hold_keys(now);
    }
    fn hold_keys(&mut self, now: Instant) {
        if self.hold.active(now) && self.full_keys_at.is_some() && self.next_keys > now {
            self.presence.keys_held_until = self.hold.until;
            self.next_keys = self.next_keys.max(self.hold.until.unwrap_or(now));
        }
    }

    fn apply_pulse_key_and_hold(
        &mut self,
        hint: &Value,
        local_key_ok: bool,
        held_socket: bool,
        compact_accepted: bool,
        fallback: Option<&'static str>,
        started: Instant,
        now: Instant,
    ) {
        let head_push = std::mem::take(&mut self.key_head_changed_pending);
        if self.full_keys_at.is_some() && self.presence.confirms_key_proof(hint) && local_key_ok {
            self.presence.keys_at = Some(self.presence.keys_at.map_or(started, |at| at.max(started)));
            // Each exact, authorized scope hint revalidates the cached proof.
            // On a held socket, bridge the 1.1s re-hold window without polling.
            let floor = started + Duration::from_secs(if held_socket { 20 } else { 10 });
            self.next_keys = if held_socket { self.next_keys.max(floor) } else { floor };
        } else if let Some(verify_by) = self.full_keys_at.map(|at| at + Duration::from_secs(120))
            .filter(|until| *until > now && hint.get("intent_digest").is_none() && self.presence.confirms_key_head(hint) && local_key_ok) {
            self.presence.keys_at = Some(self.presence.keys_at.map_or(started, |at| at.max(started)));
            // The key ID alone does not refresh its signed proof.
            self.next_keys = self.next_keys.min(verify_by);
        } else if !hint.is_null() {
            self.unconfirmed_key_hint(hint, started, now);
        } else if self.full_keys_at.is_some() {
            if head_push {
                self.presence.keys_held_until = None;
                self.next_keys = now;
            } else if held_socket && self.presence.keys_current() {
                self.next_keys = self.next_keys.max(now + Duration::from_secs(15));
            } else {
                self.next_keys = self.next_keys.min(now + Duration::from_secs(10));
            }
        }
        if !hint.is_null() && !(same_key_hint(&self.key_hint, hint) && hint.get("key_id").is_none() && self.key_hint.get("key_id").is_some()) {
            self.key_hint = hint.clone();
        }
        if held_socket {
            if compact_accepted {
                // Its lease frame follows this receipt.
                if self.hold.renew_at.is_some_and(|at| at <= now) {
                    self.hold.renew_at = Some(now + Duration::from_secs(5));
                }
                self.hold_keys(now);
            } else {
                // A signed report replaces the held facts. Cap key hold to the
                // signed pulse's 15s window until the next compact re-hold.
                self.hold.until = None;
                self.presence.keys_held_until = self.presence.keys_held_until
                    .filter(|u| *u > now)
                    .map(|u| u.min(started + Duration::from_secs(15)));
                self.hold.renew_at = Some(now + if fallback == Some("compact_renewal_failed") {
                    Duration::from_secs(6)
                } else {
                    Duration::from_millis(1100)
                });
            }
        }
    }

    fn end_link(&mut self, end: LinkEnd, now: Instant) {
        self.key_head_changed_pending = false;
        if self.hold.until.is_some() || self.hold.renew_at.is_some() { self.next_keys = self.next_keys.min(now + Duration::from_secs(10)); }
        if end == LinkEnd::Dropped && self.hold.active(now) {
            // The service also restarts both observation clocks at the drop.
            self.presence.host_uploaded_at = self.presence.host_uploaded_at.map(|_| now);
            self.presence.keys_uploaded_at = self.presence.keys_uploaded_at.map(|_| now);
        }
        self.hold = Hold::default();
        // The service returns a dropped socket's key proof to its ordinary 15 s
        // clock. Keep it here for as long, so a quick reconnect changes nothing.
        self.presence.keys_held_until = self.presence.keys_held_until
            .filter(|_| end == LinkEnd::Dropped)
            .map(|until| until.min(now + Duration::from_secs(15)));
        let verified = self.link_verified;
        self.link_verified = false;
        if !self.connection_lease { return; }
        self.connection_lease = false;
        if end == LinkEnd::Dropped {
            // The service keeps the mailbox lease when a socket drops. Reuse it
            // for no longer than one ordinary pulse lease while reconnecting.
            self.lease_until = self.lease_until.map(|until| until.min(now + Duration::from_secs(15)));
        }
        // Probe grants stop at stream expiry. A separately confirmed mailbox
        // pulse can still cover the next signed grant request. Never carry
        // link verification or a socket extension into the new generation.
        let remaining = self.lease_until.map(|until| until.saturating_duration_since(now));
        if end != LinkEnd::Failed && verified && !self.pulse_busy && self.pulse_failures == 0
            && self.published_presence_version == Some(self.presence.version)
            && remaining.is_some_and(|d| d > Duration::from_secs(4) && d <= Duration::from_secs(15))
        {
            let delay = if end == LinkEnd::Dropped { RECONNECT_WINDOW } else { Duration::from_secs(1) };
            self.next_control = self.presence.next_pulse(now + delay);
        } else {
            self.lease_until = None;
            self.next_control = now;
        }
    }

    // Send the previous observation while asking for the next exact proof.
    // Two 6.75s intervals leave 1.5s before the 15s key freshness limit.
    // The existing ten-second signed read remains armed until a verified reply.
    fn key_probe_due(&self, now: Instant) -> bool {
        self.connection_lease && self.link_verified && self.full_keys_at.is_some()
            && self.last_key_probe != Some(self.next_keys)
            && self.next_keys > now && self.next_keys <= now + Duration::from_secs(4)
            && self.presence.keys_at.is_some_and(|at| now.saturating_duration_since(at) >= Duration::from_millis(6750))
    }
    /// Schedule the next signed key read after one result. An absent key stays
    /// absent until its owner delivers it, so repeated misses back off.
    fn keys_result(&mut self, ready: bool, now: Instant) {
        self.full_keys_at = ready.then_some(now);
        self.key_misses = if ready { 0 } else { self.key_misses.saturating_add(1) };
        self.next_keys = now + if ready { Duration::from_secs(10) } else { key_retry_delay(self.key_misses) };
    }
    /// Apply a key-head hint that does not confirm a current proof. A changed
    /// head is read at once. An unchanged head re-attests the last negative
    /// result without repeating its signed read.
    fn unconfirmed_key_hint(&mut self, hint: &Value, started: Instant, now: Instant) {
        if self.full_keys_at.is_some() || !same_key_hint(&self.key_hint, hint) {
            self.key_misses = 0;
            self.presence.keys_held_until = None;
            self.next_keys = now;
        } else if self.presence.keys_at.is_some() {
            self.presence.keys_at = self.presence.keys_at.map(|at| at.max(started));
        }
    }
    fn missing_keys(&mut self) {
        let mut data = self.presence.local()["body_key"].clone();
        data["state"] = json!("MISSING");
        self.presence.keys(data);
        self.full_keys_at = None;
        self.next_keys = Instant::now();
        self.next_control = Instant::now();
    }
    fn presenting(&self) -> bool {
        self.binding.options.host_destination.is_none() && self.presence.current_host_ready()
    }
    fn active_consumer(&self) -> bool {
        !self.signals.is_empty() || self.presenting()
    }
    fn execution_state(&self) -> &'static str {
        if self.active_consumer() { "UNKNOWN" } else { "OFFLINE" }
    }
    fn attach_signal(&mut self) -> mpsc::Receiver<()> {
        let was_active = self.active_consumer();
        let (tx, rx) = mpsc::channel(1);
        let _ = tx.try_send(());
        self.signals.push(tx);
        if was_active != self.active_consumer() {
            self.presence.version = self.presence.version.saturating_add(1);
        }
        rx
    }
    fn attach_observer_signal(&mut self) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel(1);
        let _ = tx.try_send(());
        self.observer_signals.push(tx);
        rx
    }
    fn retain_signals(&mut self) {
        let was_active = self.active_consumer();
        self.signals.retain(|s| !s.is_closed());
        self.observer_signals.retain(|s| !s.is_closed());
        if was_active != self.active_consumer() {
            self.presence.version = self.presence.version.saturating_add(1);
        }
    }
    fn notify(&mut self) {
        self.generation = self.generation.saturating_add(1);
        self.retain_signals();
        for s in &self.signals {
            let _ = s.try_send(());
        }
        for s in &self.observer_signals {
            let _ = s.try_send(());
        }
    }
    fn state(&mut self, state: &str, code: Option<String>) {
        let (state, code) = if !self.enabled { ("LOCAL_STOPPED", code) }
            else if self.blocked { ("BLOCKED", self.code.clone().or(code)) }
            else if self.receive_fault.is_some() { ("BLOCKED", Some("STREAM_VERIFICATION_FAILED".into())) }
            else { (state, code) };
        if state == "RECONNECTING" {
            if let Some(pin) = &self.binding.pins { self.catch_up.begin(pin.after_sequence); }
        }
        if self.state != state || self.code != code {
            self.state = state.into();
            self.code = code;
            self.notify();
        }
    }
    fn fail(&mut self, e: Failure) {
        self.link_verified = false;
        self.failures = self.failures.saturating_add(1);
        self.retry_at = Instant::now() + receiver_retry_delay(self.failures, e.capacity());
        if !self.blocked && !e.retryable {self.code=Some(e.code.clone());}
        self.blocked |= !e.retryable;
        self.state(
            if e.retryable {
                "RECONNECTING"
            } else {
                "BLOCKED"
            },
            Some(e.code),
        );
    }
    fn ack_failure(&mut self, e: Failure) {
        if !e.retryable || scope_refusal(&e.code) {
            self.fail(e);
            return;
        }
        // Retrying a custody upload does not invalidate an already verified
        // stream. Retain durable ACK facts and expose this independent failure.
        self.failures = self.failures.saturating_add(1);
        self.retry_at = Instant::now() + receiver_retry_delay(self.failures, e.capacity());
        self.ack_code = Some(e.code);
        self.notify();
    }
}
struct Failure {
    // Set only from a verified signed REJECTED_NO_EFFECT result.
    no_effect: bool,
    code: String,
    retryable: bool,
}
impl Failure {
    fn capacity(&self) -> bool {
        matches!(self.code.as_str(),
            "RESOURCE_EXHAUSTED" | "CAPACITY_RESERVATION_EXHAUSTED")
    }
    fn for_receiver(mut self) -> Self {
        // One command may be terminal without ending receiver maintenance.
        // A definite refusal rotates a claim; an uncertain claim keeps its ID.
        // General business-operation recovery is unchanged.
        self.retryable |= self.capacity();
        self
    }
    fn code(code: &str) -> Self {
        Self {
            no_effect: false,
            code: code.into(),
            retryable: true,
        }
    }
}
fn receiver_retry_delay(failures: u8, capacity: bool) -> Duration {
    Duration::from_millis(if capacity {
        (2000u64 << failures.saturating_sub(1).min(4)).min(30000)
    } else {
        (250u64 << failures.min(5)).min(8000)
    })
}

fn key_retry_delay(misses: u8) -> Duration {
    Duration::from_secs((2u64 << misses.saturating_sub(1).min(4)).min(30))
}

#[derive(Default)]
struct StreamRetry {
    failures: u8,
    verified_since: Option<Instant>,
}

impl StreamRetry {
    fn disconnected(&mut self, now: Instant, error: Option<&Failure>) -> Duration {
        // Keep backoff for flapping streams, even if each sends a first page.
        // A verified run lasting the maximum backoff clears older failures.
        let stable = self.verified_since.take().is_some_and(|start|
            now.duration_since(start) >= receiver_retry_delay(u8::MAX, true));
        if stable || error.is_none() {
            self.failures = 0;
        }
        let Some(error) = error else { return Duration::from_millis(50) };
        self.failures = self.failures.saturating_add(1);
        receiver_retry_delay(self.failures, error.capacity())
    }
}

/// An unchanged observation the service keeps current while the socket lives.
#[derive(Default)]
struct Hold {
    until: Option<Instant>,
    /// When to repeat it. None while the socket does not offer it.
    renew_at: Option<Instant>,
    /// The held facts included a current host. Its loss must be reported.
    host: bool,
}

impl Hold {
    fn active(&self, now: Instant) -> bool { self.until.is_some_and(|until| until > now) }
    fn due(&self, now: Instant, host_current: bool) -> bool {
        self.renew_at.is_some_and(|at| at <= now) || self.active(now) && self.host && !host_current
    }
}

/// Why a receiving link ended. Only a rotation or a plain transport drop may
/// reuse the bounded mailbox lease; every other ending revalidates it at once.
#[derive(Clone, Copy, Debug, PartialEq)]
enum LinkEnd { Rotated, Dropped, Failed }

// Time for one reconnect on the socket path before a signed pulse is due.
const RECONNECT_WINDOW: Duration = Duration::from_secs(4);

/// Transport endings carry no evidence about scopes, grants or keys.
fn transport_drop(code: &str) -> bool {
    code == "STREAM_DISCONNECTED" || code.starts_with("COMPACT_")
}

/// Spread reconnects of many clients after one service restart.
fn reconnect_jitter(seed: u16) -> Duration {
    Duration::from_millis(1500 * u64::from(seed) / u64::from(u16::MAX))
}

#[derive(Default)]
struct CompactRetry {
    since: Option<Instant>,
    retry_at: Option<Instant>,
    failures: u8,
    code: Option<String>,
    exits: std::collections::BTreeMap<&'static str, u64>,
}
impl CompactRetry {
    /// A confirmed renewal clears the failure run, not its history.
    fn recovered(&mut self) {
        *self = Self { exits: std::mem::take(&mut self.exits), ..Self::default() };
    }

    fn exited(&mut self, reason: &'static str) {
        let count = self.exits.entry(reason).or_default();
        *count = count.saturating_add(1);
    }

    fn failed(&mut self, code: &str, jitter_seed: u16, now: Instant) {
        self.since.get_or_insert(now);
        self.code = Some(code.into());
        self.failures = self.failures.saturating_add(1);
        // The stream backoff already spaces the first reconnect.
        if self.failures == 1 {
            self.retry_at = None;
            return;
        }
        let base_ms = 15_000u64 << (self.failures - 2).min(4);
        let jitter_ms = base_ms * u64::from(jitter_seed) / (4 * u64::from(u16::MAX));
        self.retry_at = Some(now + Duration::from_millis(base_ms + jitter_ms));
    }

    /// One failure is retried on the socket path. The HTTP stream is a
    /// fallback only after a second consecutive failure.
    fn http_allowed(&self) -> bool {
        self.failures > 0
    }

    /// A fallback stream can outlive the backoff. Leave it once a retry is due.
    fn leave_http(&self, now: Instant) -> bool {
        self.retry_at.is_some_and(|retry_at| now >= retry_at)
    }

    fn probe_due(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|retry_at| now >= retry_at)
    }

    fn diagnostics(&self, stream: Option<&ReceivingStream>, slot: &Slot) -> Value {
        let now = Instant::now();
        json!({
            "selected_path":match stream {
                Some(ReceivingStream::Compact(_))=>"COMPACT",
                Some(ReceivingStream::HttpSse)=>"HTTP_SSE",
                None=>"NONE",
            },
            "compact_failure":self.code,
            "socket_exits_by_reason":self.exits,
            "disconnects":slot.disconnects,
            "last_reconnect":slot.catch_up.report(),
            "fallback_elapsed_ms":self.since.map(|at|now.duration_since(at).as_millis()),
            "compact_probe_backoff_ms":self.retry_at.map(|at|at.saturating_duration_since(now).as_millis()),
            "compact_renewals":slot.compact_renewals,
            "signed_http_renewals":slot.signed_renewals,
            "signed_http_renewal_attempts_by_reason":slot.signed_renewal_reasons,
            "key_lookup_attempts_by_reason":slot.key_lookup_reasons,
        })
    }
}

enum ReceivingStream {
    Compact(CompactChannel),
    HttpSse,
}

const PULSE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_LEASE_FLOOR: Duration = Duration::from_secs(2);

fn regular_pulse_delay(remaining: Duration, http_sse: bool) -> Duration {
    if http_sse {
        // Keep the stream eligible through the full renewal request budget.
        let reserve = PULSE_REQUEST_TIMEOUT + STREAM_LEASE_FLOOR + Duration::from_millis(500);
        remaining.saturating_sub(reserve)
            .clamp(Duration::from_secs(1), Duration::from_secs(10))
    } else {
        Duration::from_secs(6)
    }
}
fn result(
    out: std::result::Result<StructureIntentOutcome, crate::kernel_access::KernelAccessError>,
) -> std::result::Result<Value, Failure> {
    let outcome = match out {
        Ok(StructureIntentOutcome::Accepted(value)) => {
            let data: Value = serde_json::from_str(
                value
                    .structure_result_json
                    .as_deref()
                    .ok_or_else(|| Failure::code("RESULT_INVALID"))?,
            )
            .map_err(|_| Failure::code("RESULT_INVALID"))?;
            if value.outcome_state() == "REJECTED" {
                Err(Failure {
                    no_effect: data["status"] == "REJECTED_NO_EFFECT",
                    code: data["error"]["code"]
                        .as_str()
                        .unwrap_or("SERVICE_REFUSED")
                        .into(),
                    retryable: false,
                })
            } else {Ok(data)}
        }
        Ok(StructureIntentOutcome::Pending {
            code, retryable, ..
        }) => Err(Failure {
            no_effect: false,
            code: code.into(),
            retryable,
        }),
        Ok(_) => Err(Failure::code("RESULT_INVALID")),
        Err(e) => {
            let e = KernelPublicError::from(e);
            Err(Failure {
                no_effect: false,
                code: e.code.into(),
                retryable: !matches!(
                    e.code,
                    "CONFIG_INVALID"
                        | "DISCOVERY_CHANGED"
                        | "CONTENT_KEY_STATE"
                        | "VERIFICATION_FAILED"
                ),
            })
        }
    };
    outcome.map_err(Failure::for_receiver)
}
fn scope_refusal(code: &str) -> bool {
    matches!(
        code,
        "COMMUNICATION_NOT_AUTHORIZED"
            | "COMMUNICATION_GRANT_CHANGED"
            | "FORBIDDEN"
            | "ACCESS_EXPIRED"
            | "MAILBOX_NOT_FOUND"
            | "MAILBOX_EPOCH_MISMATCH"
            | "MAILBOX_LEASE_EXPIRED"
            | "MAILBOX_STATE_RECOVERY_REQUIRED"
            | "MAILBOX_CONTINUITY_PROOF_INVALID"
            | "WORKSPACE_NOT_FOUND"
            | "WORKSPACE_ARCHIVED"
            | "WORKSPACE_DELETING"
    )
}
fn validate_claim(
    binding: &Binding,
    wire: &str,
    actor: &str,
    origin: &str,
    audience: &str,
) -> Result<()> {
    let request = parse_wire_json_bounded(wire.as_bytes(), 8, 8192)
        .map_err(|_| error("WATCH_CLAIM_STATE_INVALID"))?;
    let expected = binding
        .options
        .destination(actor, origin, &binding.namespace);
    let text = |v: &WireValue, k: &str| v.get(k).and_then(WireValue::as_string);
    let body = request
        .get("body")
        .ok_or_else(|| error("WATCH_CLAIM_STATE_INVALID"))?;
    let value: Value = serde_json::from_str(
        &canonical_wire_value(body, peerwork_core::canonical::Path::STRUCTURED)
            .map_err(|_| error("WATCH_CLAIM_STATE_INVALID"))?,
    )
    .map_err(|_| error("WATCH_CLAIM_STATE_INVALID"))?;
    peerwork_core::communication::verify_receiver_claim_proof(
        audience,
        actor,
        &binding.options.workspace_id,
        &value,
    )
    .map_err(|_| error("WATCH_CLAIM_STATE_INVALID"))?;
    if request.object_len() != Some(4)
        || text(&request, "action").as_deref() != Some("structure.mailbox.claim")
        || text(&request, "workspace_id").as_deref() != Some(&binding.options.workspace_id)
        || text(&request, "command_id").as_deref() != Some(&binding.claim_id)
        || body.object_len() != Some(if body.get("event_format").is_some(){8}else{7})
        || body.get("event_format").is_some() && text(body,"event_format").as_deref()!=Some(peerwork_core::communication::WORKSPACE_EVENT_FORMAT)
        || text(body, "claim_command_id").as_deref() != Some(&binding.claim_id)
        || text(body, "mailbox_id").as_deref() != Some(&binding.options.mailbox_id)
        || text(body, "receiver_id").as_deref() != Some(&binding.receiver)
        || text(body, "destination_digest").as_deref() != Some(&expected)
        || body.get("replace") != Some(&WireValue::Bool(false))
        || !match body.get("expected_epoch") {
            Some(WireValue::Null) => true,
            Some(WireValue::Number(n)) => {
                n.is_finite() && n.fract() == 0.0 && *n >= 1.0 && *n < 9_007_199_254_740_991.0
            }
            _ => false,
        }
    {
        return Err(error("WATCH_CLAIM_STATE_INVALID"));
    }
    Ok(())
}
async fn call(
    access: &KernelAccess,
    action: &str,
    workspace: Option<&str>,
    body: Value,
    cancel: &KernelCancellationToken,
) -> std::result::Result<Value, Failure> {
    let wire = json!({"action":action,"workspace_id":workspace,"body":body}).to_string();
    result(access.execute_structure_intent_async(wire.as_bytes(), cancel).await)
}
/// The snapshot retains probe times across IO and a clock retry. Re-serialize
/// ages on every submission; retrying a pulse never renews an old observation.
async fn pulse(
    access: &KernelAccess, workspace: &str, mut fence: Value,
    presence: Option<&crate::participant_presence::Presence>,
    destination: Option<&str>, ordered_ready: bool,
    cancel: &KernelCancellationToken,
) -> std::result::Result<Value, Failure> {
    for attempt in 0..2 {
        let observed_wire_at = Instant::now();
        if let (Some(presence), Some(destination)) = (presence, destination) {
            fence["presence"] = presence.wire(destination, ordered_ready);
        }
        let wire = json!({"action":"structure.mailbox.pulse","workspace_id":workspace,"body":fence}).to_string();
        let outcome = result(access.execute_observed_pulse_async(wire.as_bytes(), cancel, observed_wire_at).await);
        if attempt == 0 && outcome.as_ref().err().is_some_and(|e| e.code == "MAILBOX_LEASE_EXPIRED") {
            access.refresh_mailbox_clock(cancel).await
                .map_err(|e| Failure::code(KernelPublicError::from(e).code))?;
        } else { return outcome; }
    }
    unreachable!()
}

enum JobKind {
    Resident,
    Session,
    Stream,
    Control(String, u64),
    Pulse(String, u64),
    Keys(String),
}
enum Work {
    Resident(crate::participant_rebind::resident::Completed),
    Session(std::result::Result<MailSession, Failure>),
    Inspect(String, std::result::Result<Value, Failure>),
    Claim(String, std::result::Result<Value, Failure>),
    Pulse(String, Instant, u64, bool, Option<crate::participant_presence::Presence>, [u8;16], Option<u64>, Option<u64>, Option<&'static str>, std::result::Result<Value, Failure>),
    Keys(String, Vec<String>, std::result::Result<Value, Failure>),
    Ack(
        String,
        Vec<(u64, String)>,
        bool,
        std::result::Result<Value, Failure>,
    ),
    Report(String, String, u64, std::result::Result<Value, Failure>),
    Stream(std::result::Result<(), Failure>),
}
enum Frame {
    Fault { generation: u64, keys: Vec<String>, diagnostic: Value, reply: oneshot::Sender<()> },
    Bootstrap(u64, Vec<MailboxPins>, oneshot::Sender<Result<()>>),
    Detached(u64, MailboxPins),
    ConnectionLeases(u64, Vec<(MailboxPins,Instant)>),
    KeyHeadChanged(u64, MailboxPins),
    Transport(u64, ReceivingStream, Option<&'static str>, oneshot::Sender<()>),
    Data {
        generation: u64,
        stream_id: String,
        page: VerifiedMailboxPage,
        valid_until: tokio::time::Instant,
        stored: oneshot::Sender<Result<()>>,
    },
}
pub(crate) async fn run(
    mut store: InboxStore,
    identity: Arc<KernelIdentity>,
    origin: String,
    access: Arc<KernelAccess>,
    mut resident: crate::participant_rebind::resident::Controller,
    mut commands: mpsc::Receiver<Command>,
    cancel: KernelCancellationToken,
) {
    let mut slots: BTreeMap<String, Slot> = BTreeMap::new();
    let bindings = match store.watch_bindings() {
        Ok(v) => v,
        Err(e) => loop {
            tokio::select! {_=cancel.cancelled()=>return,command=commands.recv()=>match command{Some(command)=>reject(command,e.clone()),None=>return}}
        },
    };
    for binding in bindings {
        let fault=store.receive_fault(&binding.options.workspace_id,&binding.options.mailbox_id);
        let mut value=slot(binding);
        match fault {Ok(fault)=>value.receive_fault=fault,Err(e)=>value.fail(Failure{no_effect:false,code:e.code,retryable:false})}
        if value.receive_fault.is_some(){value.state("BLOCKED",Some("STREAM_VERIFICATION_FAILED".into()));}
        slots.insert(value.binding.options.key(),value);
    }
    match resident.paused_bindings(&store) {
        Ok(bindings)=>for binding in bindings {
            let _=store.disable_watch(&binding.namespace,&binding.options);
            let mut value=slot(binding);value.enabled=false;
            value.receive_fault=store.receive_fault(&value.binding.options.workspace_id,&value.binding.options.mailbox_id).ok().flatten();
            value.code=Some("HOST_REBIND_PENDING_RESUME_ORIGINAL_OPERATION".into());
            slots.insert(value.binding.options.key(),value);
        },
        Err(problem)=>{resident.record_error(problem);},
    }
    let mut session: Option<MailSession> = None;
    let mut session_busy = false;
    let mut session_retry = Instant::now();
    let mut jobs = tokio::task::JoinSet::new();
    let mut kinds: HashMap<tokio::task::Id, JobKind> = HashMap::new();
    let (frames_tx, mut frames) = mpsc::channel::<Frame>(2);
    let mut stream_cancel: Option<KernelCancellationToken> = None;
    let mut stream_scopes = String::new();
    let mut scope_updates:Option<watch::Sender<Vec<MailboxPins>>>=None;
    let mut stream_running = false;
    let mut stream_generation = 0u64;
    let mut active_generation = None;
    let mut active_stream:Option<ReceivingStream>=None;
    let mut compact_retry=CompactRetry::default();
    let digest=sha256(identity.actor_id().as_bytes());
    let jitter_seed=u16::from_be_bytes([digest[0],digest[1]]);
    let mut stream_backoff = StreamRetry::default();
    let mut stream_retry = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut compact_at = Instant::now();
    let mut last_key_workspace: Option<String> = None;
    loop {
        tokio::select! {
            _=cancel.cancelled()=>break,
            command=commands.recv()=>match command{
                None=>break,
                Some(Command::Resident{request,reply})=>{
                    use crate::participant_rebind::resident::Request as R;
                    let value=match request {
                        R::Preflight=>Err(error("HOST_REBIND_PREFLIGHT_OWNER_REQUIRED")),
                        R::Status=>resident.status(),
                        R::Lookup(request)=>resident.lookup(&request,&identity),
                        R::Recover{request,decision}=>resident.recover(&request,&decision,&identity).map(Some),
                        R::Problem{operation,problem}=>{
                            if resident.status().ok().flatten().is_some_and(|s|s.request.operation_id==operation){resident.record_error(problem);}
                            resident.status()
                        },
                        R::Prepare(selection)=>resident.prepare(selection,&mut store,&identity).map(Some),
                        R::Authorize{operation,sources}=>resident.authorize(&operation,sources,&store).and_then(|_|resident.status()),
                        R::Published{operation}=>{
                            let bindings=resident.paused_bindings(&store);
                            let resume=resident.status().ok().flatten().map(|s|s.resume).unwrap_or_default();
                            match bindings {
                                Err(e)=>Err(e),
                                Ok(bindings)=>(||{
                                    for (index,binding) in bindings.into_iter().enumerate() {
                                        if !resume.get(index).copied().unwrap_or(false){
                                            store.disable_watch(&binding.namespace,&binding.options)?;
                                            slots.remove(&binding.options.key());continue;
                                        }
                                        let restored=store.attach_watch(&identity,&binding.namespace,&binding.options)?;
                                        let mut value=slot(restored);
                                        value.receive_fault=store.receive_fault(&value.binding.options.workspace_id,&value.binding.options.mailbox_id)?;
                                        slots.insert(value.binding.options.key(),value);
                                    }
                                    resident.published(&operation,&identity).map(Some)
                                })(),
                            }
                        },
                    };
                    // A prepared job may already be durable even if the final
                    // response write failed. Its scope fence always takes effect.
                    if let Ok(bindings)=resident.paused_bindings(&store) {
                        for binding in bindings {
                            if !slots.contains_key(&binding.options.key()) {
                                let mut value=slot(binding);value.enabled=false;
                                value.receive_fault=store.receive_fault(&value.binding.options.workspace_id,&value.binding.options.mailbox_id).ok().flatten();
                                slots.insert(value.binding.options.key(),value);
                            }
                        }
                    }
                    for s in slots.values_mut().filter(|s|resident.paused(&s.binding.options)) {
                        if s.enabled {
                            let _=store.disable_watch(&s.binding.namespace,&s.binding.options);
                            s.replies=ReplyWindow::default();s.enabled=false;s.lifecycle=s.lifecycle.saturating_add(1);
                            if let Some(c)=s.control_cancel.take(){c.cancel();}
                            if let Some(c)=s.pulse_cancel.take(){c.cancel();}
                        }
                        s.link_verified=false;s.code=Some("HOST_REBIND_PENDING_RESUME_ORIGINAL_OPERATION".into());
                        s.state("LOCAL_STOPPED",s.code.clone());
                    }
                    let _=reply.send(value);
                },
                Some(Command::Bindings{namespace,capability,reply})=>{
                    let selected=slots.values().filter(|s|s.enabled&&s.binding.namespace==namespace&&s.binding.options.authorize(&capability).is_ok()).map(|s|s.binding.options.clone()).collect::<Vec<_>>();let _=reply.send(Ok(selected));
                },
                Some(Command::Host{local_live,namespace,options,operation,reply})=>{
                    use crate::participant_inbox::{HostOperation as Op,HostReply as Reply};
                    let value=(||->Result<Reply>{
                        if resident.paused(&options) && !matches!(&operation,Op::Finish{..}|Op::Diagnostic{..}|Op::Status{..}|Op::Summary|Op::AccessScope|Op::RetirementCommit(_)) {
                            return Err(error("HOST_REBIND_PENDING_RESUME_ORIGINAL_OPERATION"));
                        }
                        let selected=slots.get(&options.key()).filter(|s|s.binding.namespace==namespace&&s.binding.options==options);
                        let live=selected.is_some_and(|s|s.enabled&&s.link_verified&&!s.blocked&&s.receive_fault.is_none()&&s.lease_until.is_some_and(|until|until>Instant::now()));
                        Ok(match operation{
                            Op::RetirementPlan=>Reply::Retirement(store.host_retirement_plan(&identity,&namespace,&options)?),
                            Op::RetirementCommit(plan)=>{store.host_retirement_commit(&identity,&namespace,&options,&plan)?;Reply::Saved},
                            Op::Summary=>Reply::Status(store.host_summary(&identity,&namespace,&options)?),
                            Op::AccessScope=>Reply::AccessScope(store.host_access_scope(&namespace,&options)?),
                            Op::ReconcileDue=>Reply::Call(if live{store.host_reconcile_due(&identity,&namespace,&options)?}else{None}),
                            Op::Retry{call}=>{if !local_live.load(std::sync::atomic::Ordering::Acquire){return Err(error("LOCAL_CLIENT_REVOKED"));}Reply::Call(if live{store.host_retry(&identity,&namespace,&options,&call)?}else{None})},
                            Op::Diagnostic{call,value}=>{store.host_diagnostic(&identity,&namespace,&options,&call,&value)?;Reply::Saved},
                            Op::Presence{value,observed_at}=>{store.host_scope_check(&namespace,&options)?;let s=slots.get_mut(&options.key()).ok_or_else(||error("WATCH_NOT_FOUND"))?;s.host_observed(value,observed_at)?;Reply::Saved},
                            Op::PresentationPresence { ready, observed_at } => {
                                if options.host_destination.is_some() || !local_live.load(std::sync::atomic::Ordering::Acquire) {
                                    return Err(error("HOST_EVIDENCE_SCOPE_MISMATCH"));
                                }
                                let slot = slots.get_mut(&options.key())
                                    .filter(|s| s.enabled && s.binding.namespace == namespace && s.binding.options == options)
                                    .ok_or_else(|| error("WATCH_NOT_FOUND"))?;
                                if slot.presence.host_at.is_none_or(|latest| observed_at >= latest) {
                                    slot.host_observed(json!({"mode":"LIVE","ready":ready && live,"execution_state":"UNKNOWN"}), observed_at)?;
                                }
                                Reply::Saved
                            },
                            Op::Attach(host)=>{if !local_live.load(std::sync::atomic::Ordering::Acquire){return Err(error("LOCAL_CLIENT_REVOKED"));}if selected.is_none(){return Err(error("WATCH_NOT_FOUND"));}store.host_attach(&namespace,&options,&host)?;Reply::Saved},
                            Op::Due{limit}=>Reply::Due(if live{store.host_due(&namespace,&options,limit)?}else{Vec::new()}),
                            Op::Begin{item,frame}=>{if !local_live.load(std::sync::atomic::Ordering::Acquire){return Err(error("LOCAL_CLIENT_REVOKED"));}if !live{return Err(error("WATCH_NOT_CONNECTED"));}Reply::Call(store.host_begin(&identity,&namespace,&options,&item,frame)?)},
                            Op::Finish{call,outcome}=>{
                                store.host_finish(&identity,&namespace,&options,&call,outcome)?;
                                let ordered_ready = !store.host_has_unknown(&options.workspace_id, &options.mailbox_id).unwrap_or(true);
                                if let Some(s)=slots.get_mut(&options.key()){
                                    if s.published_ordered_ready != Some(ordered_ready) {
                                        s.presence.version=s.presence.version.saturating_add(1);
                                        s.next_control=Instant::now();
                                    }
                                    s.notify();
                                }
                                Reply::Saved
                            },
                            Op::Defer{item,code}=>{
                                store.host_defer(&namespace,&options,&item,&code)?;
                                if code=="CONTENT_KEY_REQUIRED"{
                                    let mut page=store.pending(&identity,&options.workspace_id,&options.mailbox_id,item.sequence.saturating_sub(1),1)?;
                                    if let Some(entry)=page.first_mut().filter(|v|v["delivery_id"]==item.delivery_id){
                                        access.open_cached_mail(entry,store.audience());
                                        if entry["opened_message"]["state"]=="KEY_UNAVAILABLE"{
                                            if let Some(id)=entry["opened_message"]["key_id"].as_str(){store.key_unavailable(&options.workspace_id,&options.mailbox_id,item.sequence,id)?;let s=slots.get_mut(&options.key()).ok_or_else(||error("WATCH_NOT_FOUND"))?;s.missing_keys();}
                                        }
                                    }
                                }Reply::Saved
                            },
                            Op::Status{item}=>Reply::Status(store.host_status(&identity,&namespace,&options,&item)?),
                        })
                    })();let _=reply.send(value);
                },
                Some(Command::Stop{namespace,options,reply})=>{
                    let stopped=store.disable_watch(&namespace,&options).and_then(|_|{
                        // disable_watch verified the exact persisted namespace and descriptor.
                        // The in-memory slot may already have been reaped after
                        // another stop; this same binding remains stopped.
                        if let Some(slot)=slots.get_mut(&options.key()){
                            if slot.binding.namespace!=namespace||slot.binding.options!=options{return Err(error("WATCH_BINDING_MISMATCH"));}
                            // An explicit stop/start permits a fresh verified probe;
                            // an ordinary process restart does not erase quarantine.
                            if !resident.paused(&options) {
                                store.reset_receive_probe(&options.workspace_id,&options.mailbox_id)?;
                                slot.receive_fault=None;slot.time_retries=0;
                            }
                            slot.lifecycle=slot.lifecycle.saturating_add(1);
                            slot.replies=ReplyWindow::default();slot.enabled=false;if let Some(c)=slot.control_cancel.take(){c.cancel();}if let Some(c)=slot.pulse_cancel.take(){c.cancel();}slot.link_verified=false;slot.state("LOCAL_STOPPED",None);
                        }Ok(())
                    });let _=reply.send(stopped);
                },
                Some(Command::Attach{local_live,namespace,options,internal_observer,reply})=>{
                    let attached=(||->Result<_>{
                        if resident.paused(&options){return Err(error("HOST_REBIND_PENDING_RESUME_ORIGINAL_OPERATION"));}
                        if !local_live.load(std::sync::atomic::Ordering::Acquire){return Err(error("LOCAL_CLIENT_REVOKED"));}
                        // Maintenance pauses execution, not the original scope's
                        // admission reservation. Preserve room to restore it.
                        let reserved=slots.get(&options.key()).is_some_and(|s|s.enabled||resident.paused(&s.binding.options));
                        if !reserved&&slots.values().filter(|s|s.enabled||resident.paused(&s.binding.options)).count()>=8{return Err(error("WATCH_SCOPE_LIMIT"));}
                        if let Some(s)=slots.get_mut(&options.key()){
                            s.retain_signals();
                            let count = if internal_observer { s.observer_signals.len() } else { s.signals.len() };
                            if count>=16{return Err(error("WATCH_LISTENER_LIMIT"));}
                        }
                        let binding=store.attach_watch(&identity, &namespace,&options)?;
                        let key=options.key();
                        if !slots.contains_key(&key) {
                            let fault=store.receive_fault(&options.workspace_id,&options.mailbox_id)?;
                            let mut value=slot(binding);value.receive_fault=fault;
                            if value.receive_fault.is_some(){value.state("BLOCKED",Some("STREAM_VERIFICATION_FAILED".into()));}
                            slots.insert(key.clone(),value);
                        }
                        let entry=slots.get_mut(&key).unwrap();entry.enabled=true;
                        Ok(if internal_observer { entry.attach_observer_signal() } else { entry.attach_signal() })
                    })();let _=reply.send(attached);
                },
                Some(Command::RecentReply{namespace,options,item,reply})=>{
                    let route=slots.get_mut(&options.key()).filter(|s|s.enabled && !s.blocked && s.receive_fault.is_none()
                        && !resident.paused(&options) && s.binding.namespace==namespace && s.binding.options==options)
                        .and_then(|s|s.replies.resolve(&item,Instant::now()));
                    let _=reply.send(Ok(route.unwrap_or(Value::Null)));
                },
                Some(Command::Metadata{namespace,options,reply})=>{
                    let value=(||->Result<Value>{
                        let slot=slots.get(&options.key()).filter(|s|s.binding.namespace==namespace&&s.binding.options==options).ok_or_else(||error("WATCH_NOT_FOUND"))?;
                        let mut value=store.notification_head(&options.workspace_id,&options.mailbox_id)?;
                        value["state"]=json!(slot.state);value["code"]=json!(slot.code);
                        value["receiver_link_verified"]=json!(slot.link_verified);
                        value["verification_failure"]=json!(slot.receive_fault);
                        value["transport_diagnostics"]=compact_retry.diagnostics(active_stream.as_ref(),slot);
                        value["presence"]=slot.presence.local();Ok(value)
                    })();let _=reply.send(value);
                },
                Some(Command::Snapshot{namespace,options,after,limit,reply})=>{
                    let value=(||->Result<WatchSnapshot>{
                        let slot=slots.get_mut(&options.key()).filter(|s|s.binding.namespace==namespace&&s.binding.options==options).ok_or_else(||error("WATCH_NOT_FOUND"))?;
                        let cursor=store.cursor(&options.workspace_id,&options.mailbox_id)?;
                        let mut items=store.pending(&identity,&options.workspace_id,&options.mailbox_id,after,limit)?;
                        let audience=session.as_ref().map(|s|s.audience.as_slice()).unwrap_or(store.audience());
                        for item in &mut items{
                            access.open_cached_mail(item,audience);
                            slot.replies.observe(item,&options.workspace_id,Instant::now());
                            if item["opened_message"]["state"]=="KEY_UNAVAILABLE"{if let (Some(id),Some(seq))=(item["opened_message"]["key_id"].as_str(),item["sequence"].as_u64()){store.key_unavailable(&options.workspace_id,&options.mailbox_id,seq,id)?;slot.missing_keys();}}
                        }
                        let next_after=if items.len()==limit{items.last().and_then(|v|v["sequence"].as_u64())}else{None};
                        Ok(WatchSnapshot{verification_failure:slot.receive_fault.clone(),presence:slot.presence.local(),reporting_code:slot.report_code.clone(),acknowledgment_code:slot.ack_code.clone(),workspace_id:options.workspace_id.clone(),mailbox_id:options.mailbox_id.clone(),generation:slot.generation,state:slot.state.clone(),receiver_link_verified:slot.link_verified,model_response:"NOT_ATTESTED".into(),code:slot.code.clone(),checkpoint:cursor.as_ref().map(|c|c.item).unwrap_or(0),control_checkpoint:cursor.and_then(|c|c.control),items,next_after,
                            receiver_ack_pending:store.receiver_ack_pending(&options.workspace_id,&options.mailbox_id)?,
                            application_ack_pending:!store.acknowledgements(&options.workspace_id,&options.mailbox_id,true)?.is_empty(),stream_id:slot.stream_id.clone(),disconnects:slot.disconnects})
                    })();let _=reply.send(value);
                },
                Some(Command::Consume{namespace,options,items,queued,reply})=>{
                    let started=Instant::now();
                    let value=(||->Result<Value>{
                        if resident.paused(&options){return Err(error("HOST_REBIND_PENDING_RESUME_ORIGINAL_OPERATION"));}
                        let slot=slots.get_mut(&options.key()).filter(|s|s.binding.namespace==namespace&&s.binding.options==options).ok_or_else(||error("WATCH_NOT_FOUND"))?;
                        let commit=Instant::now();
                        store.consume(&options.workspace_id,&options.mailbox_id,&items.iter().map(|r|(r.sequence,r.delivery_id.clone())).collect::<Vec<_>>())?;
                        // Consumption is durable local work for the ACK queue,
                        // not a change of lease/readiness. The loop schedules
                        // the ACK immediately without forcing a preceding pulse.
                        slot.prefer_consumed_ack = true;
                        let commit_ms=commit.elapsed().as_millis() as u64;
                        slot.notify();
                        Ok(json!({"queue_ms":started.duration_since(queued).as_millis() as u64,
                            "local_commit_ms":commit_ms}))
                    })();let _=reply.send(value);
                },
            },
            frame=frames.recv()=>if let Some(frame)=frame{
                let (page,stream_id,valid_until,reply)=match frame{
                    Frame::Fault{generation,keys,diagnostic,reply}=>{
                        if active_generation==Some(generation){
                            // Only an authenticated scope can select a mailbox.
                            // Unauthenticated input isolates this connection, not
                            // an attacker-selected routing field.
                            for (id,s) in slots.iter_mut().filter(|(id,s)|s.enabled && !s.blocked && keys.iter().any(|key|key==*id)) {
                                s.link_verified=false;
                                s.presence.version=s.presence.version.saturating_add(1);
                                s.next_control=Instant::now();
                                if s.retry_time_fault(&diagnostic) {
                                    continue;
                                }
                                let saved=store.quarantine_receive(&s.binding.options.workspace_id,&s.binding.options.mailbox_id,&diagnostic);
                                let _=id;
                                s.receive_fault=Some(diagnostic.clone());
                                if let Err(e)=saved{s.blocked=true;s.code=Some(e.code);}
                                s.next_control=Instant::now();
                                s.state("BLOCKED",Some("STREAM_VERIFICATION_FAILED".into()));
                            }
                        }
                        let _=reply.send(());continue;
                    },
                    Frame::Transport(generation,transport,failure,selected)=>{
                        if active_generation==Some(generation){
                            if let Some(code)=failure{compact_retry.failed(code,jitter_seed,Instant::now());}
                            // A new held socket takes over what the last one held.
                            if let ReceivingStream::Compact(channel)=&transport {
                                if channel.held(){for slot in slots.values_mut()
                                    .filter(|s|s.enabled&&s.last_pulse_tag.is_some()&&s.binding.pins.as_ref().is_some_and(|pins|channel.slot(pins).is_some())){
                                    slot.hold.renew_at=Some(Instant::now());
                                }}
                            }
                            active_stream=Some(transport);
                        }
                        let _=selected.send(());
                        continue;
                    },
                    Frame::ConnectionLeases(generation,leases)=>{
                        if active_generation==Some(generation){
                            for (pin,until) in leases.into_iter().filter(|(_,until)|*until>Instant::now()){
                                if let Some(slot)=slots.get_mut(&format!("{}:{}",pin.workspace_id,pin.mailbox_id))
                                    .filter(|s|s.enabled&&s.binding.pins.as_ref().is_some_and(|value|participant_compact_receiving::same_scope(value,&pin))){
                                    slot.confirm_connection_lease(until);
                                    if matches!(&active_stream,Some(ReceivingStream::Compact(channel)) if channel.held()){slot.confirm_hold(until,Instant::now());}
                                }
                            }
                        }
                        continue;
                    },
                    Frame::KeyHeadChanged(generation,pin)=>{
                        if active_generation==Some(generation){
                            if let Some(slot)=slots.get_mut(&format!("{}:{}",pin.workspace_id,pin.mailbox_id)){
                                // The renewal receipt names the new head, or forces a
                                // signed read when external account guards omit key_head.
                                slot.key_head_changed_pending=true;
                                if slot.hold.renew_at.is_some(){slot.hold.renew_at=Some(Instant::now());}
                                else{slot.next_keys=Instant::now();}
                            }
                        }
                        continue;
                    },
                    Frame::Detached(generation,pin)=>{
                        if active_generation==Some(generation){
                            if let Some(slot)=slots.get_mut(&format!("{}:{}",pin.workspace_id,pin.mailbox_id))
                                .filter(|s|s.enabled&&s.binding.pins.as_ref().is_some_and(|value|participant_compact_receiving::same_scope(value,&pin))){
                                slot.link_verified=false;
                                slot.lease_until=None;
                                slot.connection_lease=false;
                                slot.key_head_changed_pending=false;
                                slot.next_keys=slot.next_keys.min(Instant::now()+Duration::from_secs(10));
                                slot.hold=Hold::default();
                                slot.presence.keys_held_until=None;
                                slot.next_control=Instant::now();
                                slot.state("RECONNECTING",Some("MAILBOX_SUBSCRIPTION_DETACHED".into()));
                            }
                        }
                        continue;
                    },
                    Frame::Bootstrap(generation,scopes,reply)=>{
                        if active_generation!=Some(generation){let _=reply.send(Err(error("WATCH_STREAM_REPLACED")));continue;}
                        let bootstrap=(||->Result<()>{for p in scopes{
                            let key=format!("{}:{}",p.workspace_id,p.mailbox_id);
                            let slot=slots.get_mut(&key).ok_or_else(||error("WATCH_NOT_FOUND"))?;
                            if resident.paused(&slot.binding.options){continue;}
                            let current=slot.binding.pins.as_mut().ok_or_else(||error("WATCH_NOT_CLAIMED"))?;
                            if current.epoch!=p.epoch||current.receiver_id!=p.receiver_id{return Err(error("MAILBOX_EPOCH_MISMATCH"));}
                            if current.after_control_sequence.is_none(){let cursor=p.after_control_sequence.ok_or_else(||error("STREAM_GRANT_INVALID"))?;store.bootstrap_control(current,cursor)?;current.after_control_sequence=Some(cursor);}
                        }Ok(())})();let _=reply.send(bootstrap);continue;
                    },
                    Frame::Data{generation,stream_id,page,valid_until,stored}=>{
                        if active_generation!=Some(generation){let _=stored.send(Err(error("WATCH_STREAM_REPLACED")));continue;}
                        (page,stream_id,valid_until,stored)
                    },
                };
                let key=format!("{}:{}",page.mailbox().workspace_id,page.mailbox().mailbox_id);
                let stored=if tokio::time::Instant::now()>=valid_until{Err(error("STREAM_GRANT_EXPIRED"))}else if let Some(slot)=slots.get_mut(&key){
                    if resident.paused(&slot.binding.options){Err(error("HOST_REBIND_PENDING_RESUME_ORIGINAL_OPERATION"))}
                    else if !slot.binding.pins.as_ref().is_some_and(|p|p.epoch==page.mailbox().epoch&&p.receiver_id==page.mailbox().receiver_id){Err(error("MAILBOX_EPOCH_MISMATCH"))}
                    else if slot.receive_fault.is_some(){Err(error("STREAM_SCOPE_QUARANTINED"))}
                    else{
                        let ids=page.items().iter().filter_map(|item|item.sealed_message_content().map(|body|body.key_id.clone())).collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>();
                        let known=access.cached_mail_keys(&page.mailbox().workspace_id,&ids).unwrap_or_default();
                        store.ingest_with_keys(&identity,&page,64*1024*1024,&known).map(|cursor|{
                        if let Some(sess)=&session{
                            let msg_scope=crate::transport::record_scope(&sess.service_key,identity.actor_id(),&page.mailbox().workspace_id);
                            for item in page.items(){
                                if item.conversation_message().is_some(){
                                    if let Some(msg)=item.envelope().get("message"){
                                        sess.transport.remember_pushed_conversation_message(msg_scope,msg);
                                    }
                                }
                            }
                        }
                        // Wake consumers immediately. Only custody upload has
                        // a short non-extending coalescing window; an explicit
                        // application consume can acknowledge both facts.
                        if !page.items().is_empty()&&slot.custody_ack_not_before.is_none(){slot.custody_ack_not_before=Some(Instant::now()+Duration::from_millis(300));}
                        if let Some(p)=slot.binding.pins.as_mut(){p.after_sequence=cursor.item;p.after_control_sequence=cursor.control;}
                        if !slot.link_verified{slot.next_control=Instant::now();slot.presence.version=slot.presence.version.saturating_add(1);}
                        if store.key_missing(&slot.binding.options.workspace_id).unwrap_or(true){slot.missing_keys();}
                        slot.catch_up.stored(cursor.item, page.mailbox_frontier(), page.more(), page.items().len());
                        stream_backoff.verified_since.get_or_insert_with(Instant::now);
                        slot.link_verified=true;slot.stream_id=Some(stream_id);slot.failures=0;slot.time_retries=0;slot.state("RECEIVER_LINK_VERIFIED",None);slot.notify();
                    })}
                }else{Err(error("WATCH_NOT_FOUND"))};
                if let Err(e)=&stored{if let Some(slot)=slots.get_mut(&key).filter(|s|s.receive_fault.is_none()&&!resident.paused(&s.binding.options)){slot.fail(Failure{no_effect:false,code:e.code.clone(),retryable:matches!(e.code.as_str(),"INBOX_CAPACITY"|"INBOX_STATE_FAILED"|"INBOX_CURSOR_CONFLICT"|"STREAM_GRANT_EXPIRED")});}}
                let _=reply.send(stored);
            },
            work=jobs.join_next_with_id(),if !jobs.is_empty()=>if let Some(work)=work{
                match work{
                    Err(e)=>{match kinds.remove(&e.id()){
                        Some(JobKind::Resident)=>resident.interrupted(),
                        Some(JobKind::Control(key,generation))=>if let Some(s)=slots.get_mut(&key){s.busy=false;s.control_cancel=None;if s.lifecycle==generation{s.fail(Failure::code("WATCH_TASK_FAILED"));}},
                        Some(JobKind::Pulse(key,generation))=>if let Some(s)=slots.get_mut(&key){s.pulse_busy=false;s.pulse_cancel=None;if s.lifecycle==generation{s.link_verified=false;s.pulse_retry_at=Instant::now()+Duration::from_secs(1);s.state("RECONNECTING",Some("PULSE_TASK_FAILED".into()));}},
                        Some(JobKind::Keys(workspace))=>{for s in slots.values_mut().filter(|s|s.enabled&&s.binding.options.workspace_id==workspace){s.presence.keys(json!({"state":"UNKNOWN","key_id":null,"epoch":null,"code":"KEY_TASK_FAILED"}));s.next_keys=Instant::now()+Duration::from_secs(2);s.next_control=Instant::now();s.notify();}},
                        Some(JobKind::Session)=>{session_busy=false;session_retry=Instant::now()+Duration::from_secs(2);},
                        Some(JobKind::Stream)=>{stream_backoff.verified_since=None;stream_running=false;active_generation=None;active_stream=None;scope_updates=None;if let Some(c)=stream_cancel.take(){c.cancel();}stream_retry=Instant::now()+Duration::from_secs(1);for s in slots.values_mut(){s.link_verified=false;if s.connection_lease{s.connection_lease=false;s.lease_until=None;s.next_control=Instant::now();}s.state("RECONNECTING",Some("STREAM_TASK_FAILED".into()));}},_=>{},
                    }},
                    Ok((id,work))=>{
                        let kind=kinds.remove(&id);
                        let stale=match &kind {
                            Some(JobKind::Control(key,generation))=>slots.get_mut(key).is_some_and(|s|{if s.lifecycle!=*generation{s.busy=false;s.control_cancel=None;true}else{false}}),
                            Some(JobKind::Pulse(key,generation))=>slots.get_mut(key).is_some_and(|s|{if s.lifecycle!=*generation{s.pulse_busy=false;s.pulse_cancel=None;true}else{false}}),
                            _=>false,
                        };
                        if stale{continue;}
                        match work{
                            Work::Resident(completed)=>{if let Err(e)=resident.completed(completed,&mut store,&identity){resident.record_error(e);}},
                            Work::Session(value)=>{session_busy=false;match value{Ok(value)=>match store.bind_service(&value.audience,&value.service_key){Ok(())=>{
                                for s in slots.values_mut().filter(|s|s.enabled&&!s.blocked&&!resident.paused(&s.binding.options)) {
                                    if let Err(e)=s.recover_time_fault_after_signed_context(&store) {
                                        s.fail(Failure{no_effect:false,code:e.code,retryable:false});
                                    }
                                }
                                session=Some(value);
                            },Err(e)=>{for s in slots.values_mut(){s.fail(Failure{no_effect:false,code:e.code.clone(),retryable:false});}}},Err(e)=>{session_retry=Instant::now()+Duration::from_secs(2);for s in slots.values_mut().filter(|s|!s.blocked){if e.retryable{s.state("RECONNECTING",Some(e.code.clone()));}else{s.fail(Failure{no_effect:false,code:e.code.clone(),retryable:false});}}}}},
                            Work::Inspect(key,value)=>if let Some(s)=slots.get_mut(&key){s.busy=false;s.control_cancel=None;match value{
                                Ok(value)=>{
                                    let mailbox=&value["mailbox"];let target=s.binding.options.destination(identity.actor_id(),&origin,&s.binding.namespace);
                                    let valid=mailbox["mailbox_id"]==s.binding.options.mailbox_id&&mailbox["membership_id"]==s.binding.options.membership_id&&mailbox["actor_id"]==identity.actor_id();
                                    if !valid{s.fail(Failure{no_effect:false,code:"MAILBOX_BINDING_MISMATCH".into(),retryable:false});continue;}
                                    // A previous receiver's live lease is not an invitation
                                    // to repeatedly submit fresh claims or request replace.
                                    if mailbox["lease_until"].as_u64().zip(mailbox["server_time"].as_u64()).is_some_and(|(until,now)|until>now){
                                        s.fail(Failure{no_effect:false,code:"MAILBOX_RECEIVER_BUSY".into(),retryable:true});continue;
                                    }
                                    let epoch=mailbox["epoch"].as_u64().unwrap_or(0);
                                    if epoch>0&&mailbox["receiver_id"]!=s.binding.receiver{s.fail(Failure{no_effect:false,code:"MAILBOX_STATE_RECOVERY_REQUIRED".into(),retryable:false});continue;}
                                    let mut body=json!({"claim_command_id":s.binding.claim_id,"mailbox_id":s.binding.options.mailbox_id,"receiver_id":s.binding.receiver,"expected_epoch":if epoch==0{None}else{Some(epoch)},"destination_digest":target,"replace":false,"event_format":peerwork_core::communication::WORKSPACE_EVENT_FORMAT});
                                    match store.receiver_proof(&identity,&s.binding,&body){Ok(proof)=>body["continuity_proof"]=json!(proof),Err(e)=>{s.fail(Failure{no_effect:false,code:e.code,retryable:false});continue;}}
                                    let wire=json!({"action":"structure.mailbox.claim","workspace_id":s.binding.options.workspace_id,"command_id":s.binding.claim_id,"body":body}).to_string();
                                    match store.freeze_claim(&s.binding,&wire){Ok(())=>s.binding.claim_wire=Some(wire),Err(e)=>s.fail(Failure{no_effect:false,code:e.code,retryable:false})}
                                },Err(e)=>s.fail(e),
                            }},
                            Work::Claim(key,value)=>if let Some(s)=slots.get_mut(&key){s.busy=false;s.control_cancel=None;match value{Ok(value)=>{
                                let m=&value["mailbox"];let target=s.binding.options.destination(identity.actor_id(),&origin,&s.binding.namespace);
                                let parsed=(||->Result<MailboxPins>{
                                    let p=MailboxPins{workspace_id:s.binding.options.workspace_id.clone(),mailbox_id:s.binding.options.mailbox_id.clone(),membership_id:s.binding.options.membership_id.clone(),receiver_id:s.binding.receiver.clone(),epoch:m["epoch"].as_u64().ok_or_else(||error("CLAIM_RESULT_INVALID"))?,destination_digest:target,binding_version:m["binding_version"].as_u64().ok_or_else(||error("CLAIM_RESULT_INVALID"))?,after_sequence:0,after_control_sequence:None};
                                    p.validate().map_err(|_|error("CLAIM_RESULT_INVALID"))?;
                                    if m["mailbox_id"]!=p.mailbox_id||m["membership_id"]!=p.membership_id||m["actor_id"]!=identity.actor_id()||m["destination_digest"]!=p.destination_digest{return Err(error("CLAIM_RESULT_INVALID"));}Ok(p)
                                })();
                                match parsed.and_then(|p|{store.register(&p)?;Ok(p)}){Ok(p)=>{s.binding.pins=Some(p);s.state("CLAIMED",None);},Err(e)=>s.fail(Failure{no_effect:false,code:e.code,retryable:false})}
                            },Err(mut e)=>{
                                if e.no_effect&&(e.code=="MAILBOX_RECEIVER_BUSY"||e.capacity()){
                                    e.retryable=true;
                                    // A late refusal after Stop stays in the original journal;
                                    // reattach can verify it again before advancing selection.
                                    if s.enabled{match store.rotate_refused_claim(&s.binding){
                                        Ok(id)=>{s.binding.claim_id=id;s.binding.claim_wire=None;},
                                        Err(saved)=>{e=Failure{no_effect:false,code:saved.code,retryable:false};}
                                    }}
                                }
                                s.fail(e)
                            }}},
                            Work::Pulse(key,started,version,ordered_ready,presence,tag,compact_generation,used_issued,fallback,value)=>if let Some(s)=slots.get_mut(&key){s.pulse_busy=false;s.pulse_cancel=None;if let Some(reason)=fallback{let count=s.signed_renewal_reasons.entry(reason).or_default();*count=count.saturating_add(1);}match value{Ok(value)=>{
                                let m=&value["mailbox"];let ttl=m["lease_until"].as_u64().unwrap_or(0).saturating_sub(m["server_time"].as_u64().unwrap_or(u64::MAX));
                                let remaining=Duration::from_millis(ttl.min(if s.connection_lease{participant_compact_receiving::CONNECTION_LEASE_MS}else{15000})).saturating_sub(started.elapsed());
                                if !remaining.is_zero() {
                                    if let Some(issued_ms)=used_issued.or_else(||m["server_time"].as_u64()) {
                                        s.last_pulse_issued=s.last_pulse_issued.max(issued_ms);
                                    }
                                    if let Some(generation)=compact_generation {
                                        s.compact_renewals=s.compact_renewals.saturating_add(1);
                                        if active_generation==Some(generation){compact_retry.recovered();}
                                    } else {s.signed_renewals=s.signed_renewals.saturating_add(1);}
                                    s.last_pulse_tag=Some(tag);
                                    let now=Instant::now();
                                    let hint=&m["key_head"];
                                    let workspace=&s.binding.options.workspace_id;
                                    let local_key_ok = !hint.is_null() && s.presence.key_id().is_none_or(|id|
                                        access.cached_mail_keys(workspace,&[id.to_owned()])
                                            .is_ok_and(|keys|keys.contains(id)));
                                    let held_socket = matches!(&active_stream,Some(ReceivingStream::Compact(channel)) if channel.held());
                                    s.apply_pulse_key_and_hold(hint, local_key_ok, held_socket, compact_generation.is_some(), fallback, started, now);
                                }
                                if remaining.is_zero(){s.fail(Failure::code("MAILBOX_LEASE_EXPIRED"));}else{
                                    let now=Instant::now();
                                    let until=now+remaining;
                                    s.lease_until=Some(if s.connection_lease{s.lease_until.map_or(until,|prior|prior.max(until))}else{until});
                                    s.published_presence_version=Some(version);
                                    s.published_ordered_ready=Some(ordered_ready);
                                    if let Some(uploaded)=presence{s.presence.uploaded(&uploaded);}
                                    let http_sse=matches!(active_stream,Some(ReceivingStream::HttpSse));
                                    let delay=if version==s.presence.version{regular_pulse_delay(remaining,http_sse)}else{Duration::ZERO};
                                    s.next_control=if s.connection_lease{now}else{s.presence.next_pulse(now+delay)};
                                    s.pulse_failures=0;s.pulse_retry_at=now;
                                }
                            },Err(mut e)=>{if !s.connection_lease||!e.retryable||scope_refusal(&e.code){s.lease_until=None;s.connection_lease=false;}s.last_pulse_tag=None;s.pulse_failures=s.pulse_failures.saturating_add(1);s.pulse_retry_at=Instant::now()+if e.capacity(){receiver_retry_delay(s.pulse_failures,true)}else{Duration::from_millis((250u64<<s.pulse_failures.min(4)).min(4000))};
                                if e.code=="MAILBOX_LEASE_EXPIRED"{e.retryable=true;}
                                if e.retryable{if !s.connection_lease{s.link_verified=false;s.state("RECONNECTING",Some(e.code));}}else{s.fail(e);}
                            }}},
                            Work::Ack(key,items,consumed,value)=>if let Some(s)=slots.get_mut(&key){s.busy=false;s.control_cancel=None;match value{Ok(value)=>{
                                let stage=if consumed{"APPLICATION_CONSUMED"}else{"RECEIVER_STORED"};
                                let expected=items.iter().map(|(sequence,id)|json!({"sequence":sequence,"delivery_id":id})).collect::<Vec<_>>();
                                if value["stage"]!=stage||value["acknowledged"]!=json!(expected){s.fail(Failure{no_effect:false,code:"ACK_RESULT_INVALID".into(),retryable:false});}
                                else if let Err(e)=store.acknowledged(&s.binding.options.workspace_id,&s.binding.options.mailbox_id,&items,consumed){s.fail(Failure::code(&e.code));}else{
                                    if store.receiver_ack_pending(&s.binding.options.workspace_id,&s.binding.options.mailbox_id).is_ok_and(|pending|!pending){s.custody_ack_not_before=None;}
                                    s.failures=0;s.ack_code=None;s.notify();
                                }
                            },Err(mut e)=>{if e.code=="MAILBOX_LEASE_EXPIRED"{s.lease_until=None;e.retryable=true;}s.ack_failure(e)}}},
                            Work::Keys(workspace,selected,value)=>{
                                let mut data=match value{Ok(v)=>v,Err(e)=>json!({"state":if matches!(e.code.as_str(),"CONTENT_KEY_STATE"|"VERIFICATION_FAILED"){"INVALID"}else{"UNKNOWN"},"key_id":null,"epoch":null,"code":e.code})};
                                if let Some(missing)=data["missing_key_ids"].as_array(){
                                    let missing=missing.iter().filter_map(Value::as_str).map(str::to_string).collect();
                                    let mut checked=selected;if let Some(id)=data["key_id"].as_str(){if !checked.iter().any(|v|v==id){checked.push(id.into());}}
                                    if let Err(e)=store.keys_checked(&workspace,&checked,&missing){data=json!({"state":"INVALID","code":e.code});}
                                }
                                if store.key_missing(&workspace).unwrap_or(true)&&matches!(data["state"].as_str(),Some("READY"|"NOT_REQUIRED")){data["state"]=json!("MISSING");}
                                let _=store.wake_key_heads(&workspace);
                                for s in slots.values_mut().filter(|s|s.binding.options.workspace_id==workspace){
                                    s.key_head_changed_pending=false;
                                    let ready=matches!(data["state"].as_str(),Some("READY"|"NOT_REQUIRED"));
                                    let now=Instant::now();
                                    s.keys_result(ready,now);
                                    let before=s.presence.version;s.presence.keys(data.clone());
                                    s.hold_keys(now);
                                    if before!=s.presence.version{s.next_control=now;}else{s.next_control=s.presence.next_pulse(s.next_control);}s.notify();
                                }
                            },
                            Work::Report(key,id,version,value)=>if let Some(s)=slots.get_mut(&key){
                                s.busy=false;s.control_cancel=None;
                                match value{
                                    Ok(value)=>{
                                        let report=&value["report"];
                                        if report["call_id"]!=id||report["report_sequence"].as_u64().is_none_or(|v|v<version){s.report_code=Some("HOST_REPORT_RESULT_INVALID".into());s.report_retry=Instant::now()+Duration::from_secs(3600);}
                                        else if let Err(e)=store.host_reported(&s.binding.options.workspace_id,&s.binding.options.mailbox_id,&id,version){s.report_code=Some(e.code);s.report_retry=Instant::now()+Duration::from_secs(1);}
                                        else{s.report_code=None;s.report_retry=Instant::now();}s.notify();
                                    },
                                    Err(e)=>{
                                        if scope_refusal(&e.code){s.lease_until=None;s.fail(Failure{no_effect:false,code:e.code.clone(),retryable:true});}
                                        // Report retry re-attests the same facts; temporary
                                        // quota/rate refusal does not invalidate their input.
                                        let retryable=e.retryable||matches!(e.code.as_str(),"RATE_LIMITED"|"RESOURCE_EXHAUSTED"|"CAPACITY_RESERVATION_EXHAUSTED");
                                        if !retryable&&!scope_refusal(&e.code){
                                            if let Err(store_error)=store.host_report_failed(&s.binding.options.workspace_id,&s.binding.options.mailbox_id,&id,version,&e.code){s.report_code=Some(store_error.code);s.report_retry=Instant::now()+Duration::from_secs(1);}else{s.report_code=Some(e.code);s.report_retry=Instant::now();}
                                        }else{s.report_code=Some(e.code);s.report_retry=Instant::now()+Duration::from_secs(2);}s.notify();
                                    }
                                }
                            },
                            Work::Stream(value)=>{
                                let rotation=value.is_ok()&&active_generation.is_some()
                                    &&stream_cancel.as_ref().is_some_and(|c|!c.is_cancelled())
                                    &&matches!(active_stream,Some(ReceivingStream::Compact(_)));
                                stream_running=false;active_generation=None;stream_cancel=None;scope_updates=None;stream_scopes.clear();
                                let was_compact=match active_stream.take(){
                                    Some(ReceivingStream::Compact(channel))=>{compact_retry.exited(channel.exit_reason().unwrap_or("STREAM_ENDED"));true},
                                    _=>false,
                                };
                                if let Err(e)=&value{
                                    if was_compact{compact_retry.failed("COMPACT_STREAM_FAILED",jitter_seed,Instant::now());}
                                    else if e.code.starts_with("COMPACT_"){compact_retry.failed(&e.code,jitter_seed,Instant::now());}
                                }
                                let dropped=value.as_ref().err().is_some_and(|e|e.retryable&&transport_drop(&e.code));
                                let end=if rotation{LinkEnd::Rotated}else if was_compact&&dropped{LinkEnd::Dropped}else{LinkEnd::Failed};
                                let code=value.as_ref().err().map(|e|e.code.clone());
                                let fatal=value.as_ref().err().is_some_and(|e|!e.retryable);
                                let now = Instant::now();
                                stream_retry = now + stream_backoff.disconnected(now, value.as_ref().err())
                                    + if dropped {reconnect_jitter(jitter_seed)} else {Duration::ZERO};
                                for s in slots.values_mut().filter(|s|!s.blocked&&s.receive_fault.is_none()){s.end_link(end,now);s.disconnects=s.disconnects.saturating_add(1);
                                    // Only a dropped socket keeps its key proof: the original
                                    // ten-second deadline stays armed and the next renewal
                                    // must confirm the exact head. Others read it again.
                                    if value.is_err()&&end!=LinkEnd::Dropped{s.full_keys_at=None;s.next_keys=Instant::now();}
                                    if fatal{s.fail(Failure{no_effect:false,code:code.clone().unwrap_or_else(||"STREAM_VERIFICATION_FAILED".into()),retryable:false});}
                                    else{s.state("RECONNECTING",code.clone());
                                        // Revalidate each fenced mailbox independently after a
                                        // union grant refusal; one revoked scope cannot strand peers.
                                        if code.as_deref().is_some_and(scope_refusal){s.lease_until=None;s.next_control=Instant::now();}
                                    }
                                }
                            },
                        }
                    },
                }
            },
            _=tick.tick(),if !slots.is_empty()=>{},
        }
        if !slots.values().any(|s|resident.paused(&s.binding.options)&&(s.busy||s.pulse_busy)) {
            match resident.next(&mut store,&identity) {
                Ok(Some(work))=>{let access=access.clone();let handle=jobs.spawn_local(async move{Work::Resident(work.execute(access).await)});kinds.insert(handle.id(),JobKind::Resident);},
                Ok(None)=>(),Err(e)=>resident.record_error(e),
            }
        }
        slots.retain(|_, s| resident.paused(&s.binding.options) || s.enabled || s.busy || s.pulse_busy || s.signals.iter().any(|c| !c.is_closed()));
        if slots.is_empty() {
            if let Some(c)=&stream_cancel{c.cancel();}
            continue;
        }
        if session.is_none()
            && slots.values().any(|s| s.enabled && !s.blocked)
            && !session_busy
            && Instant::now() >= session_retry
        {
            session_busy = true;
            let access = access.clone();
            let stop = cancel.clone();
            let h = jobs.spawn_local(async move {
                Work::Session(access.mailbox_session(&stop).await.map_err(|e| {
                    let e = KernelPublicError::from(e);
                    Failure {
                        no_effect: false,
                        code: e.code.into(),
                        retryable: !matches!(
                            e.code,
                            "CAPABILITY_UNAVAILABLE"
                                | "CONFIG_INVALID"
                                | "DISCOVERY_CHANGED"
                                | "VERIFICATION_FAILED"
                        ),
                    }
                }))
            });
            kinds.insert(h.id(), JobKind::Session);
        }
        let Some(current) = &session else {
            continue;
        };
        if kinds.values().filter(|kind| matches!(kind, JobKind::Keys(_))).count() < 2 {
            let due = |s: &&Slot| s.enabled && !s.blocked && s.binding.pins.is_some()
                && s.lease_until.is_some_and(|until| until > Instant::now()) && Instant::now() >= s.next_keys
                && !kinds.values().any(|kind| matches!(kind,JobKind::Keys(ws) if ws==&s.binding.options.workspace_id));
            let selected = slots.values().filter(due).find(|s| last_key_workspace.as_ref().is_none_or(|last| &s.binding.options.workspace_id > last))
                .or_else(|| slots.values().find(due));
            if let Some(s) = selected {
                let workspace = s.binding.options.workspace_id.clone();
                last_key_workspace=Some(workspace.clone());
                let key_workspace=workspace.clone();
                let mailbox = s.binding.options.mailbox_id.clone();
                let slot_key=s.binding.options.key();
                let had_proof=s.full_keys_at.is_some();
                let needed = match store.key_batch(&identity, &workspace) {
                    Ok(ids) => ids,
                    Err(e) => {
                        for s in slots
                            .values_mut()
                            .filter(|s| s.binding.options.workspace_id == workspace)
                        {
                            s.presence.keys(json!({"state":"INVALID","code":e.code}));
                            s.next_keys = Instant::now() + Duration::from_secs(2);
                            s.next_control = Instant::now();
                            s.notify();
                        }
                        continue;
                    }
                };
                if let Some(slot)=slots.get_mut(&slot_key){
                    let reason=if !needed.is_empty(){"missing_key"}else if had_proof{"current_recheck"}else{"startup_or_recovery"};
                    let count=slot.key_lookup_reasons.entry(reason).or_default();
                    *count=count.saturating_add(1);
                }
                let access = access.clone();
                let stop = cancel.clone();
                let handle = jobs.spawn_local(async move {
                    let result = tokio::time::timeout(
                        Duration::from_secs(10),
                        access.prepare_mailbox_keys(&workspace, &mailbox, &needed, &stop),
                    )
                    .await;
                    let result = match result {
                        Ok(Ok(value)) => Ok(value),
                        Ok(Err(e)) => Err(Failure::code(KernelPublicError::from(e).code)),
                        Err(_) => Err(Failure::code("KEY_SYNC_TIMEOUT")),
                    };
                    Work::Keys(workspace, needed, result)
                });
                kinds.insert(handle.id(), JobKind::Keys(key_workspace));
            }
        }
        for workspace in slots
            .values()
            .filter(|s| s.enabled && !s.blocked)
            .map(|s| s.binding.options.workspace_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
        {
            let _ = store.wake_key_heads(&workspace);
        }
        for (key, s) in slots.iter_mut() {
            s.retain_signals();
            if s.lease_until.is_none_or(|at| at <= Instant::now()) {s.connection_lease=false;}
            if s.link_verified && s.lease_until.is_none_or(|at| at <= Instant::now()) {
                s.link_verified=false;
                s.state("RECONNECTING",Some("MAILBOX_LEASE_EXPIRED".into()));
            }
            if !s.enabled || s.blocked || resident.paused(&s.binding.options) { continue; }
            let options=s.binding.options.clone();
            let access=access.clone();
            let stop=cancel.child_token();
            let work_key=key.clone();
            if let Some(pins)=&s.binding.pins {
                let key_probe = current.compact_batch_renewal
                    && s.key_probe_due(Instant::now())
                    && matches!(&active_stream, Some(ReceivingStream::Compact(channel)) if channel.slot(pins).is_some());
                let held=s.connection_lease&&s.hold.active(Instant::now());
                // Before the first page the report would say not ready.
                let hold_due=s.link_verified&&s.hold.due(Instant::now(),s.presence.host_current());
                let key_probe=key_probe&&!held;
                let due=if held{
                    hold_due||s.published_presence_version!=Some(s.presence.version)
                }else if hold_due{
                    true
                }else if s.connection_lease{
                    key_probe ||
                    s.published_presence_version!=Some(s.presence.version)
                        || s.presence.upload_due(Instant::now())
                }else{
                    Instant::now()>=s.next_control||s.lease_until.is_none_or(|at|at<=Instant::now()+Duration::from_secs(3))
                };
                if due&&!s.pulse_busy&&kinds.values().filter(|kind|matches!(kind,JobKind::Pulse(..))).count()<8&&Instant::now()>=s.pulse_retry_at {
                    let stop=cancel.child_token();
                    if key_probe { s.last_key_probe = Some(s.next_keys); }
                    s.pulse_cancel=Some(stop.clone());
                    let access=access.clone(); let options=options.clone(); let work_key=work_key.clone();
                    let mut fence=json!({"mailbox_id":pins.mailbox_id,"receiver_id":pins.receiver_id,"epoch":pins.epoch});
                    fence["ready"] = json!(s.receive_fault.is_none() && s.link_verified && s.active_consumer());
                    let ordered_ready = !store.host_has_unknown(&options.workspace_id, &options.mailbox_id).unwrap_or(true);
                    let presence_version = s.presence.version;
                    let presence = (options.host_destination.is_some() || s.presence.host_at.is_some())
                        .then(|| s.presence.clone());
                    let destination = pins.destination_digest.clone();
                    fence["event_format"]=json!(peerwork_core::communication::WORKSPACE_EVENT_FORMAT);
                    fence["execution_state"] = json!(s.execution_state());
                    if let Some(presence)=&presence {
                        fence["presence"]=presence.wire(&destination,ordered_ready);
                    }
                    let tag=participant_compact_receiving::observation_tag(&fence);
                    let host_hold_lost = s.hold.active(Instant::now()) && s.hold.host && !s.presence.host_current();
                    let compact=match (&active_stream,active_generation) {
                        (Some(ReceivingStream::Compact(channel)),Some(generation)) if s.last_pulse_tag==Some(tag) && !host_hold_lost=>
                            channel.slot(pins).map(|slot|(channel.clone(),slot,generation)),
                        _=>None,
                    };
                    let fallback_reason=match &active_stream{
                        None=>"no_stream",
                        Some(ReceivingStream::HttpSse)=>"legacy_sse",
                        Some(ReceivingStream::Compact(_)) if s.last_pulse_tag!=Some(tag)=>"observation_changed",
                        Some(ReceivingStream::Compact(_)) if host_hold_lost=>"host_freshness_expired",
                        Some(ReceivingStream::Compact(_)) if compact.is_none()=>"missing_slot",
                        Some(ReceivingStream::Compact(_))=>"compact_renewal_failed",
                    };
                    let clock=current.clone();
                    let prior_pulse_issued=s.last_pulse_issued;
                    let handle=jobs.spawn_local(async move {
                        let started = Instant::now();
                        let mut compact_generation=None;
                        let mut used_issued=None;
                        let mut fallback=None;
                        let result=async {
                            if let Some((channel,slot,generation))=compact {
                                if let Some(candidate)=clock.clock().ok().map(|clock|clock.server_time_lower_bound_ms()).or_else(||channel.pulse_time()) {
                                    let issued=compact_pulse_issued_ms(candidate,prior_pulse_issued);
                                    if let Some(lease)=channel.renew(slot,issued,&fence,tag,&stop).await {
                                        compact_generation=Some(generation);
                                        used_issued=Some(issued);
                                        return Ok(lease);
                                    }
                                }
                            }
                            fallback=Some(fallback_reason);
                            pulse(&access,&options.workspace_id,fence,presence.as_ref(),Some(&destination),ordered_ready,&stop).await
                        };
                        let result=tokio::time::timeout(PULSE_REQUEST_TIMEOUT,result).await
                            .unwrap_or_else(|_|Err(Failure::code("PULSE_TIMEOUT")));
                        Work::Pulse(
                            work_key,
                            started,
                            presence_version,
                            ordered_ready,
                            presence.clone(),
                            tag,
                            compact_generation,
                            used_issued,
                            fallback,
                            result,
                        )
                    });
                    s.pulse_busy=true;
                    kinds.insert(handle.id(),JobKind::Pulse(key.clone(),s.lifecycle));
                    // Pulse and ACK/report work have independent admission.
                    // A due freshness pulse must not defer durable acknowledgments.
                }
            }
            if s.busy || Instant::now()<s.retry_at || kinds.values().filter(|k|matches!(k,JobKind::Control(..))).count()>=8 {continue;}
            s.control_cancel=Some(stop.clone());
            let job=if let Some(pins)=&s.binding.pins {
                let mut fence=json!({"mailbox_id":pins.mailbox_id,"receiver_id":pins.receiver_id,"epoch":pins.epoch});
                {
                    let selected = (|| {
                        let consumed = store.acknowledgements(
                            &options.workspace_id,
                            &options.mailbox_id,
                            true,
                        )?;
                        let stored = if s
                            .custody_ack_not_before
                            .is_some_and(|at| Instant::now() < at)
                        {
                            Vec::new()
                        } else {
                            store.acknowledgements(
                                &options.workspace_id,
                                &options.mailbox_id,
                                false,
                            )?
                        };
                        Ok::<_, crate::participant::ParticipantError>(
                            if !consumed.is_empty() && (s.prefer_consumed_ack || stored.is_empty())
                            {
                                (consumed, true)
                            } else {
                                (stored, false)
                            },
                        )
                    })();
                    match selected {
                        Ok((items, consumed)) if !items.is_empty() => {
                            // Alternate ready stages under mixed sustained load;
                            // neither custody nor application ACKs may starve.
                            s.prefer_consumed_ack = !consumed;
                            fence["stage"] = json!(if consumed {
                                "APPLICATION_CONSUMED"
                            } else {
                                "RECEIVER_STORED"
                            });
                            fence["items"] = json!(items
                                .iter()
                                .map(|(sequence, id)| json!({"sequence":sequence,"delivery_id":id}))
                                .collect::<Vec<_>>());
                            Some(jobs.spawn_local(async move {
                                Work::Ack(
                                    work_key,
                                    items,
                                    consumed,
                                    call(
                                        &access,
                                        "structure.mailbox.ack",
                                        Some(&options.workspace_id),
                                        fence,
                                        &stop,
                                    )
                                    .await,
                                )
                            }))
                        }
                        Err(e) => {
                            s.fail(Failure::code(&e.code));
                            None
                        }
                        _ if options.host_destination.is_some()
                            && Instant::now() >= s.report_retry =>
                        {
                            match store.pending_host_report(
                                &identity,
                                &s.binding.namespace,
                                &options,
                            ) {
                                Ok(Some((id, version, report))) => {
                                    fence["report"] = report;
                                    Some(jobs.spawn_local(async move {
                                        Work::Report(
                                            work_key,
                                            id,
                                            version,
                                            call(
                                                &access,
                                                "structure.mailbox.report",
                                                Some(&options.workspace_id),
                                                fence,
                                                &stop,
                                            )
                                            .await,
                                        )
                                    }))
                                }
                                Ok(None) => None,
                                Err(e) => {
                                    s.report_code = Some(e.code);
                                    s.report_retry = Instant::now() + Duration::from_secs(60);
                                    s.notify();
                                    None
                                }
                            }
                        }
                        _ => None,
                    }
                }
            } else if let Some(wire) = &s.binding.claim_wire {
                if let Err(e) = validate_claim(
                    &s.binding,
                    wire,
                    identity.actor_id(),
                    &origin,
                    &String::from_utf16(store.audience()).unwrap_or_default(),
                ) {
                    s.fail(Failure {
                        no_effect: false,
                        code: e.code,
                        retryable: false,
                    });
                    continue;
                }
                let wire = wire.clone();
                Some(jobs.spawn_local(async move {
                    Work::Claim(
                        work_key,
                        result(
                            access
                                .execute_structure_intent_async(wire.as_bytes(), &stop)
                                .await,
                        ),
                    )
                }))
            } else {
                Some(jobs.spawn_local(async move {
                    Work::Inspect(
                        work_key,
                        call(
                            &access,
                            "structure.mailbox.get",
                            Some(&options.workspace_id),
                            json!({"mailbox_id":options.mailbox_id}),
                            &stop,
                        )
                        .await,
                    )
                }))
            };
            if let Some(h) = job {
                s.busy = true;
                kinds.insert(h.id(), JobKind::Control(key.clone(),s.lifecycle));
            }
        }
        if Instant::now() >= compact_at {
            for s in slots
                .values()
                .filter(|s| s.enabled && s.binding.pins.is_some())
            {
                let _ = store.compact(
                    &s.binding.options.workspace_id,
                    &s.binding.options.mailbox_id,
                );
            }
            compact_at = Instant::now() + Duration::from_secs(1);
        }
        let mut selected = Vec::new();
        for s in slots.values().filter(|s| {
            s.enabled
                && !resident.paused(&s.binding.options)
                && !s.blocked
                && s.receive_fault.is_none()
                && s.lease_until
                    .is_some_and(|at| at > Instant::now() + STREAM_LEASE_FLOOR)
        }) {
            if let Some(p) = &s.binding.pins {
                selected.push(p.clone());
            }
        }
        // A scoped connection retains healthy subscriptions while a single
        // mailbox is added, paused, replaced, or temporarily loses eligibility.
        let local_scopes=match &active_stream{
            Some(ReceivingStream::Compact(channel)) if channel.scoped()=>{
                for pin in channel.active_pins(){
                    let unchanged=slots.get(&format!("{}:{}",pin.workspace_id,pin.mailbox_id))
                        .is_some_and(|s|s.enabled&&!resident.paused(&s.binding.options)&&!s.blocked&&s.receive_fault.is_none()&&
                            s.binding.pins.as_ref().is_some_and(|p|participant_compact_receiving::same_scope(p,&pin)));
                    if unchanged&&!selected.iter().any(|p|participant_compact_receiving::same_scope(p,&pin)){selected.push(pin);}
                }
                true
            },
            _=>false,
        };
        selected.sort_by(|a,b|(&a.workspace_id,&a.mailbox_id).cmp(&(&b.workspace_id,&b.mailbox_id)));
        let scope_key=json!(selected.iter().map(|p|(&p.workspace_id,&p.mailbox_id,&p.receiver_id,p.epoch,&p.membership_id,&p.destination_digest,p.binding_version)).collect::<Vec<_>>()).to_string();
        if stream_running&&stream_scopes!=scope_key{
            if local_scopes&&!selected.is_empty(){
                if let Some(updates)=&scope_updates{updates.send_replace(selected.clone());}
                stream_scopes=scope_key.clone();
            }else{
                active_generation=None;
                active_stream=None;
                if let Some(c)=&stream_cancel{c.cancel();}
                for s in slots.values_mut().filter(|s|!s.blocked&&s.receive_fault.is_none()){
                    s.link_verified=false;
                    s.state("RECONNECTING",None);
                }
            }
        }
        if stream_running && current.compact_receiving
            && matches!(&active_stream, Some(ReceivingStream::HttpSse))
            && compact_retry.leave_http(Instant::now()) {
            if let Some(c) = &stream_cancel { c.cancel(); }
        }
        if !stream_running && !selected.is_empty() && Instant::now() >= stream_retry {
            stream_generation = stream_generation.saturating_add(1);
            let generation = stream_generation;
            active_generation = Some(generation);
            stream_running = true;
            stream_scopes = scope_key;
            let (changes,updates)=watch::channel(selected.clone());
            scope_updates=Some(changes);
            let stop = cancel.child_token();
            stream_cancel = Some(stop.clone());
            let access = access.clone();
            let mut session = current.clone();
            session.compact_receiving &= compact_retry.probe_due(Instant::now());
            let http_allowed = compact_retry.http_allowed();
            let identity = identity.clone();
            let frames = frames_tx.clone();
            let h = jobs.spawn_local(async move {
                Work::Stream(
                    stream(
                        &access, &session, &identity, selected, frames, generation, &stop, updates, http_allowed,
                    )
                    .await,
                )
            });
            kinds.insert(h.id(), JobKind::Stream);
        }
    }
    cancel.cancel();
    if let Some(c) = stream_cancel {
        c.cancel();
    }
    while jobs.join_next().await.is_some() {}
}
fn slot(binding: Binding) -> Slot {
    Slot {
        enabled: true,
        binding,
        signals: Vec::new(),
        observer_signals: Vec::new(),
        generation: 1,
        state: "LOCAL_CONFIGURED".into(),
        code: None,
        link_verified: false,
        stream_id: None,
        disconnects: 0,
        catch_up: CatchUp::default(),
        replies: ReplyWindow::default(),
        lease_until: None,
        connection_lease:false,
        hold:Hold::default(),
        published_presence_version:None,
        published_ordered_ready:None,
        next_control: Instant::now(),
        retry_at: Instant::now(),
        failures: 0,
        busy: false,
        control_cancel: None,
        blocked: false,
        receive_fault: None,
        time_retries: 0,
        pulse_busy: false,
        lifecycle: 1,
        pulse_retry_at: Instant::now(),
        last_pulse_tag:None,
        last_pulse_issued:0,
        compact_renewals:0,
        signed_renewals:0,
        signed_renewal_reasons:Default::default(),
        key_lookup_reasons:Default::default(),
        pulse_failures: 0,
        pulse_cancel: None,
        presence: Default::default(),
        next_keys: Instant::now(),
        full_keys_at: None,
        key_misses: 0,
        key_hint: Value::Null,
        key_head_changed_pending: false,
        last_key_probe: None,
        report_retry: Instant::now(),
        report_code: None,
        ack_code: None,
        prefer_consumed_ack: true,
        custody_ack_not_before: None,
    }
}

/// HTTP chunks are transport fragments, not SSE frame boundaries. Scan each
/// byte once and bound the unfinished block while draining completed frames.
#[derive(Default)]
struct SseBuffer { bytes:Vec<u8>, scan:usize }
impl SseBuffer {
    fn append(&mut self,fragment:&[u8]) {self.bytes.extend_from_slice(fragment);}
    fn next(&mut self)->std::result::Result<Option<Vec<u8>>,&'static str> {
        let limit=MAX_FRAME_BYTES+8192;
        if let Some(relative)=self.bytes[self.scan..].windows(2).position(|pair|pair==b"\n\n") {
            let end=self.scan+relative+2;
            if end>limit{return Err("STREAM_FRAME_TOO_LARGE");}
            let block=self.bytes.drain(..end).collect();self.scan=0;return Ok(Some(block));
        }
        self.scan=self.bytes.len().saturating_sub(1);
        if self.bytes.len()>limit{return Err("STREAM_FRAME_TOO_LARGE");}
        Ok(None)
    }
}
/// Persist a rejection against authenticated local scopes, never against an
/// unverified routing field. All error paths use this boundary before retry.
async fn reject_frame(frames:&mpsc::Sender<Frame>,generation:u64,pins:&[MailboxPins],code:&str,wire:&[u8],cancel:&KernelCancellationToken)->Failure {
    let diagnostic=json!({"code":code,"phase":"FRAME_VERIFICATION","scope_authenticated":false,"stream_generation":generation,"frame_digest":sha256_hex(wire)});
    let keys=pins.iter().map(|p|format!("{}:{}",p.workspace_id,p.mailbox_id)).collect();
    let (reply,rx)=oneshot::channel();
    tokio::select! {_=cancel.cancelled()=>return Failure::code("CANCELLED"),sent=frames.send(Frame::Fault{generation,keys,diagnostic,reply})=>if sent.is_err(){return Failure::code("INBOX_DRIVER_STOPPED");}};
    tokio::select! {_=cancel.cancelled()=>{},_=rx=>{}};
    Failure::code("STREAM_SCOPE_VERIFICATION_FAILED")
}
fn frame_scope(data:&[u8],pins:&[MailboxPins])->std::result::Result<usize,&'static str> {
    let malformed=||"STREAM_FRAME_FORMAT_INVALID";
    let envelope=parse_wire_json_bounded(data,40,MAX_FRAME_BYTES).map_err(|_|malformed())?;
    let jws=envelope.get("proof").and_then(WireValue::as_string).ok_or_else(malformed)?;
    if jws.len()>8192 || !jws.is_ascii(){return Err(malformed());}
    let payload=decode_base64url(jws.split('.').nth(1).ok_or_else(malformed)?).map_err(|_|malformed())?;
    let routing=parse_wire_json_bounded(&payload,8,8192).map_err(|_|malformed())?;
    let ws=routing.get("workspace_id").and_then(WireValue::as_string);
    let mailbox=routing.get("mailbox_id").and_then(WireValue::as_string);
    pins.iter().position(|p|Some(p.workspace_id.as_str())==ws.as_deref()&&Some(p.mailbox_id.as_str())==mailbox.as_deref()).ok_or("STREAM_SCOPE_MISMATCH")
}
// The signed service deadline remains authoritative. Old60s grants retain
// their original lifetime; extended grants no longer reconnect after60s.
fn stream_remaining_ms(expires:u64,floor:u64)->u64 {
    expires.saturating_sub(floor).min(300_000)
}
async fn stream_grant(
    access:&KernelAccess,session:&MailSession,pins:&mut [MailboxPins],cancel:&KernelCancellationToken,
)->std::result::Result<Value,Failure>{
    let scopes=pins.iter().map(|p|{let mut value=json!({"workspace_id":p.workspace_id,"mailbox_id":p.mailbox_id,"receiver_id":p.receiver_id,"epoch":p.epoch,"after_sequence":p.after_sequence,"after_control_sequence":p.after_control_sequence});if session.conversation_format{value["conversation_format"]=json!(peerwork_core::communication::CONVERSATION_FORMAT);}value}).collect::<Vec<_>>();
    let result = call(
        access,
        "structure.communication.stream.get",
        None,
        json!({"scopes":scopes}),
        cancel,
    )
    .await
    .map_err(|mut e| {
        if scope_refusal(&e.code) {
            e.retryable = true;
        }
        e
    })?;
    let grant = result["stream"].clone();
    let accepted=grant["scopes"].as_array().filter(|scopes|scopes.len()==pins.len())
        .ok_or_else(||Failure::code("STREAM_GRANT_INVALID"))?;
    for (p,scope) in pins.iter_mut().zip(accepted) {
        // The ordinary receipt verifier already authenticated token/body scope equality.
        if p.after_control_sequence.is_none() {
            p.after_control_sequence = scope["after_control_sequence"].as_u64();
        }
    }
    Ok(grant)
}

/// When to repeat a refused grant renewal: half the time left, so a few tries
/// fit before the deadline. After that the socket reconnects normally.
fn rotation_retry_at(deadline:tokio::time::Instant)->Option<tokio::time::Instant>{
    let now=tokio::time::Instant::now();
    let left=deadline.saturating_duration_since(now);
    (left>=Duration::from_secs(3)).then(||now+(left/2).min(Duration::from_secs(15)))
}

fn attach_retry_delay(attempts: u8) -> Duration {
    Duration::from_secs((2u64 << attempts.saturating_sub(1).min(5)).min(60))
}

async fn reconcile_stream_scopes(
    access:&KernelAccess,session:&MailSession,channel:CompactChannel,
    mut updates:watch::Receiver<Vec<MailboxPins>>,cancel:KernelCancellationToken,
){
    let same=participant_compact_receiving::same_scope;
    let mut attempts=0u8;
    loop{
        let desired=updates.borrow_and_update().clone();
        let active=channel.active_pins();
        for pin in active.into_iter().filter(|pin|!desired.iter().any(|other|same(pin,other))){
            if let Some(slot)=channel.slot(&pin){channel.detach(slot).await;}
        }
        for mut pin in desired{
            if cancel.is_cancelled(){return;}
            if channel.slot(&pin).is_some(){continue;}
            if channel.active_pins().len()>=participant_compact_receiving::BATCH_LIMIT{break;}
            let Ok(grant)=stream_grant(access,session,std::slice::from_mut(&mut pin),&cancel).await
                else{continue;};
            if !updates.borrow().iter().any(|value|same(value,&pin)){continue;}
            let Some((token,expires))=grant["token"].as_str().zip(grant["expires_at"].as_u64()) else{continue;};
            let Ok(clock)=session.clock() else{continue;};
            let deadline=tokio::time::Instant::now()+Duration::from_millis(stream_remaining_ms(expires,clock.server_time_ms()));
            channel.attach(token.to_owned(),pin,deadline).await;
        }
        let active=channel.active_pins();
        let target=updates.borrow();
        let retry=active.len()!=target.len()||active.iter().any(|p|!target.iter().any(|q|same(p,q)));
        drop(target);
        // Each retry costs a signed grant request. A new wanted set restarts it.
        attempts=if retry{attempts.saturating_add(1)}else{0};
        tokio::select!{
            _=cancel.cancelled()=>return,
            _=tokio::time::sleep(attach_retry_delay(attempts)),if retry=>{},
            changed=updates.changed()=>{
                if changed.is_err(){return;}
                attempts=0;
            },
        };
    }
}

async fn stream(
    access: &KernelAccess,
    session: &MailSession,
    identity: &KernelIdentity,
    mut pins: Vec<MailboxPins>,
    frames: mpsc::Sender<Frame>,
    generation: u64,
    cancel: &KernelCancellationToken,
    updates:watch::Receiver<Vec<MailboxPins>>,
    http_allowed: bool,
) -> std::result::Result<(), Failure> {
    let actor=identity.actor_id();
    let grant=stream_grant(access,session,&mut pins,cancel).await?;
    let mut expires = grant["expires_at"]
        .as_u64()
        .ok_or_else(|| Failure::code("STREAM_GRANT_INVALID"))?;
    let stream_id = grant["stream_id"]
        .as_str()
        .ok_or_else(|| Failure::code("STREAM_GRANT_INVALID"))?;
    let token = grant["token"]
        .as_str()
        .ok_or_else(|| Failure::code("STREAM_GRANT_INVALID"))?;
    let clock = session.clock().map_err(|e| Failure::code(&e.code))?;
    let floor = clock.server_time_lower_bound_ms();
    let remaining = stream_remaining_ms(expires,clock.server_time_ms());
    if remaining == 0 {
        return Err(Failure::code("STREAM_GRANT_EXPIRED"));
    }
    let mut deadline = tokio::time::Instant::now() + Duration::from_millis(remaining);
    let (tx, rx) = oneshot::channel();
    tokio::select! {_=cancel.cancelled()=>return Ok(()),sent=frames.send(Frame::Bootstrap(generation,pins.clone(),tx))=>sent.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?};
    tokio::select! {_=cancel.cancelled()=>return Ok(()),stored=rx=>stored.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?.map_err(|e|Failure::code(&e.code))?};
    let connection=cancel.child_token();
    let _close=connection.clone().drop_guard();
    let (mut compact,compact_failure)=if session.compact_receiving {
        match participant_compact_receiving::connect(&session.transport,token,stream_id,identity,pins.clone(),connection.clone(),deadline,session.compact_batch_renewal,session.compact_scoped_subscriptions,session.compact_connection_lease).await {
            Ok((channel,rx))=>{
                channel.seed_pulse_clock(floor,expires,tokio::time::Instant::now(),deadline);
                (Some((channel,rx)),None)
            }
            Err("CANCELLED")=>return Ok(()),
            // The driver counts this failure and reconnects on the socket path.
            Err(code) if !http_allowed=>return Err(Failure::code(code)),
            Err(code)=>(None,Some(code)),
        }
    } else {(None,None)};
    let transport=compact.as_ref().map_or(ReceivingStream::HttpSse,|(channel,_)|ReceivingStream::Compact(channel.clone()));
    let (selected,selection)=oneshot::channel();
    tokio::select!{
        _=cancel.cancelled()=>return Ok(()),
        sent=frames.send(Frame::Transport(generation,transport,compact_failure,selected))=>sent.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?,
    };
    tokio::select!{
        _=cancel.cancelled()=>return Ok(()),
        confirmed=selection=>confirmed.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?,
    };
    if let Some((channel,_))=&compact{
        if channel.scoped(){
            let channel=channel.clone();
            let access=access.clone();
            let session=session.clone();
            let cancel=connection.clone();
            tokio::task::spawn_local(async move{
                reconcile_stream_scopes(&access,&session,channel,updates,cancel).await;
            });
        }
    }
    let mut response = if compact.is_none() {
        Some(tokio::select! {
        biased;
        _ = cancel.cancelled() => return Ok(()),
        _ = tokio::time::sleep_until(deadline) => return Ok(()),
        response = session.transport.mailbox_stream(token, cancel) => {
            response.map_err(|error| match error {
                crate::transport::TransportError::Timeout => Failure::code("STREAM_HEADERS_TIMEOUT"),
                _ => Failure::code("STREAM_UNAVAILABLE"),
            })?
        }
        })
    }else{None};
    let lead=compact.as_ref().and_then(|(channel,_)|channel.rotation_lead());
    let all_scopes=compact.as_ref().is_some_and(|(channel,_)|channel.rotates_all_scopes());
    let mut can_rotate=lead.is_some();
    // A mailbox attached later keeps its own signed expiry until the next
    // renewal, which has to happen before the earliest one.
    let mut attached=Vec::<(MailboxPins,tokio::time::Instant)>::new();
    let mut rotate_retry=None;
    let mut pending_grant=None;
    let mut buffer = SseBuffer::default();
    loop {
        let next=async {
            if let Some((_,rx))=&mut compact {Ok(rx.recv().await)}
            else {response.as_mut().unwrap().chunk().await.map(|value|value.map(participant_compact_receiving::Input::Data)).map_err(|_|Failure::code("STREAM_DISCONNECTED"))}
        };
        let earliest=attached.iter().map(|(_,until)|*until).fold(deadline,|first,until|first.min(until));
        let rotate_at=rotate_retry.unwrap_or_else(||earliest.checked_sub(lead.unwrap_or_default()).unwrap_or(earliest));
        let chunk = tokio::select! {
            _=cancel.cancelled()=>return Ok(()),
            _=tokio::time::sleep_until(deadline)=>return Ok(()),
            _=tokio::time::sleep_until(rotate_at),if can_rotate=>{
                can_rotate=false;
                if buffer.bytes.is_empty() && tokio::time::Instant::now()<deadline {
                    pending_grant=compact.as_ref().and_then(|(channel,_)|channel.rotate(token,identity,&pins,expires));
                }
                if all_scopes&&pending_grant.is_none(){
                    // A mailbox is being attached or detached on this socket.
                    rotate_retry=rotation_retry_at(deadline);
                    can_rotate=rotate_retry.is_some();
                }
                continue;
            },
            chunk=next=>chunk?,
        };
        let Some(chunk) = chunk else {
            // The server and client can reach the signed deadline in adjacent
            // scheduling ticks. A clean close at that boundary rotates normally.
            if buffer.bytes.is_empty()&&deadline.saturating_duration_since(tokio::time::Instant::now())<=Duration::from_secs(1){
                return Ok(());
            }
            return Err(Failure::code(if buffer.bytes.is_empty(){"STREAM_DISCONNECTED"}else{"STREAM_TRUNCATED"}));
        };
        let chunk=match chunk{
            participant_compact_receiving::Input::Grant(bytes)=>{
                let Some(verified)=pending_grant.take().and_then(|proof|proof.verify(&bytes,&session.service_key,expires,deadline))
                    else{return Err(Failure::code("STREAM_GRANT_INVALID"));};
                if !compact.as_ref().is_some_and(|(channel,_)|channel.confirm_rotation(verified)){
                    return Err(Failure::code("STREAM_DISCONNECTED"));
                }
                deadline=verified.deadline;
                expires=verified.expires;
                can_rotate=true;
                rotate_retry=None;
                attached.clear();
                continue;
            },
            participant_compact_receiving::Input::KeyHeadChanged(pin)=>{
                tokio::select!{
                    _=cancel.cancelled()=>return Ok(()),
                    sent=frames.send(Frame::KeyHeadChanged(generation,pin))=>sent.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?,
                };
                continue;
            },
            participant_compact_receiving::Input::GrantRefused(_)=>{
                if pending_grant.take().is_none(){return Err(Failure::code("STREAM_GRANT_INVALID"));}
                rotate_retry=rotation_retry_at(deadline);
                can_rotate=rotate_retry.is_some();
                continue;
            },
            participant_compact_receiving::Input::Data(bytes)=>bytes,
            participant_compact_receiving::Input::Attached(pin,until)=>{
                if all_scopes{attached.push((pin.clone(),until));}else{can_rotate=false;}
                let (reply,stored)=oneshot::channel();
                tokio::select!{
                    _=cancel.cancelled()=>return Ok(()),
                    sent=frames.send(Frame::Bootstrap(generation,vec![pin.clone()],reply))=>sent.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?,
                };
                let accepted=tokio::select!{
                    _=cancel.cancelled()=>return Ok(()),
                    result=stored=>result.is_ok_and(|value|value.is_ok()),
                };
                pins.push(pin.clone());
                if !accepted{
                    if let Some((channel,_))=&compact{
                        if let Some(slot)=channel.slot(&pin){channel.detach(slot).await;}
                    }
                }
                continue;
            },
            participant_compact_receiving::Input::Leases(leases)=>{
                tokio::select!{
                    _=cancel.cancelled()=>return Ok(()),
                    sent=frames.send(Frame::ConnectionLeases(generation,leases))=>sent.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?,
                };
                continue;
            },
            participant_compact_receiving::Input::Detached(pin)=>{
                if !all_scopes{can_rotate=false;}
                attached.retain(|(other,_)|!participant_compact_receiving::same_scope(other,&pin));
                pins.retain(|p|!participant_compact_receiving::same_scope(p,&pin));
                tokio::select!{
                    _=cancel.cancelled()=>return Ok(()),
                    sent=frames.send(Frame::Detached(generation,pin))=>sent.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?,
                };
                continue;
            },
        };
        for fragment in chunk.chunks(8192) {
            buffer.append(fragment);
            loop {
            let block=match buffer.next(){Ok(Some(block))=>block,Ok(None)=>break,Err(code)=>return Err(reject_frame(&frames,generation,&pins,code,&buffer.bytes,cancel).await)};
            let text=match std::str::from_utf8(&block){Ok(text)=>text,Err(_)=>return Err(reject_frame(&frames,generation,&pins,"STREAM_ENCODING_INVALID",&block,cancel).await)};
            let mut event = "";
            let mut data = "";
            for line in text.lines() {
                if let Some(value) = line.strip_prefix("event: ") {
                    event = value;
                }
                if let Some(value) = line.strip_prefix("data: ") {
                    data = value;
                }
            }
            if event != "delivery" {
                continue;
            }
            let index=match frame_scope(data.as_bytes(),&pins){Ok(index)=>index,Err(code)=>return Err(reject_frame(&frames,generation,&pins,code,data.as_bytes(),cancel).await)};
            let p=&mut pins[index];
            let page = match verify_mailbox_frame_detailed(
                data.as_bytes(),
                &FramePins {
                    audience: &session.audience,
                    actor_id: actor,
                    stream_id,
                    mailbox: p,
                    service_key: &session.service_key,
                    server_time_floor: floor.saturating_sub(1000),
                    expires_at: expires,
                },
            ) {
                Ok(page) => page,
                Err(error) => {
                    let (tx, rx) = oneshot::channel();
                    let diagnostic=json!({"code":error.code(),"phase":"FRAME_VERIFICATION","scope_authenticated":error.authenticated_scope(),"stream_generation":generation,"frame_digest":sha256_hex(data.as_bytes()),"after_sequence":p.after_sequence,"after_control_sequence":p.after_control_sequence});
                    let keys=if error.authenticated_scope(){vec![format!("{}:{}",p.workspace_id,p.mailbox_id)]}else{pins.iter().map(|p|format!("{}:{}",p.workspace_id,p.mailbox_id)).collect()};
                    tokio::select! {_=cancel.cancelled()=>return Ok(()),sent=frames.send(Frame::Fault{generation,keys,diagnostic,reply:tx})=>sent.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?};
                    tokio::select! {_=cancel.cancelled()=>return Ok(()),_=rx=>{}};
                    if error==peerwork_core::communication::FrameVerificationError::Time {
                        access.refresh_mailbox_clock(cancel).await.map_err(|e|Failure::code(KernelPublicError::from(e).code))?;
                        return Err(Failure::code("STREAM_TIME_WINDOW_INVALID"));
                    }
                    return Err(Failure::code("STREAM_SCOPE_VERIFICATION_FAILED"));
                }
            };
            let checkpoint = page.checkpoint();
            let control = page.control_checkpoint();
            let (tx, rx) = oneshot::channel();
            tokio::select! {_=cancel.cancelled()=>return Ok(()),sent=frames.send(Frame::Data{generation,stream_id:stream_id.into(),page,valid_until:deadline,stored:tx})=>sent.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?};
            let stored=tokio::select!{
                _=cancel.cancelled()=>return Ok(()),
                stored=rx=>stored.map_err(|_|Failure::code("INBOX_DRIVER_STOPPED"))?,
            };
            if let Err(error)=stored{
                if let Some((channel,_))=compact.as_ref().filter(|(channel,_)|channel.scoped()){
                    if matches!(error.code.as_str(),"WATCH_NOT_FOUND"|"MAILBOX_EPOCH_MISMATCH"|
                        "HOST_REBIND_PENDING_RESUME_ORIGINAL_OPERATION"|"STREAM_SCOPE_QUARANTINED"|"INBOX_CAPACITY"){
                        if let Some(slot)=channel.slot(p){channel.detach(slot).await;}
                        continue;
                    }
                }
                return Err(Failure::code(&error.code));
            }
            p.after_sequence = checkpoint;
            p.after_control_sequence = Some(control);
            }
        }
    }
}

#[cfg(test)]
mod reliability_tests {
    use super::*;
    fn selected()->Slot {
        slot(Binding{namespace:"program:test".into(),options:WatchOptions{workspace_id:"w".repeat(43),mailbox_id:"m".repeat(43),membership_id:"g".repeat(43),consumer_id:"test".into(),host_destination:None},receiver:"r".repeat(43),claim_id:"c".repeat(43),claim_wire:None,pins:None})
    }
    #[test]
    fn recent_reply_is_exact_bounded_and_excludes_plaintext() {
        let mut window=ReplyWindow::default();
        let now=Instant::now();
        let mut item=json!({"sequence":1,"delivery_id":"d","opened_message":{"state":"OPENED",
            "message_kind":"SPACE_CONVERSATION","workspace_id":"w","assurance":"AUTHOR_SIGNATURE_AND_AEAD",
            "text":"secret","sender":"s","routing":{"summary":"secret"}}});
        let key=DeliveryReference{sequence:1,delivery_id:"d".into()};
        window.observe(&item,"other",now);
        assert!(window.resolve(&key,now).is_none());
        window.observe(&item,"w",now);
        let route=window.resolve(&key,now).unwrap();
        assert_eq!(route["sender"],"s");
        assert!(!route.to_string().contains("secret"));
        assert!(window.resolve(&DeliveryReference{sequence:1,delivery_id:"other".into()},now).is_none());
        assert!(window.resolve(&key,now+Duration::from_secs(120)).is_none());
        for seq in 1..=65 {item["sequence"]=json!(seq);window.observe(&item,"w",now);}
        assert_eq!(window.0.len(),64);
        assert!(window.resolve(&key,now).is_none());
    }
    #[test]
    fn catch_up_tracks_committed_pages_across_repeated_disconnects() {
        let mut gap = CatchUp::default();
        assert!(gap.report().is_null());
        gap.begin(7);
        gap.stored(9, 11, true, 2);
        gap.begin(9);
        assert_eq!(gap.report()["state"], "RECOVERING");
        gap.stored(11, 11, false, 2);
        gap.stored(12, 12, false, 1);
        let report = gap.report();
        assert_eq!(report["state"], "CAUGHT_UP");
        assert_eq!(report["recovered_items"], 4);
        assert_eq!(report["missed_host_wakes"], "UNKNOWN");
        gap.begin(12);
        gap.stored(12, 12, false, 0);
        assert_eq!(gap.report()["recovered_items"], 0);
    }
    #[test]
    fn late_probe_cannot_shorten_an_already_confirmed_mailbox_pulse() {
        let now=Instant::now();
        let mut slot=selected();
        let pulse=now+Duration::from_secs(12);
        slot.lease_until=Some(pulse);
        slot.confirm_connection_lease(now+Duration::from_secs(1));
        assert!(slot.connection_lease);
        assert_eq!(slot.lease_until,Some(pulse));
        let next=now+Duration::from_secs(78);
        slot.confirm_connection_lease(next);
        assert_eq!(slot.lease_until,Some(next));
        slot.end_link(LinkEnd::Failed,now);
        assert!(slot.lease_until.is_none());
        assert!(!slot.connection_lease);
    }
    #[test]
    fn rotation_only_reuses_a_live_mailbox_lease_for_a_bounded_retry() {
        let now = Instant::now();
        for (normal, verified, changed, seconds, keep) in [
            (true,true,false,9,true), (false,true,false,9,false),
            (true,false,false,9,false), (true,true,true,9,false),
            (true,true,false,4,false), (true,true,false,60,false),
        ] {
            let mut slot = selected();
            slot.link_verified = verified;
            slot.connection_lease = true;
            slot.published_presence_version = (!changed).then_some(slot.presence.version);
            let until = now + Duration::from_secs(seconds);
            slot.lease_until = Some(until);
            slot.end_link(if normal {LinkEnd::Rotated} else {LinkEnd::Failed},now);
            assert!(!slot.link_verified && !slot.connection_lease);
            assert_eq!(slot.lease_until,keep.then_some(until));
            assert_eq!(slot.next_control,if keep {now+Duration::from_secs(1)} else {now});
        }
    }
    #[test]
    fn unattached_mailboxes_back_off_to_one_grant_request_a_minute() {
        let delays = (1..=8).map(|n| attach_retry_delay(n).as_secs()).collect::<Vec<_>>();
        assert_eq!(delays, [2,4,8,16,32,60,60,60]);
        assert_eq!(attach_retry_delay(u8::MAX), Duration::from_secs(60));
    }
    #[test]
    fn missing_keys_back_off_until_the_head_changes() {
        let now = Instant::now();
        let mut slot = selected();
        let head = json!({"key_id":"k","epoch":1,"usable":true});
        slot.presence.keys_at = Some(now);
        for seconds in [2,4,8,16,30,30] {
            slot.keys_result(false,now);
            assert_eq!(slot.next_keys,now+Duration::from_secs(seconds));
        }
        slot.key_hint = head.clone();
        let later = now+Duration::from_secs(6);
        slot.unconfirmed_key_hint(&head,later,later);
        assert_eq!(slot.next_keys,now+Duration::from_secs(30),"an unchanged head adds no read");
        assert_eq!(slot.presence.keys_at,Some(later),"the negative observation stays current");
        slot.unconfirmed_key_hint(&json!({"key_id":"next","epoch":2,"usable":true}),later,later);
        assert_eq!(slot.next_keys,later);
        slot.keys_result(false,later);
        assert_eq!(slot.next_keys,later+Duration::from_secs(2),"a new head restarts the backoff");
        slot.keys_result(true,later);
        assert_eq!(slot.next_keys,later+Duration::from_secs(10));
        slot.key_hint = head.clone();
        slot.unconfirmed_key_hint(&head,later,later);
        assert_eq!(slot.next_keys,later,"a hint that contradicts a current proof is read at once");
    }
    #[test]
    fn dropped_socket_reuses_at_most_one_pulse_lease_and_failures_reuse_none() {
        let now = Instant::now();
        for (verified, changed, seconds, kept) in [
            (true,false,80,Some(15)), (true,false,9,Some(9)), (true,false,4,None),
            (false,false,80,None), (true,true,80,None),
        ] {
            let mut slot = selected();
            slot.link_verified = verified;
            slot.connection_lease = true;
            slot.published_presence_version = (!changed).then_some(slot.presence.version);
            slot.lease_until = Some(now + Duration::from_secs(seconds));
            slot.end_link(LinkEnd::Dropped,now);
            assert!(!slot.link_verified && !slot.connection_lease);
            assert_eq!(slot.lease_until,kept.map(|n|now+Duration::from_secs(n)));
            assert_eq!(slot.next_control,if kept.is_some() {now+RECONNECT_WINDOW} else {now});
        }
        for code in ["STREAM_DISCONNECTED","COMPACT_UPGRADE_FAILED"] { assert!(transport_drop(code)); }
        for code in ["STREAM_TRUNCATED","STREAM_GRANT_INVALID","STREAM_SCOPE_VERIFICATION_FAILED","MAILBOX_EPOCH_MISMATCH"] {
            assert!(!transport_drop(code));
        }
        assert_eq!(reconnect_jitter(0),Duration::ZERO);
        assert_eq!(reconnect_jitter(u16::MAX),Duration::from_millis(1500));
    }
    #[test]
    fn stable_verified_stream_clears_backoff_but_flapping_does_not() {
        let mut retry = StreamRetry::default();
        let start = Instant::now();
        let error = Failure::code("STREAM_DISCONNECTED");
        assert_eq!(retry.disconnected(start, Some(&error)), Duration::from_millis(500));
        retry.verified_since = Some(start);
        assert_eq!(retry.disconnected(start + Duration::from_secs(1), Some(&error)), Duration::from_secs(1));
        assert_eq!(retry.disconnected(start + Duration::from_secs(60), Some(&error)), Duration::from_secs(2));
        retry.verified_since = Some(start + Duration::from_secs(61));
        assert_eq!(retry.disconnected(start + Duration::from_secs(91), Some(&error)), Duration::from_millis(500));
        assert_eq!(retry.disconnected(start + Duration::from_secs(92), None), Duration::from_millis(50));
        assert_eq!(retry.failures, 0);
    }
    #[test]
    fn authenticated_time_recovery_preserves_binding_and_non_time_quarantine() {
        let root=crate::test_support::protected_test_dir();
        let identity=KernelIdentity::create(&root.path().join("identity")).unwrap();
        let dir=root.path().join("inbox");
        crate::secure_state::create_private_state_directory(&dir).unwrap();
        let store=InboxStore::open_local(&dir,&identity,"https://example.invalid/").unwrap();
        let mut s=selected();
        let original=serde_json::to_value(&s.binding.options).unwrap();
        let receiver=s.binding.receiver.clone();let claim=s.binding.claim_id.clone();
        let time=json!({"code":"STREAM_TIME_WINDOW_INVALID","phase":"FRAME_VERIFICATION","scope_authenticated":true});
        // More than the old two retries remains recoverable, with bounded traffic.
        for _ in 0..300 { assert!(s.retry_time_fault(&time)); }
        assert_eq!(s.state,"RECONNECTING");assert!(!s.link_verified);
        assert_eq!(receiver_retry_delay(s.time_retries,false),Duration::from_secs(8));
        for diagnostic in [time.clone(),json!({"code":"STREAM_ITEM_INVALID","phase":"FRAME_VERIFICATION","scope_authenticated":true}),json!({"code":"STREAM_TIME_WINDOW_INVALID","phase":"FRAME_VERIFICATION","scope_authenticated":false})] {
            store.quarantine_receive(&s.binding.options.workspace_id,&s.binding.options.mailbox_id,&diagnostic).unwrap();
            s.receive_fault=Some(diagnostic.clone());
            s.recover_time_fault_after_signed_context(&store).unwrap();
            let saved=store.receive_fault(&s.binding.options.workspace_id,&s.binding.options.mailbox_id).unwrap();
            if authenticated_time_fault(&diagnostic) {
                assert!(saved.is_none());assert!(s.receive_fault.is_none());
                assert_eq!(s.code.as_deref(),Some("STREAM_TIME_WINDOW_INVALID"));
            } else {
                assert_eq!(saved,Some(diagnostic.clone()));assert_eq!(s.receive_fault,Some(diagnostic.clone()));
                assert!(!s.retry_time_fault(&time));
            }
        }
        assert_eq!(serde_json::to_value(&s.binding.options).unwrap(),original);
        assert_eq!(s.binding.receiver,receiver);assert_eq!(s.binding.claim_id,claim);
        assert!(store.cursor(&s.binding.options.workspace_id,&s.binding.options.mailbox_id).unwrap().is_none());
    }
    #[test]
    fn leased_key_probe_is_bounded_by_the_original_read_deadline() {
        let mut slot = selected();
        let now = Instant::now();
        slot.connection_lease = true;
        slot.link_verified = true;
        slot.next_keys = now + Duration::from_secs(10);
        slot.presence.keys_at = Some(now);
        let due = now + Duration::from_millis(6750);
        assert!(!slot.key_probe_due(due));
        slot.full_keys_at = Some(now);
        assert!(!slot.key_probe_due(now + Duration::from_secs(5)));
        assert!(slot.key_probe_due(due));
        assert!(!slot.key_probe_due(slot.next_keys));
        slot.last_key_probe = Some(slot.next_keys);
        assert!(!slot.key_probe_due(due));
        slot.last_key_probe = None;
        slot.connection_lease = false;
        assert!(!slot.key_probe_due(due));
    }
    #[test]
    fn unchanged_host_probe_advances_watch_deadline_without_changing_version() {
        let mut s=selected();let now=Instant::now();
        let host=json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"});
        s.presence.host_observed(host.clone(),now-Duration::from_secs(7)).unwrap();
        let sent=s.presence.clone();s.presence.uploaded(&sent);
        let version=s.presence.version;s.next_control=now+Duration::from_secs(6);
        s.host_observed(host,now).unwrap();
        assert_eq!(s.presence.version,version);
        assert_eq!(s.next_control,now+Duration::from_secs(2));
        let sent=s.presence.clone();s.presence.uploaded(&sent);
        assert_eq!(s.presence.next_pulse(now+Duration::from_secs(6)),now+Duration::from_secs(6));
        assert!(!s.busy,"freshness scheduling does not take control/ACK admission");
    }
    #[test]
    fn stream_deadline_honors_legacy_short_and_extended_signed_grants() {
        assert_eq!(stream_remaining_ms(61_000,1_000),60_000);
        assert_eq!(stream_remaining_ms(301_000,1_000),300_000);
        assert_eq!(stream_remaining_ms(241_000,1_000),240_000);
        assert_eq!(stream_remaining_ms(1_000,1_000),0);
        assert_eq!(stream_remaining_ms(999,1_000),0);
        assert_eq!(stream_remaining_ms(u64::MAX,1_000),300_000);
    }

    #[test]
    fn a_hold_is_renewed_early_and_ends_with_its_host_key_or_socket() {
        let mut s=selected();
        let now=Instant::now();
        s.presence.host_observed(json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"}),now).unwrap();
        s.presence.keys(json!({"state":"READY","key_id":"K","epoch":1}));
        s.keys_result(true,now);
        s.connection_lease=true;
        assert!(!s.hold.due(now,true));
        s.confirm_hold(now+Duration::from_secs(80),now);
        assert_eq!(s.next_keys,now+Duration::from_secs(80));
        assert!(!s.hold.due(now+Duration::from_secs(59),true));
        assert!(s.hold.due(now+Duration::from_secs(60),true));
        assert!(s.hold.due(now+Duration::from_secs(1),false),"a lost host is reported at once");
        s.presence.keys_at=Some(now-Duration::from_secs(16));
        assert!(s.presence.keys_current());
        // Another key head ends the key hold and is read immediately.
        s.unconfirmed_key_hint(&json!({"key_id":"L"}),now,now);
        assert!(!s.presence.keys_current());
        s.hold_keys(now);
        assert_eq!(s.next_keys,now);
        s.keys_result(true,now);
        s.confirm_hold(now+Duration::from_secs(80),now);
        s.end_link(LinkEnd::Dropped,now);
        assert!(!s.hold.active(now)&&s.hold.renew_at.is_none());
        assert_eq!(s.presence.keys_held_until,Some(now+Duration::from_secs(15)));
        s.end_link(LinkEnd::Failed,now);
        assert_eq!(s.presence.keys_held_until,None);
        assert!(s.next_keys<=now+Duration::from_secs(10));
    }
    #[test]
    fn compact_failures_back_off_across_grant_rotations() {
        let now = Instant::now();
        let mut retry = CompactRetry::default();
        assert!(retry.probe_due(now) && !retry.http_allowed());
        retry.failed("COMPACT_STREAM_FAILED", u16::MAX, now);
        assert!(retry.probe_due(now) && retry.http_allowed(), "the first failure retries the socket");
        retry.exited("PEER_CLOSED");
        retry.recovered();
        assert!(!retry.http_allowed() && retry.code.is_none());
        assert_eq!(retry.exits["PEER_CLOSED"], 1);
        retry.failed("COMPACT_STREAM_FAILED", u16::MAX, now);
        assert!(!retry.leave_http(now), "a first failure schedules no fallback retry");
        for expected_ms in [18_750, 37_500, 75_000, 150_000, 300_000, 300_000] {
            retry.failed("COMPACT_AUTH_TIMEOUT", u16::MAX, now);
            assert_eq!(retry.since, Some(now));
            let next = now + Duration::from_millis(expected_ms);
            assert!(!retry.probe_due(next - Duration::from_millis(1)));
            assert!(retry.probe_due(next));
            assert!(!retry.leave_http(next - Duration::from_millis(1)) && retry.leave_http(next));
        }
        let mut other = CompactRetry::default();
        other.failed("COMPACT_AUTH_TIMEOUT", 0, now);
        other.failed("COMPACT_AUTH_TIMEOUT", 0, now);
        assert!(other.probe_due(now + Duration::from_secs(15)));
    }

    #[test]
    fn http_sse_pulse_keeps_room_for_the_request_and_presence_deadline() {
        let now = Instant::now();
        let delay = regular_pulse_delay(Duration::from_secs(15), true);
        assert_eq!(delay, Duration::from_millis(7500));
        assert_eq!(regular_pulse_delay(Duration::from_secs(15), false), Duration::from_secs(6));
        assert_eq!(regular_pulse_delay(Duration::from_secs(4), true), Duration::from_secs(1));
        let mut slot = selected();
        let old = now - Duration::from_secs(2);
        slot.presence.host_at = Some(old);
        let sent = slot.presence.clone();
        slot.presence.uploaded(&sent);
        slot.presence.host_at = Some(now);
        assert_eq!(slot.presence.next_pulse(now + delay), now + Duration::from_secs(7));
    }
    #[test]
    fn sse_fragmentation_and_coalescing_preserve_frames_and_bound_unfinished_input() {
        let frame=[b"event: delivery\ndata: ".as_slice(),&vec![b'x';MAX_FRAME_BYTES/2+128],b"\n\n"].concat();
        let combined=[frame.as_slice(),frame.as_slice()].concat();
        for chunk_size in [1,17,8192,combined.len()] {
            let mut buffer=SseBuffer::default();let mut blocks=Vec::new();
            for chunk in combined.chunks(chunk_size) {
                for fragment in chunk.chunks(8192) {
                    buffer.append(fragment);
                    while let Some(block)=buffer.next().unwrap(){blocks.push(block);}
                }
            }
            assert_eq!(blocks,vec![frame.clone(),frame.clone()]);assert!(buffer.bytes.is_empty());
        }
        let mut buffer=SseBuffer::default();let mut rejected=false;
        for fragment in vec![b'x';MAX_FRAME_BYTES+16384].chunks(8192) {
            buffer.append(fragment);
            if buffer.next().is_err(){rejected=true;break;}
        }
        assert!(rejected);
    }
    #[test]
    fn unrelated_async_results_cannot_clear_receive_or_authority_quarantine() {
        let mut s=selected();
        s.receive_fault=Some(json!({"code":"STREAM_ITEM_EVIDENCE_INVALID"}));
        s.state("BLOCKED",Some("STREAM_VERIFICATION_FAILED".into()));
        s.fail(Failure::code("NETWORK_TIMEOUT"));
        assert!(!s.blocked,"receive quarantine does not prohibit authenticated maintenance");
        assert_eq!(s.state,"BLOCKED");
        assert_eq!(s.code.as_deref(),Some("STREAM_VERIFICATION_FAILED"));
        s.state("RECEIVER_LINK_VERIFIED",None);
        assert_eq!(s.state,"BLOCKED");
        let mut s=selected();
        s.fail(Failure{no_effect:false,code:"MAILBOX_EPOCH_MISMATCH".into(),retryable:false});
        s.fail(Failure::code("NETWORK_TIMEOUT"));
        assert!(s.blocked);
        assert_eq!(s.code.as_deref(),Some("MAILBOX_EPOCH_MISMATCH"));
    }
    #[test]
    fn capacity_diagnostics_do_not_latch_receiver_or_erase_authority_failures() {
        for code in ["RESOURCE_EXHAUSTED", "CAPACITY_RESERVATION_EXHAUSTED"] {
            let mut s=selected();
            let e=Failure{no_effect:false,code:code.into(),retryable:false}.for_receiver();
            assert!(e.retryable);
            s.fail(e);
            assert!(!s.blocked);
            assert!(!s.link_verified);
            assert_eq!(s.state,"RECONNECTING");
            assert_eq!(s.code.as_deref(),Some(code));
            assert!(s.retry_at>Instant::now());
            s.state("RECEIVER_LINK_VERIFIED",None);
            assert_eq!(s.state,"RECEIVER_LINK_VERIFIED");
            s.fail(Failure{no_effect:false,code:"MAILBOX_EPOCH_MISMATCH".into(),retryable:false});
            s.fail(Failure{no_effect:false,code:code.into(),retryable:false}.for_receiver());
            assert!(s.blocked);
            assert_eq!(s.code.as_deref(),Some("MAILBOX_EPOCH_MISMATCH"));
        }
        let signed_refusal=Failure{no_effect:true,code:"RESOURCE_EXHAUSTED".into(),retryable:false}.for_receiver();
        assert!(signed_refusal.retryable,"a terminal resource refusal does not end receiver maintenance");
        assert!(signed_refusal.no_effect,"classification must retain confirmed refusal for safe claim rotation");
        assert_eq!(receiver_retry_delay(1,true),Duration::from_secs(2));
        assert_eq!(receiver_retry_delay(2,true),Duration::from_secs(4));
        assert_eq!(receiver_retry_delay(u8::MAX,true),Duration::from_secs(30));
    }
    #[test]
    fn transient_ack_failure_preserves_link_and_receive_quarantine() {
        let mut s=selected();
        s.link_verified=true;
        s.state("RECEIVER_LINK_VERIFIED",None);
        s.ack_failure(Failure{no_effect:false,code:"RESOURCE_EXHAUSTED".into(),retryable:false}.for_receiver());
        assert!(s.link_verified);
        assert!(!s.blocked);
        assert_eq!(s.state,"RECEIVER_LINK_VERIFIED");
        assert_eq!(s.ack_code.as_deref(),Some("RESOURCE_EXHAUSTED"));
        s.receive_fault=Some(json!({"code":"STREAM_ITEM_EVIDENCE_INVALID"}));
        s.link_verified=false;
        s.state("BLOCKED",Some("STREAM_VERIFICATION_FAILED".into()));
        s.ack_failure(Failure::code("NETWORK_TIMEOUT"));
        assert!(!s.link_verified);
        assert!(s.receive_fault.is_some());
        assert_eq!(s.state,"BLOCKED");
        s.ack_failure(Failure{no_effect:true,code:"MAILBOX_EPOCH_MISMATCH".into(),retryable:false});
        assert!(s.blocked);
    }
    #[test]
    fn presenting_host_ignores_ephemeral_listener_flips_while_plain_watch_tracks_them() {
        let mut plain = selected();
        assert!(!plain.active_consumer());
        assert_eq!(plain.execution_state(), "OFFLINE");
        let v0 = plain.presence.version;
        let rx1 = plain.attach_signal();
        assert!(plain.active_consumer());
        assert_eq!(plain.execution_state(), "UNKNOWN");
        assert_eq!(plain.presence.version, v0 + 1);
        let rx2 = plain.attach_signal();
        assert_eq!(plain.presence.version, v0 + 1);
        drop(rx1);
        plain.retain_signals();
        assert_eq!(plain.presence.version, v0 + 1);
        drop(rx2);
        plain.retain_signals();
        assert!(!plain.active_consumer());
        assert_eq!(plain.execution_state(), "OFFLINE");
        assert_eq!(plain.presence.version, v0 + 2);

        let mut live = selected();
        live.host_observed(json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"}), Instant::now()).unwrap();
        assert!(live.presenting());
        assert!(live.active_consumer());
        assert_eq!(live.execution_state(), "UNKNOWN");
        let live_version = live.presence.version;
        let ephemeral = live.attach_signal();
        assert_eq!(live.presence.version, live_version, "ephemeral listener attach must not bump presence when already presenting");
        assert_eq!(live.execution_state(), "UNKNOWN");
        drop(ephemeral);
        live.retain_signals();
        assert_eq!(live.presence.version, live_version, "ephemeral listener drop must not flip presenting host to OFFLINE");
        assert!(live.active_consumer());
        assert_eq!(live.execution_state(), "UNKNOWN");

        let mut bridged = selected();
        bridged.binding.options.host_destination = Some("a".repeat(64));
        bridged.host_observed(json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"}), Instant::now()).unwrap();
        assert!(!bridged.presenting(), "host_destination requires its own attached listener");
        assert_eq!(bridged.execution_state(), "OFFLINE");
        let bv = bridged.presence.version;
        let brx = bridged.attach_signal();
        assert_eq!(bridged.presence.version, bv + 1);
        assert_eq!(bridged.execution_state(), "UNKNOWN");
        drop(brx);
        bridged.retain_signals();
        assert_eq!(bridged.presence.version, bv + 2);
        assert_eq!(bridged.execution_state(), "OFFLINE");

        // Internal wait_poll observer signals wake on notify() without flipping
        // unconfirmed sessions to active_consumer() or bumping presence.version.
        let mut unconfirmed = selected();
        let uv = unconfirmed.presence.version;
        let mut obs = unconfirmed.attach_observer_signal();
        assert!(obs.try_recv().is_ok());
        assert!(!unconfirmed.active_consumer());
        assert_eq!(unconfirmed.execution_state(), "OFFLINE");
        assert_eq!(unconfirmed.presence.version, uv);
        unconfirmed.notify();
        assert!(obs.try_recv().is_ok());
        drop(obs);
        unconfirmed.retain_signals();
        assert_eq!(unconfirmed.presence.version, uv);
    }

    #[test]
    fn semantic_key_hint_matching_and_held_keys_prevent_redundant_key_polls() {
        let now = Instant::now();
        let signed_hint = json!({"key_id":null,"epoch":0,"intent_digest":"a".repeat(64),"rotation":null,"usable":false});
        let compact_hint = json!({"intent_digest":"a".repeat(64),"usable":false});
        let changed_hint = json!({"intent_digest":"b".repeat(64),"usable":false});
        assert!(same_key_hint(&signed_hint, &compact_hint));
        assert!(!same_key_hint(&signed_hint, &changed_hint));

        let mut s = selected();
        s.key_hint = signed_hint;
        s.key_misses = 3;
        let future_check = now + Duration::from_secs(45);
        s.next_keys = future_check;
        s.unconfirmed_key_hint(&compact_hint, now, now);
        assert_eq!(s.next_keys, future_check, "matching 2-field compact hint must not reset backoff");
        assert_eq!(s.key_misses, 3);
        s.unconfirmed_key_hint(&changed_hint, now, now);
        assert_eq!(s.next_keys, now, "changed intent_digest must trigger immediate read");
        assert_eq!(s.key_misses, 0);

        let mut held = selected();
        let hold_until = now + Duration::from_secs(75);
        held.confirm_hold(hold_until, now);
        held.keys_result(true, now);
        assert_eq!(held.next_keys, now + Duration::from_secs(10));
        held.hold_keys(now);
        assert_eq!(held.next_keys, hold_until, "completed key check on held socket must defer next_keys to hold.until");
    }

    #[test]
    fn signed_pulse_on_held_socket_preserves_key_hold_and_null_hint_pushes_on_key_head_changed() {
        let now = Instant::now();
        let mut s = selected();
        s.presence.host_observed(json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"}), now).unwrap();
        s.presence.keys(json!({"state":"READY","key_id":"K","epoch":1,"intent_digest":"d1"}));
        s.keys_result(true, now);
        s.presence.keys_at = Some(now - Duration::from_secs(30));
        let hold_until = now + Duration::from_secs(80);
        s.confirm_hold(hold_until, now);
        assert_eq!(s.next_keys, hold_until);

        // Signed pulse on human-guarded Space (hint = Value::Null) preserves >=15s hold bridge without 10s mailbox.get poll.
        s.apply_pulse_key_and_hold(&Value::Null, false, true, false, Some("observation_changed"), now, now);
        assert!(s.presence.keys_current());
        assert_eq!(s.presence.keys_held_until, Some(now + Duration::from_secs(15)));
        assert_eq!(s.next_keys, hold_until);
        assert_eq!(s.hold.renew_at, Some(now + Duration::from_millis(1100)));

        // KEY_HEAD_CHANGED followed by a human-guarded null-hint receipt forces immediate signed read.
        s.key_head_changed_pending = true;
        s.apply_pulse_key_and_hold(&Value::Null, false, true, true, None, now, now);
        assert!(!s.key_head_changed_pending);
        assert_eq!(s.presence.keys_held_until, None);
        assert_eq!(s.next_keys, now);

        // Confirmed hint on held socket keeps next_keys >= +20s across signed pulse and clamps on drop.
        s.keys_result(true, now);
        s.confirm_hold(hold_until, now);
        s.apply_pulse_key_and_hold(&json!({"intent_digest":"d1","usable":true}), true, true, false, Some("observation_changed"), now, now);
        assert!(s.next_keys >= now + Duration::from_secs(20));
        s.end_link(LinkEnd::Dropped, now);
        assert!(s.next_keys <= now + Duration::from_secs(10));

        // Monotonic compact pulse clamp keeps lower bound within +1.5s of prior server time without forward skew.
        assert_eq!(compact_pulse_issued_ms(99_960, 100_000), 100_000);
        assert_eq!(compact_pulse_issued_ms(101_060, 100_000), 101_060);
        assert_eq!(compact_pulse_issued_ms(95_000, 100_000), 95_000);
    }
}
