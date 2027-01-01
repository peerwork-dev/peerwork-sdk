//! Browser observers and older services retain the signed HTTP/SSE path.
use crate::{kernel_identity::KernelIdentity, transport::HttpTransport, KernelCancellationToken};
use bytes::Bytes;
use ed25519_dalek::Signer;
use futures_util::{SinkExt, StreamExt};
use peerwork_core::{communication::{MailboxPins,MAX_FRAME_BYTES},crypto::{base64url,sha256}};
use serde_json::{json, Value};
use std::{collections::HashMap, sync::{Arc,Mutex,OnceLock,atomic::{AtomicU8,Ordering}}, time::Duration};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::WebSocketStream;
use tungstenite::{protocol::{Role,WebSocketConfig}, Message};

pub(crate) const FEATURE:&str="compact-native-receiving-v1";
pub(crate) const CONNECTION_LEASE_FEATURE:&str="compact-native-connection-lease-v1";
pub(crate) const CONNECTION_LEASE_MS:u64=90000;
pub(crate) const SCOPES_FEATURE:&str="compact-native-subscriptions-v1";
pub(crate) const BATCH_FEATURE:&str="compact-native-renewal-batch-v1";
pub(crate) const BATCH_LIMIT:usize=8;
const DELIVERY:u8=1;
const DEFLATED_DELIVERY:u8=18;
const CHALLENGE:u8=2;
const RENEW:u8=3;
const RECEIPT:u8=4;
const ACCEPTED:u8=5;
const AUTHENTICATE:u8=6;
const RENEW_BATCH:u8=7;
const RECEIPT_BATCH:u8=8;
const ATTACH:u8=9;
const ATTACHED:u8=10;
const DETACH:u8=11;
const DETACHED:u8=12;
const PROBE:u8=13;
const PROBE_ACK:u8=14;
const SCOPE_LEASES:u8=15;
const SHORT_RENEWAL: u8 = 0x80;
const SHORT_RECEIPT: u8 = 0x90;
// Leave scheduling margin before held-presence and 100-second proxy cutoffs while allowing ~55-60s renewals to cover liveness.
const IDLE_PROBE:Duration=Duration::from_secs(50);
// The longest probe interval plus one timeout still precedes local lease expiry,
// so a single lost acknowledgment is retried before the mailbox looks offline.
const PROBE_TIMEOUT:Duration=Duration::from_secs(15);
// Propagation reserve subtracted from every lease the service reports.
const LEASE_RESERVE:Duration=Duration::from_secs(10);
// Leaves room for the signed fallback inside one pulse request budget.
const RECEIPT_TIMEOUT:Duration=Duration::from_secs(3);
const MAX_MISSED_RECEIPTS:u8=2;
const MAX_PROBE_INTERVAL:Duration=Duration::from_secs(60);

struct Keepalive{
    due:tokio::time::Instant,
    last_sent:tokio::time::Instant,
    serial:u32,
    pending:Option<(u32,bool)>,
}
impl Keepalive{
    fn new(now:tokio::time::Instant)->Self{
        Self{due:now,last_sent:now,serial:0,pending:None}
    }
    fn probe(&mut self,now:tokio::time::Instant)->Option<[u8;5]>{
        if self.pending.is_some_and(|(_,retry)|retry){return None;}
        self.serial=self.serial.wrapping_add(1);
        self.pending=Some(self.pending.map_or((self.serial,false),|(first,_)|(first,true)));
        self.last_sent=now;
        self.due=now+PROBE_TIMEOUT;
        let mut frame=[PROBE,0,0,0,0];
        frame[1..].copy_from_slice(&self.serial.to_be_bytes());
        Some(frame)
    }
    fn acknowledge(&mut self,id:u32,now:tokio::time::Instant){
        if self.pending.is_some_and(|(first,_)|id==first||id==self.serial){
            self.pending=None;
            self.due=(now+IDLE_PROBE).min(self.last_sent+MAX_PROBE_INTERVAL);
        }
    }
    fn confirmed_traffic(&mut self,now:tokio::time::Instant){
        if self.serial!=0&&self.pending.is_none(){
            self.due=(now+IDLE_PROBE).min(self.last_sent+MAX_PROBE_INTERVAL);
        }
    }
}

type PendingReceipt=([u8;8],oneshot::Sender<Option<Value>>);

struct Request {
    wire:Vec<u8>,
    reply:oneshot::Sender<Option<Value>>,
}

pub(crate) enum Input {
    Grant(Bytes),
    /// The service saw this mailbox's key head move.
    KeyHeadChanged(MailboxPins),
    /// The service kept the current grant. The request may be repeated.
    GrantRefused(u8),
    Data(Bytes),
    /// The mailbox and when its own signed grant ends.
    Attached(MailboxPins,tokio::time::Instant),
    Detached(MailboxPins),
    Leases(Vec<(MailboxPins,std::time::Instant)>),
}

enum ScopeRequest {
    Attach { token:String, pin:MailboxPins, deadline:tokio::time::Instant, reply:oneshot::Sender<bool> },
    Detach { slot:u8, reply:oneshot::Sender<bool> },
}

enum ScopePending {
    Attach { id:u32, pin:MailboxPins, deadline:tokio::time::Instant, reply:oneshot::Sender<bool> },
    Detach { slot:u8, reply:oneshot::Sender<bool> },
}

pub(crate) fn same_scope(left:&MailboxPins,right:&MailboxPins)->bool{
    left.workspace_id==right.workspace_id&&left.mailbox_id==right.mailbox_id&&
        left.receiver_id==right.receiver_id&&left.epoch==right.epoch&&
        left.membership_id==right.membership_id&&left.destination_digest==right.destination_digest&&left.binding_version==right.binding_version
}

/// How this socket may renew its signed grant in place.
#[derive(Clone,Copy)]
struct RotationTerms {
    challenge:[u8;32],
    /// A renewal receipt may also answer the connection probe.
    combined:bool,
    /// One request covers every mailbox. Otherwise only an unchanged single one.
    all_scopes:bool,
}

const ROTATE_ALL:u8=19;
const ROTATED_ALL:u8=20;
const ROTATION_REFUSED:u8=21;
const KEY_HEAD_CHANGED:u8=22;
const HELD_PRESENCE:u8=64;
const SOCKET_COMMANDS:u8=128;

fn scope_digest(pin:&MailboxPins)->Vec<u8>{
    sha256([pin.workspace_id.as_str(),&pin.mailbox_id,&pin.receiver_id,&pin.epoch.to_string(),
        &pin.membership_id,&pin.destination_digest,&pin.binding_version.to_string()].join("\n").as_bytes()).to_vec()
}

#[derive(Clone)]
pub(crate) struct CompactChannel {
    scopes:Arc<Mutex<Vec<Option<MailboxPins>>>>,
    changes:Option<mpsc::Sender<ScopeRequest>>,
    requests:mpsc::Sender<Request>,
    rotation:Option<(RotationTerms,mpsc::Sender<Rotation>)>,
    held:bool,
    commands:Option<crate::socket_commands::SocketCommands>,
    pulse_clock:Arc<Mutex<Option<VerifiedGrant>>>,
    missed_receipts:Arc<AtomicU8>,
    ended:Arc<OnceLock<&'static str>>,
    connection:KernelCancellationToken,
}

pub(crate) fn observation_tag(body:&Value)->[u8;16]{
    let p=&body["presence"];
    let stable=if p.is_null(){Value::Null}else{json!([p["mode"],p["host_ready"],p["host_execution"],
        p["key_state"],p["key_code"],p["key_id"],p["key_epoch"],p["ordered_ready"],p["destination_digest"]])};
    let digest=sha256(json!([body["ready"],body["execution_state"],stable]).to_string().as_bytes());
    digest[..16].try_into().unwrap()
}

enum Rotation {
    Request(Vec<u8>),
    Verified(tokio::time::Instant),
}

#[derive(Clone,Copy,Debug,PartialEq)]
pub(crate) struct VerifiedGrant {
    pub(crate) expires:u64,
    pub(crate) deadline:tokio::time::Instant,
    server:u64,
    sent:tokio::time::Instant,
}

impl VerifiedGrant {
    // Used only for compact pulses on this authenticated socket. Never seed
    // the HTTP authorization context or move a signed expiry forward.
    fn pulse_time(&self,now:tokio::time::Instant)->Option<u64>{
        if now>=self.deadline{return None;}
        let elapsed=u64::try_from(now.checked_duration_since(self.sent)?.as_millis()).ok()?;
        self.server.checked_add(elapsed).filter(|at|*at<self.expires)
    }
}

pub(crate) struct PendingGrant {
    binding: Vec<u8>,
    sent: tokio::time::Instant,
    all_scopes: bool,
}

impl PendingGrant {
    pub(crate) fn verify(self, reply:&[u8], service_key:&str, expires:u64,
        deadline:tokio::time::Instant) -> Option<VerifiedGrant> {
        let (kind,domain):(u8,&[u8])=if self.all_scopes {(ROTATED_ALL,b"peerwork.rotate.grant.v2\0")}
            else {(17,b"peerwork.rotate.grant.v1\0")};
        if reply.len()!=81 || reply[0]!=kind || tokio::time::Instant::now()>=deadline {return None;}
        let server=u64::from_be_bytes(reply[1..9].try_into().ok()?);
        let next=u64::from_be_bytes(reply[9..17].try_into().ok()?);
        let lifetime=next.checked_sub(server)?;
        // Only the single-mailbox request is limited to the last seconds. The
        // signature covers the previous expiry, so an old reply cannot match.
        if server>=expires || !self.all_scopes&&expires-server>8000 || !(240_000..=300_000).contains(&lifetime) {return None;}
        let signed=[domain, &self.binding, &reply[1..17]].concat();
        let key=peerwork_core::crypto::verifying_key(service_key).ok()?;
        key.verify_strict(&signed,&ed25519_dalek::Signature::from_slice(&reply[17..]).ok()?).ok()?;
        // Network delay must never extend the signed grant.
        let until=(self.sent+Duration::from_millis(lifetime))
            .min(deadline+Duration::from_millis(next.checked_sub(expires)?));
        Some(VerifiedGrant{expires:next,deadline:until,server,sent:self.sent})
    }
}

impl CompactChannel {
    /// Why the socket loop ended, once it has.
    pub(crate) fn exit_reason(&self)->Option<&'static str>{self.ended.get().copied()}
    /// How long before the grant ends to ask for the next one.
    pub(crate) fn rotation_lead(&self)->Option<Duration> {
        self.rotation.as_ref().map(|(terms,_)|Duration::from_secs(if terms.all_scopes{30}else{5}))
    }
    /// The service keeps unchanged observations current while this socket lives.
    pub(crate) fn held(&self)->bool{self.held}
    pub(crate) fn rotates_all_scopes(&self)->bool {
        self.rotation.as_ref().is_some_and(|(terms,_)|terms.all_scopes)
    }
    pub(crate) fn rotate(&self,token:&str,identity:&KernelIdentity,pins:&[MailboxPins],expires:u64)->Option<PendingGrant>{
        let (terms,tx)=self.rotation.as_ref()?;
        if pins.is_empty() || self.active_pins().len()!=pins.len() {return None;}
        let mut body=Vec::new();
        let mut scopes=Vec::new();
        if terms.all_scopes{
            body.push(u8::try_from(pins.len()).ok()?);
            for pin in pins{
                body.push(self.slot(pin)?);
                body.extend_from_slice(&pin.after_sequence.to_be_bytes());
                body.extend_from_slice(&pin.after_control_sequence?.to_be_bytes());
                scopes.extend(scope_digest(pin));
            }
        }else{
            let [pin]=pins else{return None;};
            if self.slot(pin)!=Some(0){return None;}
            body.extend_from_slice(&pin.after_sequence.to_be_bytes());
            body.extend_from_slice(&pin.after_control_sequence?.to_be_bytes());
        }
        let binding=[sha256(token.as_bytes()).as_slice(),&terms.challenge,&expires.to_be_bytes(),&body,&scopes].concat();
        let (kind,domain):(u8,&[u8])=if terms.all_scopes{(ROTATE_ALL,b"peerwork.rotate.request.v2\0")}
            else{(16,b"peerwork.rotate.request.v1\0")};
        let signature=identity.signing_key().sign(&[domain,&binding].concat());
        let wire=[&[kind][..],&body,&signature.to_bytes()].concat();
        let sent=tokio::time::Instant::now();
        tx.try_send(Rotation::Request(wire)).ok()?;
        Some(PendingGrant{binding,sent,all_scopes:terms.all_scopes})
    }
    pub(crate) fn seed_pulse_clock(&self, server_lower_ms: u64, expires_ms: u64, sent: tokio::time::Instant, deadline: tokio::time::Instant) {
        if server_lower_ms >= expires_ms { return; }
        if let Ok(mut clock) = self.pulse_clock.lock() {
            if clock.is_none() {
                *clock = Some(VerifiedGrant { expires: expires_ms, deadline, server: server_lower_ms, sent });
            }
        }
    }
    pub(crate) fn confirm_rotation(&self,grant:VerifiedGrant)->bool{
        if !self.rotation.as_ref().is_some_and(|(_,tx)|tx.try_send(Rotation::Verified(grant.deadline)).is_ok()){
            return false;
        }
        if let Ok(mut clock)=self.pulse_clock.lock(){
            // Cap time uncertainty to five seconds. Delayed receipts beyond
            // that leave the signed fallback available once the clock expires.
            *clock=(grant.sent.elapsed()<=Duration::from_secs(5)).then_some(grant);
        }
        true
    }
    pub(crate) fn pulse_time(&self)->Option<u64>{
        if self.connection.is_cancelled(){return None;}
        self.pulse_clock.lock().ok()?.as_ref()?.pulse_time(tokio::time::Instant::now())
    }

    pub(crate) fn slot(&self,pin:&MailboxPins)->Option<u8>{
        self.scopes.lock().ok()?.iter()
            .position(|scope|scope.as_ref().is_some_and(|scope|same_scope(scope,pin)))
            .and_then(|slot|u8::try_from(slot).ok())
    }

    pub(crate) fn scoped(&self)->bool{self.changes.is_some()}

    pub(crate) fn active_pins(&self)->Vec<MailboxPins>{
        self.scopes.lock().map(|scopes|scopes.iter().flatten().cloned().collect()).unwrap_or_default()
    }

    pub(crate) async fn attach(&self,token:String,pin:MailboxPins,deadline:tokio::time::Instant)->bool{
        let (reply,response)=oneshot::channel();
        self.change(ScopeRequest::Attach{token,pin,deadline,reply},response).await
    }

    pub(crate) async fn detach(&self,slot:u8)->bool{
        let (reply,response)=oneshot::channel();
        self.change(ScopeRequest::Detach{slot,reply},response).await
    }

    async fn change(&self,request:ScopeRequest,response:oneshot::Receiver<bool>)->bool{
        let Some(changes)=&self.changes else{return false;};
        if changes.try_send(request).is_err(){return false;}
        tokio::select!{
            _=self.connection.cancelled()=>false,
            result=tokio::time::timeout(Duration::from_secs(4),response)=>match result{
                Ok(Ok(accepted))=>accepted,
                _=>{
                    let _=self.ended.set("SCOPE_CHANGE_TIMEOUT");
                    self.connection.cancel();
                    false
                }
            },
        }
    }

    pub(crate) async fn renew(&self,slot:u8,issued:u64,body:&Value,tag:[u8;16],cancel:&KernelCancellationToken)->Option<Value>{
        let p=&body["presence"];
        let age=|field:&str|p[field].as_u64().unwrap_or(60000).min(60000) as u16;
        let mut wire=Vec::with_capacity(30);
        wire.extend_from_slice(&[RENEW,slot]);
        wire.extend_from_slice(&issued.to_be_bytes());
        wire.extend_from_slice(&age("host_age_ms").to_be_bytes());
        wire.extend_from_slice(&age("key_age_ms").to_be_bytes());
        wire.extend_from_slice(&tag);
        let (reply,rx)=oneshot::channel();
        self.requests.try_send(Request{wire,reply}).ok()?;
        match tokio::select! {
            _=cancel.cancelled()=>None,
            result=tokio::time::timeout(RECEIPT_TIMEOUT,rx)=>Some(result),
        } {
            Some(Ok(Ok(lease)))=>{
                self.missed_receipts.store(0,Ordering::Relaxed);
                lease
            }
            // A late receipt alone does not prove the socket is dead. Send one
            // signed observation and let the next renewal or probe decide.
            Some(Err(_)) if self.missed_receipts.fetch_add(1,Ordering::Relaxed)+1<MAX_MISSED_RECEIPTS=>None,
            Some(_)=>{
                // A closed driver or repeated missing receipts are a transport
                // failure. A received refusal instead requests a signed
                // observation on the healthy socket.
                let _=self.ended.set("RECEIPT_MISSED");
                self.connection.cancel();
                None
            }
            None=>None,
        }
    }
}

fn decode_lease(wire:&[u8],head:Option<&Value>)->Option<Value>{
    if !matches!(wire.len(),22|54|62)||wire[10]!=1{return None;}
    let now=u64::from_be_bytes(wire[11..19].try_into().ok()?);
    let ttl=u16::from_be_bytes(wire[19..21].try_into().ok()?);
    if ttl==0||ttl>15000||now>9_007_199_254_725_991{return None;}
    let mut value=json!({"mailbox":{"lease_until":now+u64::from(ttl),"server_time":now}});
    value["mailbox"]["key_head"]=match(wire[21],wire.len()){
        (0,22)=>Value::Null,
        (4,22)=>head?.clone(),
        (7,22)=>json!({"key_id":null,"epoch":null,"usable":false,"intent_digest":null}),
        (1,22)=>json!({"key_id":null,"epoch":null,"usable":false}),
        (mode @ (2|3),62)=>json!({"key_id":base64url(&wire[30..]),"epoch":u64::from_be_bytes(wire[22..30].try_into().ok()?),"usable":mode==3}),
        (mode @ (5|6),54)=>json!({"usable":mode==6,
            "intent_digest":wire[22..].iter().map(|byte| format!("{byte:02x}")).collect::<String>()}),
        _=>return None,
    };
    Some(value)
}

// A short frame retains the absolute issue time and both observation ages.
// At a 24-bit boundary or after a scope or tag change, refresh the full anchor.
fn encode_short_batch(batch: Vec<u8>, anchors: &mut HashMap<u8, [u8; 29]>, heads: &HashMap<u8, Value>) -> Vec<u8> {
    let mut short = None;
    for record in batch[2..].chunks_exact(29) {
        let slot = record[0];
        let prior = anchors.insert(slot, record.try_into().unwrap());
        if batch[1] == 1 && heads.contains_key(&slot) && prior.is_some_and(|old|
            old[1..6] == record[1..6] && old[6..9] < record[6..9] && old[13..] == record[13..]) {
            let mut wire = vec![SHORT_RENEWAL | slot];
            wire.extend_from_slice(&record[6..13]);
            short = Some(wire);
        }
    }
    short.unwrap_or(batch)
}

fn short_probe_ttl(data:&[u8],combined:bool)->Option<Duration>{
    if !combined || data.len()!=10 || data[0]!=SHORT_RECEIPT {return None;}
    let millis=u64::from(u16::from_be_bytes([data[8],data[9]]))*2;
    (60_000..=CONNECTION_LEASE_MS).contains(&millis).then(||Duration::from_millis(millis))
}

fn expand_short_receipt(data: &[u8], pending: &HashMap<u8, PendingReceipt>) -> Option<[u8; 22]> {
    if data.len() != 8 || data[0] & 0xf8 != SHORT_RECEIPT { return None; }
    let slot = data[0] & 7;
    let (issued, _) = pending.get(&slot)?;
    if issued[5..] != data[1..4] { return None; }
    let offset = i16::from_be_bytes([data[4], data[5]]);
    let now = u64::from_be_bytes(*issued).checked_add_signed(i64::from(offset))?;
    let mut wire = [0; 22];
    wire[0] = RECEIPT;
    wire[1] = slot;
    wire[2..10].copy_from_slice(issued);
    wire[10] = 1;
    wire[11..19].copy_from_slice(&now.to_be_bytes());
    wire[19..21].copy_from_slice(&data[6..8]);
    wire[21] = 4;
    Some(wire)
}

fn take_request(request:Request,pending:&mut HashMap<u8,PendingReceipt>)->Option<Vec<u8>>{
    let slot=request.wire[1];
    if request.reply.is_closed() || pending.get(&slot).is_some_and(|(_,prior)|!prior.is_closed()){
        return None;
    }
    let issued=request.wire[2..10].try_into().unwrap();
    pending.insert(slot,(issued,request.reply));
    Some(request.wire)
}

fn deliver_receipt(wire:&[u8],pending:&mut HashMap<u8,PendingReceipt>,heads:&mut HashMap<u8,Value>)->bool{
    let slot=wire[1];
    let lease=decode_lease(wire,heads.get(&slot));
    if wire.get(21)==Some(&4) && lease.is_none(){return false;}
    if let Some(hint)=lease.as_ref().map(|value|&value["mailbox"]["key_head"])
        .filter(|hint|hint["key_id"].is_string()||hint["intent_digest"].is_string()){
        heads.insert(slot,hint.clone());
    }else{
        heads.remove(&slot);
    }
    if pending.get(&slot).is_some_and(|(issued,_)|issued[..]==wire[2..10]){
        let (_,reply)=pending.remove(&slot).unwrap();
        let _=reply.send(lease);
    }
    true
}

fn deliver_receipt_batch(mut wire:&[u8],pending:&mut HashMap<u8,PendingReceipt>,heads:&mut HashMap<u8,Value>)->bool{
    let Some(count)=wire.get(1).copied().filter(|count|(1..=BATCH_LIMIT as u8).contains(count)) else{return false;};
    wire=&wire[2..];
    let mut records=Vec::with_capacity(count as usize);
    for _ in 0..count{
        let Some(mode)=wire.get(20) else{return false;};
        let size=match mode{5|6=>53,2|3=>61,0|1|4|7=>21,_=>return false};
        if wire.len()<size || records.iter().any(|record:&Vec<u8>|record[1]==wire[0]){return false;}
        let mut record=vec![RECEIPT];
        record.extend_from_slice(&wire[..size]);
        records.push(record);
        wire=&wire[size..];
    }
    wire.is_empty() && records.iter().all(|record|deliver_receipt(record,pending,heads))
}

async fn next_handshake_frame<S>(socket: &mut WebSocketStream<S>) -> Option<Bytes>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    loop{
        match socket.next().await?.ok()?{
            Message::Binary(frame)=>return Some(frame),
            Message::Ping(_)=>socket.flush().await.ok()?,
            Message::Pong(_)=>{},
            _=>return None,
        }
    }
}

fn read_scope_leases(wire:&[u8])->Option<Vec<(usize,u64)>>{
    let count=wire.get(1).copied()? as usize;
    if !(1..=BATCH_LIMIT).contains(&count)||wire.len()!=2+count*5{return None;}
    let mut slots=Vec::with_capacity(count);
    for row in wire[2..].chunks_exact(5){
        let slot=row[0] as usize;
        let ttl=u32::from_be_bytes(row[1..].try_into().ok()?) as u64;
        if slot>=BATCH_LIMIT||ttl==0||ttl>CONNECTION_LEASE_MS||slots.iter().any(|(seen,_)|*seen==slot){return None;}
        slots.push((slot,ttl));
    }
    Some(slots)
}

pub(crate) async fn connect(transport:&HttpTransport,token:&str,stream_id:&str,identity:&KernelIdentity,pins:Vec<MailboxPins>,
    cancel:KernelCancellationToken,deadline:tokio::time::Instant,batched:bool,scoped:bool,connection_lease:bool)->Result<(CompactChannel,mpsc::Receiver<Input>),&'static str>{
    let establish=async{
        let upgraded=transport.mailbox_socket(token,scoped,connection_lease,batched).await.map_err(|error|match error{
            crate::transport::TransportError::Timeout=>"COMPACT_UPGRADE_TIMEOUT",
            _=>"COMPACT_UPGRADE_FAILED",
        })?;
        let config=WebSocketConfig::default().max_message_size(Some(MAX_FRAME_BYTES+64))
            .max_frame_size(Some(MAX_FRAME_BYTES+64));
        let mut socket=WebSocketStream::from_raw_socket(upgraded,Role::Client,Some(config)).await;
        // The HTTP upgrade has its own header deadline. Give the signed
        // exchange its full budget after the WebSocket is established.
        let authenticate=async{
            let challenge=next_handshake_frame(&mut socket).await?;
            if challenge.len()!=33||challenge[0]!=CHALLENGE{return None;}
            let mut proof=b"peerwork.compact-receiving.v1\0".to_vec();
            proof.extend_from_slice(stream_id.as_bytes());
            proof.extend_from_slice(&challenge[1..]);
            let mut reply=vec![AUTHENTICATE];
            reply.extend_from_slice(&identity.signing_key().sign(&proof).to_bytes());
            socket.send(Message::Binary(reply.into())).await.ok()?;
            let accepted=next_handshake_frame(&mut socket).await?;
            let mut accepted=accepted.to_vec();
            let commands=scoped&&connection_lease&&batched&&accepted.len()>1&&accepted[1]&SOCKET_COMMANDS!=0;
            if commands{accepted[1]^=SOCKET_COMMANDS;}
            // Held presence adds its flag and how long an observation lasts.
            let (accepted,held)=match accepted.as_slice(){
                [ACCEPTED,mode,lasts @ ..] if mode&HELD_PRESENCE!=0&&lasts.len()==4&&scoped&&connection_lease&&batched=>{
                    let lasts=u32::from_be_bytes(lasts.try_into().ok()?) as u64;
                    if !(20_000..=CONNECTION_LEASE_MS).contains(&lasts){return None;}
                    (vec![ACCEPTED,mode^HELD_PRESENCE],true)
                },
                frame=>(frame.to_vec(),false),
            };
            let terms=match accepted.as_slice(){
                [ACCEPTED]=>Some((false,false,false,None)),
                [ACCEPTED,1] if scoped=>Some((true,false,false,None)),
                [ACCEPTED,3] if scoped&&connection_lease=>Some((true,true,false,None)),
                [ACCEPTED,7] if scoped&&connection_lease&&batched=>Some((true,true,true,None)),
                [ACCEPTED,mode @ (15|31)] if scoped&&connection_lease&&batched&&pins.len()==1=>
                    Some((true,true,true,Some(RotationTerms{challenge:challenge[1..].try_into().ok()?,combined:*mode==31,all_scopes:false}))),
                [ACCEPTED,mode @ (39|47|63)] if scoped&&connection_lease&&batched&&(*mode==39||pins.len()==1)=>
                    Some((true,true,true,Some(RotationTerms{challenge:challenge[1..].try_into().ok()?,combined:*mode==63,all_scopes:true}))),
                _=>None,
            };
            terms.map(|(scoped,lease,short,rotation)|(scoped,lease,short,rotation,held,commands))
        };
        let (scoped,connection_lease,short,rotation,held,commands)=tokio::time::timeout(Duration::from_secs(2),authenticate).await
            .map_err(|_|"COMPACT_AUTH_TIMEOUT")?.ok_or("COMPACT_AUTH_FAILED")?;
        Ok::<_, &'static str>((socket,scoped,connection_lease,short,rotation,held,commands))
    };
    let (socket,scoped,connection_lease,short,rotation,held,commands)=tokio::select! {
        _=cancel.cancelled()=>return Err("CANCELLED"),
        _=tokio::time::sleep_until(deadline)=>return Err("COMPACT_GRANT_EXPIRED"),
        result=establish=>result?,
    };
    let (mut channel,input)=drive(socket,pins,cancel,deadline,batched,scoped,connection_lease,short,rotation);
    channel.held=held;
    if let Some(sc)=channel.commands.take().filter(|_|commands){
        transport.use_socket_commands(sc);
    }
    Ok((channel,input))
}

fn drive<S>(
    mut socket:WebSocketStream<S>,pins:Vec<MailboxPins>,cancel:KernelCancellationToken,
    mut deadline:tokio::time::Instant,batched:bool,scoped:bool,connection_lease:bool,short:bool,rotation:Option<RotationTerms>,
)->(CompactChannel,mpsc::Receiver<Input>)
where S:tokio::io::AsyncRead+tokio::io::AsyncWrite+Unpin+'static,
{
    let (requests,mut rx)=mpsc::channel::<Request>(8);
    let (delivery,frames)=mpsc::channel(8);
    let combined=rotation.is_some_and(|terms|terms.combined);
    let (rotate,mut rotations)=mpsc::channel(1);
    let (changes,mut change_rx)=mpsc::channel(1);
    let (commands,mut command_rx)=mpsc::channel::<crate::socket_commands::Outgoing>(4);
    let socket_commands=crate::socket_commands::SocketCommands::new(commands);
    let channel_commands=socket_commands.clone();
    let scopes=Arc::new(Mutex::new(pins.into_iter().map(Some).collect::<Vec<_>>()));
    let channel_scopes=scopes.clone();
    let connection=cancel.clone();
    let ended=Arc::new(OnceLock::new());
    let exit=ended.clone();
    let pins_count=scopes.lock().unwrap().len();
    tokio::task::spawn_local(async move{
        let mut pending=HashMap::<u8,PendingReceipt>::new();
        let mut heads=HashMap::new();
        let mut anchors=HashMap::new();
        let mut scope_pending=None;
        let mut commands_open=true;
        let mut command_replies=HashMap::<u32,oneshot::Sender<Bytes>>::new();
        let mut scope_id=0u32;
        let mut keepalive=connection_lease.then(||Keepalive::new(tokio::time::Instant::now()));
        let reason=loop{
            let probe_due=keepalive.as_ref().map_or(deadline,|probe|probe.due);
            tokio::select!{
                _=cancel.cancelled()=>break "CANCELLED",
                _=tokio::time::sleep_until(deadline)=>break "GRANT_EXPIRED",
                _=tokio::time::sleep_until(probe_due),if connection_lease=>{
                    let Some(wire)=keepalive.as_mut().and_then(|probe|probe.probe(tokio::time::Instant::now())) else{break "PROBE_UNANSWERED";};
                    let sent=tokio::select!{
                        _=cancel.cancelled()=>break "CANCELLED",
                        result=tokio::time::timeout(PROBE_TIMEOUT,socket.send(Message::Binary(wire.to_vec().into())))=>result,
                    };
                    if !matches!(sent,Ok(Ok(()))){break "SEND_FAILED";}
                },
                request=rotations.recv(),if rotation.is_some()=>{
                    match request {
                        Some(Rotation::Request(wire))=>{
                            if !matches!(tokio::time::timeout_at(deadline,socket.send(Message::Binary(wire.into()))).await,Ok(Ok(()))){break "SEND_FAILED";}
                        }
                        Some(Rotation::Verified(until)) if tokio::time::Instant::now()<deadline=>deadline=until,
                        _=>break "ROTATION_CLOSED",
                    }
                },
                request=rx.recv()=>{
                    let Some(request)=request else{break "DRIVER_CLOSED";};
                    let Some(first)=take_request(request,&mut pending) else{continue;};
                    let wire=if batched{
                        let mut frame=vec![RENEW_BATCH,1];
                        frame.extend_from_slice(&first[1..]);
                        if pins_count>1 && rx.is_empty(){
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        while (frame[1] as usize)<BATCH_LIMIT{
                            let Ok(request)=rx.try_recv() else{break;};
                            if let Some(wire)=take_request(request,&mut pending){
                                frame[1]+=1;
                                frame.extend_from_slice(&wire[1..]);
                            }
                        }
                        if short {encode_short_batch(frame,&mut anchors,&heads)} else {frame}
                    }else{first};
                    let sent=tokio::select!{
                        _=cancel.cancelled()=>break "CANCELLED",
                        _=tokio::time::sleep_until(deadline)=>break "GRANT_EXPIRED",
                        result=socket.send(Message::Binary(wire.into()))=>result,
                    };
                    if sent.is_err(){break "SEND_FAILED";}
                },
                command=command_rx.recv(),if commands_open=>{
                    let Some(command)=command else{commands_open=false;continue;};
                    command_replies.retain(|_,reply|!reply.is_closed());
                    command_replies.insert(command.id,command.reply);
                    let sent=tokio::select!{
                        _=cancel.cancelled()=>break "CANCELLED",
                        _=tokio::time::sleep_until(deadline)=>break "GRANT_EXPIRED",
                        result=socket.send(Message::Binary(command.wire.into()))=>result,
                    };
                    if sent.is_err(){break "SEND_FAILED";}
                },
                request=change_rx.recv(),if scoped&&scope_pending.is_none()=>{
                    let Some(request)=request else{break "DRIVER_CLOSED";};
                    let (wire,operation)=match request{
                        ScopeRequest::Attach{token,pin,deadline,reply}=>{
                            scope_id=scope_id.wrapping_add(1);
                            let mut wire=vec![ATTACH];
                            wire.extend_from_slice(&scope_id.to_be_bytes());
                            wire.extend_from_slice(token.as_bytes());
                            (wire,ScopePending::Attach{id:scope_id,pin,deadline,reply})
                        },
                        ScopeRequest::Detach{slot,reply}=>(vec![DETACH,slot],ScopePending::Detach{slot,reply}),
                    };
                    scope_pending=Some(operation);
                    let sent=tokio::select!{
                        _=cancel.cancelled()=>break "CANCELLED",
                        _=tokio::time::sleep_until(deadline)=>break "GRANT_EXPIRED",
                        result=socket.send(Message::Binary(wire.into()))=>result,
                    };
                    if sent.is_err(){break "SEND_FAILED";}
                },
                message=socket.next()=>match message{
                    Some(Ok(Message::Binary(data))) if rotation.is_some_and(|terms|data.first()==Some(if terms.all_scopes{&ROTATED_ALL}else{&17}))=>{
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                        if delivery.try_send(Input::Grant(data)).is_err(){break "INPUT_QUEUE_FULL";}
                    },
                    Some(Ok(Message::Binary(data))) if rotation.is_some_and(|terms|terms.all_scopes)&&data.len()==2&&data[0]==ROTATION_REFUSED=>{
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                        if delivery.try_send(Input::GrantRefused(data[1])).is_err(){break "INPUT_QUEUE_FULL";}
                    },
                    Some(Ok(Message::Binary(data))) if data.len()>5&&matches!(data[0],crate::socket_commands::REPLY|crate::socket_commands::REFUSED)=>{
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                        // An abandoned request has no reader left.
                        if let Some(reply)=command_replies.remove(&u32::from_be_bytes(data[1..5].try_into().unwrap())){let _=reply.send(data);}
                    },
                    Some(Ok(Message::Binary(data))) if scoped&&data.first()==Some(&crate::socket_commands::PACKED_DELIVERY)=>{
                        let Some(frame)=crate::socket_commands::delivery(&data) else{break "DELIVERY_ENCODING";};
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                        if delivery.try_send(Input::Data(frame.into())).is_err(){break "INPUT_QUEUE_FULL";}
                    },
                    Some(Ok(Message::Binary(data))) if scoped&&data.len()==2&&data[0]==KEY_HEAD_CHANGED=>{
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                        let pin=channel_scopes.lock().ok().and_then(|scopes|scopes.get(data[1] as usize).cloned().flatten());
                        if let Some(pin)=pin{
                            if delivery.try_send(Input::KeyHeadChanged(pin)).is_err(){break "INPUT_QUEUE_FULL";}
                        }
                    },
                    Some(Ok(Message::Binary(data))) if scoped && data.first()==Some(&DEFLATED_DELIVERY)=>{
                        // Each packet contains one independent zlib stream. The restored
                        // signed envelope follows the same verification path as plain data.
                        let Ok(frame)=crate::transport::inflate_json(&data[1..],MAX_FRAME_BYTES+63,&cancel).await else{break "DELIVERY_ENCODING";};
                        if frame.is_empty(){break "INPUT_QUEUE_FULL";}
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                        if delivery.try_send(Input::Data(frame.into())).is_err(){break "INPUT_QUEUE_FULL";}
                    },
                    Some(Ok(Message::Binary(data))) if data.first()==Some(&DELIVERY)=>{
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                        if delivery.try_send(Input::Data(data.slice(1..))).is_err(){break "INPUT_QUEUE_FULL";}
                    },
                    Some(Ok(Message::Binary(data))) if connection_lease&&data.len()==5&&data[0]==PROBE_ACK=>{
                        socket_commands.note_inbound();
                        keepalive.as_mut().unwrap().acknowledge(u32::from_be_bytes(data[1..].try_into().unwrap()),tokio::time::Instant::now());
                    },
                    Some(Ok(Message::Binary(data))) if connection_lease&&data.first()==Some(&SCOPE_LEASES)=>{
                        let Some(leases)=read_scope_leases(&data) else{break "LEASE_FRAME_INVALID";};
                        socket_commands.note_inbound();
                        let now=tokio::time::Instant::now();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(now);}
                        let Ok(scopes)=channel_scopes.lock() else{break "DRIVER_CLOSED";};
                        let mut renewed=Vec::with_capacity(leases.len());
                        for (slot,ttl) in leases{
                            let Some(pin)=scopes.get(slot).and_then(Option::as_ref) else{continue;};
                            // Reserve propagation time; the service's fence is authoritative.
                            let elapsed_budget=LEASE_RESERVE.as_millis() as u64;
                            let budget=Duration::from_millis(ttl.saturating_sub(elapsed_budget));
                            if !budget.is_zero(){
                                let until=(now+budget).min(deadline);
                                renewed.push((pin.clone(),until.into_std()));
                            }
                        }
                        if !renewed.is_empty()&&delivery.try_send(Input::Leases(renewed)).is_err(){break "INPUT_QUEUE_FULL";}
                    },
                    Some(Ok(Message::Binary(data))) if !batched&&data.first()==Some(&RECEIPT)&&data.len()>=10=>{
                        if !deliver_receipt(&data,&mut pending,&mut heads){break "RECEIPT_INVALID";}
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                    },
                    Some(Ok(Message::Binary(data))) if short && data.first().is_some_and(|v|v & 0xf8 == SHORT_RECEIPT)=>{
                        let ttl=short_probe_ttl(&data,combined);
                        let body=if ttl.is_some(){&data[..8]}else{&data[..]};
                        let Some(receipt)=expand_short_receipt(body,&pending) else{break "RECEIPT_INVALID";};
                        if !deliver_receipt(&receipt,&mut pending,&mut heads){break "RECEIPT_INVALID";}
                        socket_commands.note_inbound();
                        let now=tokio::time::Instant::now();
                        if let (Some(ttl),Some(probe))=(ttl,keepalive.as_mut()){
                            let Ok(scopes)=channel_scopes.lock() else{break "DRIVER_CLOSED";};
                            if let [Some(pin)]=scopes.as_slice(){
                                // Match the normal probe's propagation reserve and expiry cap.
                                let until=(now+(ttl-LEASE_RESERVE)).min(deadline);
                                if delivery.try_send(Input::Leases(vec![(pin.clone(),until.into_std())])).is_err(){break "INPUT_QUEUE_FULL";}
                                if probe.pending.is_none(){
                                    probe.last_sent=probe.last_sent.max(now-LEASE_RESERVE);
                                }
                            }
                        }
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(now);}
                    },
                    Some(Ok(Message::Binary(data))) if batched&&data.first()==Some(&RECEIPT_BATCH)=>{
                        if !deliver_receipt_batch(&data,&mut pending,&mut heads){break "RECEIPT_INVALID";}
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                    },
                    Some(Ok(Message::Binary(data))) if scoped&&data.len()==6&&data[0]==ATTACHED=>{
                        let Some(ScopePending::Attach{id,pin,deadline:until,reply})=scope_pending.take() else{break "SCOPE_FRAME_INVALID";};
                        if data[1..5]!=id.to_be_bytes(){break "SCOPE_FRAME_INVALID";}
                        socket_commands.note_inbound();
                        if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                        if data[5]==255{let _=reply.send(false);continue;}
                        let slot=data[5] as usize;
                        if slot>=BATCH_LIMIT{break "SCOPE_FRAME_INVALID";}
                        {
                            let Ok(mut scopes)=channel_scopes.lock() else{break "DRIVER_CLOSED";};
                            if scopes.len()<=slot{scopes.resize_with(slot+1,||None);}
                            if scopes[slot].is_some(){break "SCOPE_FRAME_INVALID";}
                            scopes[slot]=Some(pin.clone());
                        }
                        if delivery.try_send(Input::Attached(pin,until)).is_err(){break "INPUT_QUEUE_FULL";}
                        let _=reply.send(true);
                    },
                    Some(Ok(Message::Binary(data))) if scoped&&data.len()==2&&data[0]==DETACHED=>{
                        let slot=data[1];
                        if slot as usize>=BATCH_LIMIT{break "SCOPE_FRAME_INVALID";}
                        socket_commands.note_inbound();
                        if let Some((_,reply))=pending.remove(&slot){let _=reply.send(None);}
                        heads.remove(&slot);
                        anchors.remove(&slot);
                        let pin=channel_scopes.lock().ok().and_then(|mut scopes|
                            scopes.get_mut(slot as usize).and_then(Option::take));
                        if let Some(pin)=pin{
                            if delivery.try_send(Input::Detached(pin)).is_err(){break "INPUT_QUEUE_FULL";}
                        }
                        if matches!(&scope_pending,Some(ScopePending::Detach{slot:expected,..}) if *expected==slot){
                            if let Some(ScopePending::Detach{reply,..})=scope_pending.take(){
                                if let Some(probe)=&mut keepalive{probe.confirmed_traffic(tokio::time::Instant::now());}
                                let _=reply.send(true);
                            }
                        }
                    },
                    Some(Ok(Message::Pong(_)|Message::Ping(_)))=>{},
                    _=>break "PEER_CLOSED",
                },
            }
        };
        // Record the ending before the input channel closes. An earlier cause wins.
        let _=ended.set(reason);
    });
    (CompactChannel{scopes,held:false,commands:Some(channel_commands),pulse_clock:Default::default(),missed_receipts:Default::default(),ended:exit,rotation:rotation.map(|terms|(terms,rotate)),changes:scoped.then_some(changes),requests,connection},frames)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_probe_requires_a_negotiated_single_scope_and_a_bounded_lease() {
        let mut wire=[0;10];
        wire[0]=SHORT_RECEIPT;
        wire[8..].copy_from_slice(&45000u16.to_be_bytes());
        assert_eq!(short_probe_ttl(&wire,true),Some(Duration::from_secs(90)));
        assert!(short_probe_ttl(&wire,false).is_none());
        assert!(short_probe_ttl(&wire[..8],true).is_none());
        wire[0]+=1;
        assert!(short_probe_ttl(&wire,true).is_none());
        wire[0]=SHORT_RECEIPT;
        for invalid in [29999u16,45001] {
            wire[8..].copy_from_slice(&invalid.to_be_bytes());
            assert!(short_probe_ttl(&wire,true).is_none());
        }
    }

    #[test]
    fn signed_rotation_binds_the_connection_and_cannot_revive_an_expired_stream() {
        let key=ed25519_dalek::SigningKey::from_bytes(&[1;32]);
        let public=base64url(key.verifying_key().as_bytes());
        let sent=tokio::time::Instant::now();
        let deadline=sent+Duration::from_secs(5);
        let request=||PendingGrant{binding:vec![23;88],sent,all_scopes:false};
        let grant=|server:u64,lifetime:u64|{
            let times=[server.to_be_bytes(),(server+lifetime).to_be_bytes()].concat();
            let message=[b"peerwork.rotate.grant.v1\0".as_slice(),&request().binding,&times].concat();
            [&[17u8][..],&times,&key.sign(&message).to_bytes()].concat()
        };
        let valid=grant(10000,240000);
        let verified=request().verify(&valid,&public,15000,deadline).unwrap();
        assert_eq!(verified.expires,250000);
        assert_eq!(verified.deadline,sent+Duration::from_secs(240));
        assert_eq!(verified.pulse_time(sent+Duration::from_secs(110)),Some(120000));
        assert_eq!(verified.pulse_time(verified.deadline),None);
        assert_eq!(verified.pulse_time(sent-Duration::from_millis(1)),None);
        assert!(request().verify(&valid,&public,15000,sent).is_none());
        assert!(request().verify(&grant(15000,240000),&public,15000,deadline).is_none());
        assert!(request().verify(&grant(10000,300001),&public,15000,deadline).is_none());
        let mut other=request();
        other.binding[32]^=1;
        assert!(other.verify(&valid,&public,15000,deadline).is_none());
        assert!(request().verify(&valid[..80],&public,15000,deadline).is_none());
    }

    #[test]
    fn renewal_for_every_mailbox_is_early_but_still_bound_to_its_own_request() {
        let key=ed25519_dalek::SigningKey::from_bytes(&[1;32]);
        let public=base64url(key.verifying_key().as_bytes());
        let sent=tokio::time::Instant::now();
        let deadline=sent+Duration::from_secs(30);
        let request=|all_scopes|PendingGrant{binding:vec![23;140],sent,all_scopes};
        let grant=|kind:u8,domain:&[u8]|{
            let times=[10000u64.to_be_bytes(),260000u64.to_be_bytes()].concat();
            let message=[domain,&request(true).binding,&times].concat();
            [&[kind][..],&times,&key.sign(&message).to_bytes()].concat()
        };
        let valid=grant(ROTATED_ALL,b"peerwork.rotate.grant.v2\0");
        let verified=request(true).verify(&valid,&public,40000,deadline).unwrap();
        assert_eq!((verified.expires,verified.deadline),(260000,sent+Duration::from_secs(250)));
        // Neither form accepts a reply made for the other.
        assert!(request(false).verify(&valid,&public,40000,deadline).is_none());
        assert!(request(true).verify(&grant(17,b"peerwork.rotate.grant.v1\0"),&public,40000,deadline).is_none());
        assert!(request(true).verify(&grant(ROTATED_ALL,b"peerwork.rotate.grant.v1\0"),&public,40000,deadline).is_none());
        // The single-mailbox form still refuses a grant this far from expiry.
        assert!(request(false).verify(&grant(17,b"peerwork.rotate.grant.v1\0"),&public,40000,deadline).is_none());
    }

    #[test]
    fn short_renewals_use_only_confirmed_scopes_and_matching_anchors() {
        let mut anchors = HashMap::new();
        let mut heads = HashMap::new();
        let mut full = vec![RENEW_BATCH, 1, 3];
        full.extend_from_slice(&0x123456000100u64.to_be_bytes());
        full.extend_from_slice(&[0xea, 0x60, 0x1a, 0x5e]);
        full.extend_from_slice(&[99;16]);
        assert_eq!(encode_short_batch(full.clone(), &mut anchors, &heads), full);
        heads.insert(3, json!({"usable":true,"intent_digest":"proof"}));
        let issued = 0x123456001b5eu64.to_be_bytes();
        full[3..11].copy_from_slice(&issued);
        assert_eq!(encode_short_batch(full.clone(), &mut anchors, &heads),
            vec![0x83,0,0x1b,0x5e,0xea,0x60,0x1a,0x5e]);
        full[10]+=1;
        full[15]^=1;
        assert_eq!(encode_short_batch(full.clone(), &mut anchors, &heads), full);
        full[3..11].copy_from_slice(&0x123457001b60u64.to_be_bytes());
        assert_eq!(encode_short_batch(full.clone(), &mut anchors, &heads), full);
        let mut pending = HashMap::new();
        let mut ack = [0x93,0,0x1b,0x5e,0xff,0xce,0x3a,0x98];
        assert!(expand_short_receipt(&ack, &pending).is_none());
        let (tx, mut rx) = oneshot::channel();
        pending.insert(3,(issued,tx));
        let receipt = expand_short_receipt(&ack, &pending).unwrap();
        ack[3]+=1;
        assert!(expand_short_receipt(&ack, &pending).is_none());
        assert!(deliver_receipt(&receipt, &mut pending, &mut heads));
        let value = rx.try_recv().unwrap().unwrap();
        assert_eq!(value["mailbox"]["server_time"],u64::from_be_bytes(issued)-50);
        assert_eq!(value["mailbox"]["key_head"]["intent_digest"],"proof");
        assert!(expand_short_receipt(&ack, &pending).is_none());
    }

    #[test]
    fn idle_probe_retries_once_and_expires_thirty_seconds_after_sending(){
        let now=tokio::time::Instant::now();
        let seconds=Duration::from_secs;
        let mut probe=Keepalive::new(now);
        assert_eq!(probe.probe(now).unwrap(),[PROBE,0,0,0,1]);
        probe.acknowledge(2,now+seconds(1));
        assert_eq!(probe.due,now+seconds(15));
        probe.acknowledge(1,now);
        assert_eq!(probe.due,now+seconds(50));
        assert!(probe.probe(now+seconds(50)).is_some());
        assert_eq!(probe.due,now+seconds(65));
        assert!(probe.probe(now+seconds(65)).is_some());
        assert_eq!(probe.due,now+seconds(80));
        assert!(probe.probe(now+seconds(80)).is_none());
    }

    #[test]
    fn confirmed_traffic_defers_idle_probe_only_within_the_lease_budget(){
        let now=tokio::time::Instant::now();
        let seconds=Duration::from_secs;
        let mut probe=Keepalive::new(now);
        probe.probe(now).unwrap();
        probe.acknowledge(1,now);
        probe.confirmed_traffic(now+seconds(5));
        assert_eq!(probe.due,now+seconds(55));
        probe.confirmed_traffic(now+seconds(20));
        assert_eq!(probe.due,now+seconds(60));
        probe.probe(now+seconds(60)).unwrap();
        probe.confirmed_traffic(now+seconds(61));
        assert_eq!(probe.due,now+seconds(75));
        let local_expiry=Duration::from_millis(CONNECTION_LEASE_MS)-LEASE_RESERVE;
        assert!(MAX_PROBE_INTERVAL+PROBE_TIMEOUT<local_expiry);
    }

    #[test]
    fn batched_receipts_reconstruct_only_an_authenticated_scope_head() {
        let mut pending = HashMap::new();
        let mut heads = HashMap::new();
        let mut full = [0; 54];
        full[0] = RECEIPT;
        full[1] = 1;
        full[10] = 1;
        full[20] = 15;
        full[21] = 6;
        let mut first = vec![RECEIPT_BATCH, 1];
        first.extend_from_slice(&full[1..]);
        assert!(deliver_receipt_batch(&first, &mut pending, &mut heads));
        assert!(heads[&1].get("epoch").is_none());
        assert_eq!(heads[&1]["usable"], true);
        assert_eq!(heads[&1]["intent_digest"], "0".repeat(64));

        let mut short = full[..22].to_vec();
        short[21] = 4;
        let mut next = vec![RECEIPT_BATCH, 1];
        next.extend_from_slice(&short[1..]);
        assert!(deliver_receipt_batch(&next, &mut pending, &mut heads));
        assert_eq!(heads[&1]["intent_digest"], "0".repeat(64));
        next[2] = 2;
        assert!(!deliver_receipt_batch(&next, &mut pending, &mut heads));
        assert!(!heads.contains_key(&2));
        next[2] = 1;
        next.push(0);
        assert!(!deliver_receipt_batch(&next, &mut pending, &mut heads));
    }

    fn test_pin(marker:&str)->MailboxPins{
        MailboxPins{workspace_id:marker.into(),mailbox_id:marker.into(),membership_id:marker.into(),
            receiver_id:marker.into(),epoch:1,destination_digest:marker.into(),binding_version:1,
            after_sequence:4,after_control_sequence:Some(2)}
    }

    #[tokio::test]
    async fn detached_scope_does_not_interrupt_other_scope_or_reconnect_socket(){
        tokio::task::LocalSet::new().run_until(async{
            let (client,server)=tokio::io::duplex(4096);
            let client=WebSocketStream::from_raw_socket(client,Role::Client,None).await;
            let mut server=WebSocketStream::from_raw_socket(server,Role::Server,None).await;
            let retained=test_pin("retained");
            let moved=test_pin("moved");
            let cancel=KernelCancellationToken::new();
            let deadline=tokio::time::Instant::now()+Duration::from_secs(4);
            let (channel,mut input)=drive(client,vec![retained.clone()],cancel.clone(),deadline,true,true,false,false,None);
            let peer=async{
                let Message::Binary(attach)=server.next().await.unwrap().unwrap() else{panic!("attach frame");};
                assert_eq!(attach[0],ATTACH);
                let mut accepted=vec![ATTACHED];
                accepted.extend_from_slice(&attach[1..5]);
                accepted.push(1);
                server.send(Message::Binary(accepted.into())).await.unwrap();
                server.send(Message::Binary(Bytes::from_static(&[DELIVERY,3]))).await.unwrap();
                let mut packet=vec![DEFLATED_DELIVERY];
                packet.extend(miniz_oxide::deflate::compress_to_vec_zlib(b"event: delivery\ndata: {}\n\n",1));
                server.send(Message::Binary(packet.into())).await.unwrap();
                let Message::Binary(renew)=server.next().await.unwrap().unwrap() else{panic!("renewal frame");};
                assert_eq!(&renew[..3],&[RENEW_BATCH,1,1]);
                // A scope revocation may arrive while its renewal is pending.
                server.send(Message::Binary(Bytes::from_static(&[DETACHED,1]))).await.unwrap();
                let Message::Binary(renew)=server.next().await.unwrap().unwrap() else{panic!("surviving renewal");};
                assert_eq!(&renew[..3],&[RENEW_BATCH,1,0]);
                let mut receipt=vec![0;23];
                receipt[0]=RECEIPT_BATCH;receipt[1]=1;
                receipt[3..11].copy_from_slice(&renew[3..11]);
                receipt[11]=1;
                receipt[21]=15;
                receipt[22]=7;
                server.send(Message::Binary(receipt.into())).await.unwrap();
            };
            let client=async{
                assert!(channel.attach("signed-grant".into(),moved.clone(),tokio::time::Instant::now()+Duration::from_secs(240)).await);
                assert!(matches!(input.recv().await,Some(Input::Attached(pin,_)) if same_scope(&pin,&moved)));
                assert!(matches!(input.recv().await,Some(Input::Data(bytes)) if bytes.as_ref()==[3]));
                assert!(matches!(input.recv().await,Some(Input::Data(bytes)) if bytes.as_ref()==b"event: delivery\ndata: {}\n\n"));
                assert!(channel.renew(1,10,&json!({}),[0;16],&cancel).await.is_none());
                assert!(matches!(input.recv().await,Some(Input::Detached(pin)) if same_scope(&pin,&moved)));
                assert!(!cancel.is_cancelled());
                assert_eq!(channel.slot(&retained),Some(0));
                assert!(channel.renew(0,11,&json!({}),[0;16],&cancel).await.is_some());
            };
            tokio::time::timeout(Duration::from_secs(3),async{tokio::join!(peer,client);}).await.unwrap();
        }).await;
    }

    #[tokio::test]
    async fn socket_exits_record_distinct_reasons() {
        tokio::task::LocalSet::new().run_until(async {
            for (frame, expected) in [
                (Some(Message::Binary(Bytes::from_static(&[RECEIPT_BATCH,0]))), "RECEIPT_INVALID"),
                (Some(Message::Binary(Bytes::from_static(&[ATTACHED,0,0,0,1,1]))), "SCOPE_FRAME_INVALID"),
                (Some(Message::Text("x".into())), "PEER_CLOSED"),
                (None, "PEER_CLOSED"),
            ] {
                let (client, server) = tokio::io::duplex(1024);
                let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
                let mut server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                let (channel, mut input) = drive(client, vec![test_pin("one")], KernelCancellationToken::new(),
                    deadline, true, true, false, false, None);
                if let Some(frame) = frame { server.send(frame).await.unwrap(); } else { drop(server); }
                assert!(input.recv().await.is_none());
                assert_eq!(channel.exit_reason(), Some(expected));
            }
            let (client, _server) = tokio::io::duplex(1024);
            let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(20);
            let (channel, mut input) = drive(client, vec![test_pin("one")], KernelCancellationToken::new(),
                deadline, true, true, false, false, None);
            assert!(input.recv().await.is_none());
            assert_eq!(channel.exit_reason(), Some("GRANT_EXPIRED"));
        }).await;
    }

    #[tokio::test]
    async fn compact_handshake_accepts_interleaved_control_frames() {
        let (client, server) = tokio::io::duplex(1024);
        let mut client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let server = async {
            let mut server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
            server.send(Message::Ping(Bytes::from_static(b"ping"))).await.unwrap();
            server.send(Message::Pong(Bytes::new())).await.unwrap();
            server.send(Message::Binary(Bytes::from_static(&[CHALLENGE]))).await.unwrap();
            let result = server.next().await.unwrap().unwrap();
            assert_eq!(result, Message::Pong(Bytes::from_static(b"ping")));
        };
        let client = async {
            assert_eq!(next_handshake_frame(&mut client).await, Some(Bytes::from_static(&[CHALLENGE])));
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(server, client);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn compact_refusal_keeps_the_socket_and_missing_receipt_closes_it() {
        let (requests, mut rx) = mpsc::channel::<Request>(1);
        let connection = KernelCancellationToken::new();
        let cancel = KernelCancellationToken::new();
        let channel = CompactChannel { pulse_clock:Default::default(),missed_receipts:Default::default(),ended:Default::default(),rotation:None,held:false,commands:None, scopes: Arc::new(Mutex::new(Vec::new())), changes:None, requests, connection: connection.clone() };
        let body = json!({});
        let (answer, ()) = tokio::join!(
            channel.renew(0, 1, &body, [0; 16], &cancel),
            async { rx.recv().await.unwrap().reply.send(None).unwrap(); }
        );
        assert!(answer.is_none());
        assert!(!connection.is_cancelled());

        let (answer, ()) = tokio::join!(
            channel.renew(0, 2, &body, [0; 16], &cancel),
            async { drop(rx.recv().await.unwrap()); }
        );
        assert!(answer.is_none());
        assert!(connection.is_cancelled());
    }

    #[tokio::test]
    async fn one_late_receipt_keeps_the_socket_and_a_second_consecutive_one_closes_it() {
        let (requests, mut rx) = mpsc::channel::<Request>(4);
        let connection = KernelCancellationToken::new();
        let cancel = KernelCancellationToken::new();
        let channel = CompactChannel { pulse_clock:Default::default(),missed_receipts:Default::default(),ended:Default::default(),rotation:None,held:false,commands:None, scopes: Arc::new(Mutex::new(Vec::new())), changes:None, requests, connection: connection.clone() };
        let body = json!({});
        let mut held = Vec::new();
        assert!(channel.renew(0, 1, &body, [0; 16], &cancel).await.is_none());
        held.push(rx.recv().await.unwrap());
        assert!(!connection.is_cancelled());
        // An answered renewal clears the earlier miss.
        let _ = tokio::join!(channel.renew(0, 2, &body, [0; 16], &cancel),
            async { rx.recv().await.unwrap().reply.send(None).unwrap(); });
        assert!(channel.renew(0, 3, &body, [0; 16], &cancel).await.is_none());
        held.push(rx.recv().await.unwrap());
        assert!(!connection.is_cancelled());
        assert_eq!(channel.exit_reason(), None);
        assert!(channel.renew(0, 4, &body, [0; 16], &cancel).await.is_none());
        assert!(connection.is_cancelled());
        assert_eq!(channel.exit_reason(), Some("RECEIPT_MISSED"));
    }

    #[tokio::test]
    async fn inbound_binary_server_frame_heals_suspect_socket_commands_without_resetting_state() {
        tokio::task::LocalSet::new().run_until(async {
            let (client, server) = tokio::io::duplex(4096);
            let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
            let mut server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
            let cancel = KernelCancellationToken::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let (mut channel, mut input) = drive(client, vec![test_pin("one")], cancel.clone(), deadline, true, true, true, false, None);
            let sc = channel.commands.take().unwrap();
            let cmd = serde_json::json!({"action_id":"structure.mailbox.ack","workspace_id":"W"}).to_string();
            let body = serde_json::json!({"jws":format!("e30.{}.{}",base64url(cmd.as_bytes()),base64url(&[5;64]))}).to_string().into_bytes();
            let stop = tokio_util::sync::CancellationToken::new();

            let peer = async {
                // Consume initial PROBE frame from connection_lease keepalive, then first REQUEST (id=1), without replying yet.
                let first_msg = server.next().await.unwrap().unwrap();
                let req1 = match first_msg {
                    Message::Binary(frame) if frame[0] == PROBE => {
                        let Message::Binary(req) = server.next().await.unwrap().unwrap() else { panic!("req1"); };
                        req
                    }
                    Message::Binary(req) => req,
                    other => panic!("unexpected {other:?}"),
                };
                assert_eq!(req1[0], crate::socket_commands::REQUEST);
                assert_eq!(&req1[1..5], &1u32.to_be_bytes());
                tokio::time::sleep(Duration::from_millis(100)).await;
                // Ping must not clear suspect; an authenticated binary frame (DELIVERY) clears suspect.
                server.send(Message::Ping(Bytes::from_static(b"p"))).await.unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
                server.send(Message::Binary(Bytes::from_static(&[DELIVERY, 9]))).await.unwrap();
                // Expect next REQUEST to preserve monotonic id=2 on the same socket.
                let req2 = loop {
                    match server.next().await.unwrap().unwrap() {
                        Message::Binary(frame) if frame[0] == crate::socket_commands::REQUEST => break frame,
                        _ => continue,
                    }
                };
                assert_eq!(&req2[1..5], &2u32.to_be_bytes());
                let mut refused = vec![crate::socket_commands::REFUSED];
                refused.extend_from_slice(&2u32.to_be_bytes());
                refused.push(2);
                server.send(Message::Binary(refused.into())).await.unwrap();
            };
            let caller = async {
                assert!(matches!(sc.exchange(&[], &body, Duration::from_millis(40), &stop).await, crate::socket_commands::Exchange::TimedOut));
                assert!(sc.is_suspect());
                assert!(matches!(sc.exchange(&[], &body, Duration::from_millis(40), &stop).await, crate::socket_commands::Exchange::NotRun));
                assert!(matches!(input.recv().await, Some(Input::Data(bytes)) if bytes.as_ref() == [9]));
                assert!(!sc.is_suspect());
                assert!(matches!(sc.exchange(&[], &body, Duration::from_secs(1), &stop).await, crate::socket_commands::Exchange::NotRun));
            };
            tokio::time::timeout(Duration::from_secs(3), async { tokio::join!(peer, caller); }).await.unwrap();
        }).await;
    }
}
