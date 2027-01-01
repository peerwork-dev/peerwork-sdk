//! One-call intent transport. No business evaluator, history reader or implicit
//! CAS rebase lives here. All retries retain the same logical operation.

use super::*;
use peerwork_core::{
    canonical::Path as CanonicalPath,
    prepared_command::SignedPreparedCommand,
    crypto::{base64url, sha256},
    structure_context::verify_structure_context,
    structure_execution::{is_structure_action, is_structure_mutation, PROFILE},
    wire_json::canonical_wire_value,
};
use rand_core::{OsRng, RngCore};
use std::time::{Duration, Instant};

const SHARED_WRITES_FEATURE: &str = "space-shared-writes-v2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructureIntentOutcome {
    Accepted(KernelAcceptedResult),
    /// Immutable admission remains separately saved. `result` is a fresh,
    /// independently signed observation; its command ID is not rewritten to
    /// impersonate the original mutation's receipt.
    Completed { command_id: String, result: KernelAcceptedResult },
    Pending {
        command_id: String,
        code: &'static str,
        phase: &'static str,
        retryable: bool,
        recovery: &'static str,
    },
}

fn string(value: &str) -> WireValue { WireValue::String(value.encode_utf16().collect()) }
fn prefers_instance_routing(request: &WireValue) -> bool {
    request.get("action").and_then(WireValue::as_string).as_deref()==Some("structure.instance.resolve")
        && request.get("body").and_then(|body|body.get("view")).and_then(WireValue::as_string).as_deref()==Some("ROUTING")
}
fn verified_read_key(signed: &SignedPreparedCommand, receipt_key: &str, minimal: bool) -> Option<([u8; 32], bool)> {
    if !peerwork_core::structure_execution::is_record_page_read(signed.proof().action_id())
        && !peerwork_core::structure_execution::is_conditional_result_read(signed.proof().action_id()) {
        return None;
    }
    let mut command = parse_wire_json_bounded(signed.proof().command_canonical_json().as_bytes(),40,180_000).ok()?;
    let continuation = matches!(command.get("body").and_then(|body| body.get("cursor")), Some(WireValue::String(_)));
    let WireValue::Object(fields) = &mut command else { return None; };
    fields.retain(|(key, _)| !["command_id", "issued_at", "expires_at"].iter()
        .any(|name| key.iter().copied().eq(name.encode_utf16())));
    let key = canonical_wire_value(&command, CanonicalPath::STRUCTURED).ok()?;
    Some((sha256(format!("{receipt_key}:{minimal}:{key}").as_bytes()), continuation))
}
fn set(value: &mut WireValue, key: &str, field: WireValue) {
    let WireValue::Object(fields) = value else { unreachable!("constructed object"); };
    let name: Vec<u16> = key.encode_utf16().collect();
    if let Some((_, old)) = fields.iter_mut().find(|(k, _)| *k == name) { *old = field; }
    else { fields.push((name, field)); }
}
/// Called once on each newly constructed pulse immediately before signing.
/// Signed retry packets stay immutable. The elapsed interval includes session
/// discovery, trusted-time acquisition and local preparation, not just HTTP IO.
fn age_observed_pulse(command:&mut WireValue,elapsed:Duration)->Result<(),KernelClientError>{
    if command.get("action_id").and_then(WireValue::as_string).as_deref()!=Some("structure.mailbox.pulse") {
        return Err(KernelClientError::InvalidCommand);
    }
    let mut body=command.get("body").cloned().ok_or(KernelClientError::InvalidCommand)?;
    let Some(mut presence)=body.get("presence").cloned() else{return Ok(());};
    if !matches!(presence,WireValue::Object(_)){return Err(KernelClientError::InvalidCommand);}
    for field in ["host_age_ms","key_age_ms"] {
        let age=presence.get(field).and_then(WireValue::as_number)
            .filter(|v|v.is_finite() && v.fract()==0.0 && (0.0..=60000.0).contains(v))
            .ok_or(KernelClientError::InvalidCommand)?;
        let age=(age as u64).saturating_add(elapsed.as_millis().min(60000) as u64).min(60000);
        set(&mut presence,field,WireValue::Number(age as f64));
    }
    set(&mut body,"presence",presence);set(command,"body",body);Ok(())
}

fn pending(command_id: &str, code: &'static str, phase: &'static str, retryable: bool) -> StructureIntentOutcome {
    StructureIntentOutcome::Pending { command_id: command_id.into(), code, phase, retryable, recovery: "RESUME_SAME_INTENT" }
}

pub(crate) fn keyed_command_id(origin: &str, actor: &str, workspace: WireValue, key: &[u16]) -> Result<String, KernelClientError> {
    if key.is_empty() || key.len() > 128 { return Err(KernelClientError::InvalidCommand); }
    let scope = WireValue::Array(vec![string("peerwork.structure-intent.v1"), string(origin), string(actor), workspace, WireValue::String(key.to_vec())]);
    Ok(base64url(&sha256(canonical_wire_value(&scope, CanonicalPath::COMMAND).map_err(|_| KernelClientError::InvalidCommand)?.as_bytes())))
}

/// Both operands come from core-authenticated canonical commands. Comparing all
/// fields except the two authorization timestamps also covers selected reads;
/// it does not make reads eligible for mutation deduplication or renewal.
fn same_request(a: &VerifiedPreparedCommand, b: &VerifiedPreparedCommand) -> Result<bool, KernelClientError> {
    let mut a = parse_wire_json_bounded(a.command_canonical_json().as_bytes(), 40, 180_000).map_err(|_| KernelClientError::InvalidCommand)?;
    let mut b = parse_wire_json_bounded(b.command_canonical_json().as_bytes(), 40, 180_000).map_err(|_| KernelClientError::InvalidCommand)?;
    for command in [&mut a, &mut b] {
        set(command, "issued_at", WireValue::Number(1.0));
        set(command, "expires_at", WireValue::Number(600_001.0));
    }
    Ok(a == b)
}

impl KernelClient {
    /// A restricted commit acknowledgment closes submission uncertainty. Once
    /// access is restored, fetch the original signed outcome with an indexed
    /// read, without ever posting the mutation again.
    pub(crate) async fn complete_known_structure_outcome(&mut self,identity:&KernelIdentity,authority:&str,outcome:&mut StructureIntentOutcome,cancel:&CancellationToken){
        let StructureIntentOutcome::Accepted(result)=outcome else{return;};if result.outcome_state()!="COMMITTED"{return;}
        let command_id=result.command_id.clone();
        if let Ok(full)=Box::pin(self.read_saved_structure_result(identity,authority,&command_id,cancel)).await{*result=full;}
    }
    /// One indexed observation of the original operation, with full nested
    /// signature validation. No mutation replay or history replay is needed.
    pub(crate) async fn read_saved_structure_result(
        &mut self,
        identity: &KernelIdentity,
        authority: &str,
        command_id: &str,
        cancel: &CancellationToken,
    ) -> Result<KernelAcceptedResult, KernelClientError> {
        self.lookup_saved_structure_result(identity, authority, command_id, cancel)
            .await?
            .ok_or(KernelClientError::InvalidResult)
    }

    async fn lookup_saved_structure_result(
        &mut self,
        identity: &KernelIdentity,
        authority: &str,
        command_id: &str,
        cancel: &CancellationToken,
    ) -> Result<Option<KernelAcceptedResult>, KernelClientError> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let saved = self.journal
                .verified_pending(command_id, identity.key_id(), self.discovery.audience_utf16())?
                .ok_or(KernelClientError::IntentNotFound)?;
            let digest = saved.proof.structure_business_intent().ok_or(KernelClientError::InvalidCommand)?;
            let query = serde_json::json!({
                "action": "structure.operation.get",
                "workspace_id": saved.proof.workspace_id(),
                "body": {"command_id": command_id, "business_intent_digest": digest}
            });
            let observed = Box::pin(self.execute_structure_intent(
                identity, authority, query.to_string().as_bytes(), cancel,
            )).await?;
            let StructureIntentOutcome::Accepted(observed) = observed else {
                return Err(KernelClientError::InvalidResult);
            };
            let body = observed.structure_result_json.as_deref().ok_or(KernelClientError::InvalidResult)?;
            let value = parse_wire_json_bounded(body.as_bytes(), 32, 1024 * 1024)
                .map_err(|_| KernelClientError::InvalidResult)?;
            if value.get("status").and_then(WireValue::as_string).as_deref() == Some("NOT_FOUND")
                && value.get("response").is_none()
            {
                return Ok(None);
            }
            let original = value.get("response").ok_or(KernelClientError::InvalidResult)?;
            let wire = canonical_wire_value(original, CanonicalPath::STRUCTURED)
                .map_err(|_| KernelClientError::InvalidResult)?;
            let proof = self.journal.record_verified_response(
                &saved, wire.as_bytes(), self.discovery.receipt_public_key(),
            )?;
            KernelAcceptedResult::from_verified(proof, &saved.proof, None).map(Some)
        }).await.map_err(|_| KernelClientError::Transport(TransportError::Timeout))?
    }

    /// Follow an admitted backend job from a fresh local journal. This observes
    /// current authorized progress; it never imports or resubmits its author's
    /// mutation, and does not require the old device's pending state.
    pub async fn follow_structure_operation(&mut self,identity:&KernelIdentity,authority:&str,selection_wire:&[u8],cancel:&CancellationToken)
        ->Result<StructureIntentOutcome,KernelClientError>{
        let selection=parse_wire_json_bounded(selection_wire,12,8192).map_err(|_|KernelClientError::InvalidCommand)?;
        let deletion=selection.get("action").and_then(WireValue::as_string).as_deref()==Some("structure.workspace.deletion.get");
        let phase=if deletion{"DELETION"}else{"MAINTENANCE"};
        if !matches!(selection.get("action").and_then(WireValue::as_string).as_deref(),Some("structure.maintenance.get"|"structure.workspace.deletion.get"))
            ||selection.get("command_id").is_some()||selection.get("idempotency_key").is_some(){return Err(KernelClientError::InvalidCommand);}
        let (mut observed_id,mut template,_)=self.structure_command(identity,authority,selection_wire)?;
        let result=tokio::time::timeout(Duration::from_secs(30),async {
            let initial=self.execute_structure_intent(identity,authority,selection_wire,cancel).await?;
            match initial{
                StructureIntentOutcome::Accepted(result)=>{
                    if result.outcome_state()=="REJECTED"{return Ok(StructureIntentOutcome::Pending{command_id:observed_id.clone(),code:"OBSERVATION_REFUSED",phase:"OBSERVATION",retryable:false,recovery:"OBSERVE_SAME_OPERATION"});}
                    let data=parse_wire_json_bounded(result.structure_result_json.as_ref().ok_or(KernelClientError::InvalidResult)?.as_bytes(),32,1024*1024).map_err(|_|KernelClientError::InvalidResult)?;
                    let job=data.get(if deletion{"deletion"}else{"maintenance"}).ok_or(KernelClientError::InvalidResult)?;
                    observed_id=job.get("command_id").and_then(WireValue::as_string).ok_or(KernelClientError::InvalidResult)?;
                    if deletion&&job.get("status").and_then(WireValue::as_string).as_deref()==Some("VERIFICATION_BLOCKED"){
                        return Ok(StructureIntentOutcome::Pending{command_id:observed_id.clone(),code:"VERIFICATION_FAILED",phase,retryable:false,recovery:"INSPECT_SELECTED_OPERATION"});
                    }
                    if job.get("status").and_then(WireValue::as_string).as_deref()!=Some("ORDERED"){
                        return Ok(StructureIntentOutcome::Completed{command_id:observed_id.clone(),result});
                    }
                    set(&mut template,"command_id",string(&observed_id));
                    if deletion{self.wait_workspace_deletion(identity,&template,&data,cancel).await}else{self.wait_structure_maintenance(identity,&template,&data,cancel).await}
                },
                other=>Ok(other),
            }
        }).await;
        let outcome=match result{
            Ok(Ok(outcome))=>outcome,
            Err(_)=>pending(&observed_id,"IN_PROGRESS",phase,true),
            Ok(Err(error))=>{
                let (code,retryable)=match error{
                    KernelClientError::Transport(TransportError::Cancelled)=>("CANCELLED",true),
                    KernelClientError::Transport(TransportError::Network|TransportError::Timeout|TransportError::SubmittedUncertain)=>("OUTCOME_UNKNOWN",true),
                    KernelClientError::ServerResource(code)=>(code,false),
                    KernelClientError::ServerRejected(429)=>("RATE_LIMITED",true),
                    KernelClientError::ServerRejected(401|403)=>("UNVERIFIED_AUTHORIZATION_RESPONSE",true),
                    KernelClientError::ServerRejected(500..=599)=>("SERVICE_UNAVAILABLE",true),
                    KernelClientError::Store(JournalError::InvalidReceipt|JournalError::ReceiptMismatch)|KernelClientError::InvalidResult=>("VERIFICATION_FAILED",false),
                    other=>return Err(other),
                };pending(&observed_id,code,phase,retryable)
            },
        };
        Ok(match outcome{
            StructureIntentOutcome::Pending{command_id,code,phase,retryable,..}=>StructureIntentOutcome::Pending{command_id,code,phase,retryable,recovery:if code=="VERIFICATION_FAILED"&&!retryable{"INSPECT_SELECTED_OPERATION"}else{"OBSERVE_SAME_OPERATION"}},
            other=>other,
        })
    }
    /// Resume a selected saved operation by ID; callers do not reconstruct its
    /// metadata, ciphertext or business request. Authorization is renewed only
    /// under the same verified business intent and pinned service.
    pub async fn resume_structure_intent(
        &mut self,
        identity: &KernelIdentity,
        authority: &str,
        command_id: &str,
        cancel: &CancellationToken,
    ) -> Result<StructureIntentOutcome, KernelClientError> {
        self.resume_structure_intent_scoped(identity, authority, command_id, None, cancel).await
    }

    pub(super) async fn resume_saved_structure_intent(
        &mut self, identity: &KernelIdentity, authority: &str, command_id: &str,
        workspace: Option<&str>, cancel: &CancellationToken,
    ) -> Result<StructureIntentOutcome, KernelClientError> {
        let saved=self.journal.verified_pending(command_id,identity.key_id(),self.discovery.audience_utf16())?
            .ok_or(KernelClientError::IntentNotFound)?;
        if workspace.is_some_and(|expected| saved.proof.workspace_id() != Some(expected)) {
            return Err(KernelClientError::InvalidCommand);
        }
        if !is_structure_action(saved.proof.action_id()) {return Err(KernelClientError::InvalidCommand);}
        let command=parse_wire_json_bounded(saved.proof.command_canonical_json().as_bytes(),40,180_000).map_err(|_|KernelClientError::InvalidCommand)?;
        let mut intent=WireValue::Object(Vec::new());
        for field in ["body","workspace_id","instance_id","protocol_digest","expected_workspace_revision","expected_instance_revision","exact_input_refs"] {
            set(&mut intent,field,command.get(field).cloned().ok_or(KernelClientError::InvalidCommand)?);
        }
        if let Some(generation)=command.get("expected_membership_id"){set(&mut intent,"expected_membership_id",generation.clone());}
        set(&mut intent,"action",string(saved.proof.action_id()));set(&mut intent,"command_id",string(command_id));
        let wire=canonical_wire_value(&intent,peerwork_core::prepared_command::command_canonical_path(&intent)).map_err(|_|KernelClientError::InvalidCommand)?;
        Box::pin(self.execute_structure_intent_prepared(identity,authority,wire.as_bytes(),cancel)).await
    }

    /// Execute a bounded business request with SDK-owned signing metadata,
    /// nonce-bound service time, durable intent and at most two POST attempts.
    /// A pending result always names the original saved operation. The caller
    /// can repeat its idempotency key/request or resume the returned command ID.
    pub(crate) async fn execute_structure_intent_prepared(
        &mut self,
        identity: &KernelIdentity,
        authority: &str,
        intent_wire: &[u8],
        cancel: &CancellationToken,
    ) -> Result<StructureIntentOutcome, KernelClientError> {
        self.execute_structure_intent_observed(identity,authority,intent_wire,cancel,None).await
    }
    pub(crate) async fn execute_observed_pulse(
        &mut self, identity:&KernelIdentity, authority:&str, intent_wire:&[u8],
        cancel:&CancellationToken, observed_wire_at:Instant,
    )->Result<StructureIntentOutcome,KernelClientError>{
        let (_,command,durable)=self.structure_command(identity,authority,intent_wire)?;
        if durable || command.get("action_id").and_then(WireValue::as_string).as_deref()!=Some("structure.mailbox.pulse") {
            return Err(KernelClientError::InvalidCommand);
        }
        let selected=self.prepare_execution_intent(identity,authority,intent_wire,cancel).await?;
        self.execute_structure_intent_observed(identity,authority,&selected,cancel,Some(observed_wire_at)).await
    }
    async fn execute_structure_intent_observed(
        &mut self, identity:&KernelIdentity, authority:&str, intent_wire:&[u8],
        cancel:&CancellationToken, observed_wire_at:Option<Instant>,
    )->Result<StructureIntentOutcome,KernelClientError>{
        let started=Instant::now();
        let preparing=self.transport.phase(crate::transport::ClientPhase::BodyPrepare);
        let (command_id, mut command, durable) = self.structure_command(identity, authority, intent_wire)?;
        let request=parse_wire_json_bounded(intent_wire,38,peerwork_core::structure_content::MAX_BODY_REQUEST_BYTES).map_err(|_|KernelClientError::InvalidCommand)?;
        let mut message_keys=None;
        if (request.get("plaintext_contents").is_some()||request.get("plaintext_message").is_some()) && self.journal.verified_pending(&command_id,identity.key_id(),self.discovery.audience_utf16())?.is_none(){
            let workspace=required_text(&command,"workspace_id")?;
            let pinned_message=if self.content_key_store_path().is_file(){
                let _key_phase=self.transport.phase(crate::transport::ClientPhase::BodyKeySelection);
                let keys=crate::kernel_intents::StructureContentKeys::open(&self.content_key_store_path(),self.content_config())?;
                let pinned=keys.has_pinned_selected(identity.key_id(),&workspace)?;
                // Retain this validated connection, not a cached key/head.
                // It owns no transaction across any prerequisite network work;
                // sealing still selects the then-current key from SQLite.
                if request.get("plaintext_message").is_some(){message_keys=Some(keys);}
                pinned
            }else{false};
            if !pinned_message{Box::pin(self.ensure_structure_content_ready(identity,authority,&workspace,cancel)).await?;}
            // A new encrypted packet must be frozen with verified time, not
            // the constructor's offline validation placeholders. Otherwise
            // every fresh message immediately archives/renews its own packet.
            let context=self.fresh_structure_context(cancel).await?;
            set(&mut command,"issued_at",WireValue::Number(context.server_time_ms() as f64));
            set(&mut command,"expires_at",WireValue::Number(context.expires_at_ms() as f64));
        }
        let prepared = if request.get("plaintext_message").is_some(){self.prepare_plaintext_message(identity,&request,&mut command,message_keys,cancel)?}
            else{self.prepare_plaintext_contents(identity,intent_wire,&mut command,cancel)?};
        let mut persisted=prepared.is_some();
        let prefer_minimal=observed_wire_at.is_some()||prefers_instance_routing(&request);
        drop(preparing);
        let mut phase="SUBMISSION";
        let result = tokio::time::timeout(Duration::from_secs(30),async {
            let outcome=self.drive_structure_intent(identity,command.clone(),durable,&mut persisted,prepared,cancel,observed_wire_at,prefer_minimal).await?;
            match outcome {
                StructureIntentOutcome::Accepted(result) if command.get("action_id").and_then(WireValue::as_string).as_deref()==Some("structure.workspace.delete")=>{
                    let initial=parse_wire_json_bounded(result.structure_result_json.as_ref().ok_or(KernelClientError::InvalidResult)?.as_bytes(),32,1024*1024).map_err(|_|KernelClientError::InvalidResult)?;
                    if initial.get("status").and_then(WireValue::as_string).as_deref()!=Some("ORDERED"){return Ok(StructureIntentOutcome::Accepted(result));}
                    phase="DELETION";self.wait_workspace_deletion(identity,&command,&initial,cancel).await
                },
                StructureIntentOutcome::Accepted(result) if command.get("action_id").and_then(WireValue::as_string).as_deref()==Some("structure.maintenance.rebuild")=>{
                    let initial=parse_wire_json_bounded(result.structure_result_json.as_ref().ok_or(KernelClientError::InvalidResult)?.as_bytes(),32,1024*1024).map_err(|_|KernelClientError::InvalidResult)?;
                    if initial.get("status").and_then(WireValue::as_string).as_deref()!=Some("ORDERED"){return Ok(StructureIntentOutcome::Accepted(result));}
                    phase="MAINTENANCE";self.wait_structure_maintenance(identity,&command,&initial,cancel).await
                },
                other=>Ok(other),
            }
        }).await;
        let mut outcome=match result {
            Ok(Err(error)) if persisted => {
                let (code,retryable)=match error {
                    KernelClientError::Transport(TransportError::Cancelled)=>("CANCELLED",true),
                    KernelClientError::Transport(TransportError::Network|TransportError::Timeout|TransportError::SubmittedUncertain)=>("OUTCOME_UNKNOWN",true),
                    KernelClientError::Store(JournalError::IntentConflict)=>("COMMAND_CONFLICT",false),
                    KernelClientError::Store(JournalError::InvalidReceipt|JournalError::ReceiptMismatch)|KernelClientError::InvalidResult=>("VERIFICATION_FAILED",false),
                    KernelClientError::UnsupportedStructureProfile=>("CAPABILITY_UNAVAILABLE",false),
                    KernelClientError::ServerResource(code)=>(code,false),
                    KernelClientError::ServerRejected(429)=>("RATE_LIMITED",true),
                    KernelClientError::ServerRejected(401|403)=>("UNVERIFIED_AUTHORIZATION_RESPONSE",true),
                    KernelClientError::ServerRejected(500..=599)=>("SERVICE_UNAVAILABLE",true),
                    _=>("RECOVERY_FAILED",false),
                };
                Ok(pending(&command_id,code,if phase!="SUBMISSION"{phase}else{"RECOVERY"},retryable))
            }
            Ok(result) => result,
            Err(_) if persisted => Ok(pending(&command_id, if phase!="SUBMISSION"{"IN_PROGRESS"}else{"OUTCOME_UNKNOWN"}, phase, true)),
            Err(_) => Err(TransportError::Timeout.into()),
        }?;
        // A lost POST reply is often resolved by one indexed observation in
        // the same SDK call. NOT_FOUND is not proof of non-commit: preserve the
        // exact pending packet if observation cannot establish a signed result.
        if persisted&&!cancel.is_cancelled()&&started.elapsed()<Duration::from_secs(25)
            &&matches!(&outcome,StructureIntentOutcome::Pending{retryable:true,code,..} if matches!(*code,"OUTCOME_UNKNOWN"|"SERVICE_UNAVAILABLE"|"UNVERIFIED_AUTHORIZATION_RESPONSE"))
            && !matches!(command.get("action_id").and_then(WireValue::as_string).as_deref(),Some("structure.maintenance.rebuild"|"structure.workspace.delete")){
            if let Ok(result)=Box::pin(self.read_saved_structure_result(identity,authority,&command_id,cancel)).await{outcome=StructureIntentOutcome::Accepted(result);}
        }
        Ok(match outcome{
            StructureIntentOutcome::Accepted(mut result)=>{
                let action=command.get("action_id").and_then(WireValue::as_string).ok_or(KernelClientError::InvalidCommand)?;
                if matches!(action.as_str(),"structure.message.send"|"structure.conversation.post"|"structure.action") {
                    let value=result.structure_result_json.as_deref().and_then(|v|serde_json::from_str::<serde_json::Value>(v).ok());
                    if value.as_ref().is_some_and(|v|v["status"]=="REJECTED_NO_EFFECT"&&v["error"]["code"]=="CONTENT_KEY_STALE"){
                        let stale=command.get("body").and_then(|v|v.get("content")).and_then(|v|v.get("body")).and_then(|v|v.get("key_id")).and_then(WireValue::as_string)
                            .or_else(||command.get("body").and_then(|v|v.get("contents")).and_then(|v|match v{WireValue::Array(items)=>items.first(),_=>None}).and_then(|v|v.get("body")).and_then(|v|v.get("key_id")).and_then(WireValue::as_string));
                        if let Some(stale)=stale{
                            let invalidated=(||->Result<(),KernelClientError>{
                                let mut keys=crate::kernel_intents::StructureContentKeys::open(&self.content_key_store_path(),self.content_config())?;
                                Ok(keys.invalidate_selected(identity.key_id(),&required_text(&command,"workspace_id")?,&stale)?)
                            })();
                            if invalidated.is_err(){result.local_warnings.push("CONTENT_KEY_CACHE_INVALIDATION_FAILED_SYNC_CURRENT_KEY".into());}
                        }
                    }
                }
                self.open_selected_structure_bodies(&mut result,&action,identity.key_id())?;
                StructureIntentOutcome::Accepted(result)
            },other=>other,
        })
    }

    async fn wait_workspace_deletion(&self,identity:&KernelIdentity,original:&WireValue,initial:&WireValue,cancel:&CancellationToken)
        ->Result<StructureIntentOutcome,KernelClientError>{
        let command_id=required_text(original,"command_id")?;
        let initial=initial.get("deletion").ok_or(KernelClientError::InvalidResult)?;
        let context=self.fresh_structure_context(cancel).await?;
        for _ in 0..60 {
            let mut bytes=[0u8;32];OsRng.try_fill_bytes(&mut bytes).map_err(|_|KernelClientError::InvalidCommand)?;
            let mut command=original.clone();set(&mut command,"command_id",string(&base64url(&bytes)));
            set(&mut command,"action_id",string("structure.workspace.deletion.get"));
            set(&mut command,"body",WireValue::Object(vec![("profile".encode_utf16().collect(),string(PROFILE)),("command_id".encode_utf16().collect(),string(&command_id))]));
            set(&mut command,"expected_workspace_revision",WireValue::Null);set(&mut command,"expected_instance_revision",WireValue::Null);set(&mut command,"exact_input_refs",WireValue::Array(Vec::new()));
            set(&mut command,"issued_at",WireValue::Number(context.server_time_ms() as f64));set(&mut command,"expires_at",WireValue::Number(context.expires_at_ms() as f64));
            let signed=prepare_signed_command_wire(&command,identity.signing_key(),&self.discovery,None).map_err(|_|KernelClientError::InvalidCommand)?;
            let result=self.submit_structure_read(&signed,cancel,false).await?;
            if result.outcome_state()=="REJECTED"{return Ok(StructureIntentOutcome::Pending{command_id,code:"OBSERVATION_REFUSED",phase:"DELETION",retryable:false,recovery:"OBSERVE_SAME_OPERATION"});}
            let data=parse_wire_json_bounded(result.structure_result_json.as_ref().ok_or(KernelClientError::InvalidResult)?.as_bytes(),32,1024*1024).map_err(|_|KernelClientError::InvalidResult)?;
            let job=data.get("deletion").ok_or(KernelClientError::InvalidResult)?;
            for field in ["workspace_id","owner_id","command_id","intent_digest","base_revision","created_at","job_id","kind"]{
                if job.get(field)!=initial.get(field){return Err(KernelClientError::InvalidResult);}
            }
            match job.get("status").and_then(WireValue::as_string).as_deref(){
                Some("APPLIED")=>return Ok(StructureIntentOutcome::Completed{command_id,result}),
                Some("VERIFICATION_BLOCKED")=>return Ok(StructureIntentOutcome::Pending{command_id,code:"VERIFICATION_FAILED",phase:"DELETION",retryable:false,recovery:"INSPECT_SELECTED_OPERATION"}),
                Some("ORDERED")=>{},_=>return Err(KernelClientError::InvalidResult),
            }
            tokio::select!{_=cancel.cancelled()=>return Err(TransportError::Cancelled.into()),_=tokio::time::sleep(Duration::from_millis(250))=>{}}
        }
        Ok(pending(&command_id,"IN_PROGRESS","DELETION",true))
    }

    async fn wait_structure_maintenance(&self,identity:&KernelIdentity,original:&WireValue,initial:&WireValue,cancel:&CancellationToken)
        ->Result<StructureIntentOutcome,KernelClientError>{
        let command_id=original.get("command_id").and_then(WireValue::as_string).ok_or(KernelClientError::InvalidResult)?;
        let initial=initial.get("maintenance").ok_or(KernelClientError::InvalidResult)?;
        let job_id=initial.get("job_id").and_then(WireValue::as_string).ok_or(KernelClientError::InvalidResult)?;
        // One fresh, nonce-bound authorization window covers this bounded wait.
        // Polls are selected reads, never new business authorizations or writes.
        let context=self.fresh_structure_context(cancel).await?;
        for _ in 0..60 {
            let mut bytes=[0u8;32];OsRng.try_fill_bytes(&mut bytes).map_err(|_|KernelClientError::InvalidCommand)?;
            let mut command=original.clone();set(&mut command,"command_id",string(&base64url(&bytes)));
            set(&mut command,"action_id",string("structure.maintenance.get"));
            set(&mut command,"body",WireValue::Object(vec![("profile".encode_utf16().collect(),string(PROFILE)),("job_id".encode_utf16().collect(),string(&job_id))]));
            if let Some(selected)=original.get("body").and_then(|b|b.get("execution_context_id")){let mut body=command.get("body").cloned().ok_or(KernelClientError::InvalidResult)?;set(&mut body,"execution_context_id",selected.clone());set(&mut command,"body",body);}
            for field in ["expected_workspace_revision","expected_instance_revision"]{set(&mut command,field,WireValue::Null);}
            set(&mut command,"exact_input_refs",WireValue::Array(Vec::new()));
            set(&mut command,"issued_at",WireValue::Number(context.server_time_ms() as f64));
            set(&mut command,"expires_at",WireValue::Number(context.expires_at_ms() as f64));
            let signed=prepare_signed_command_wire(&command,identity.signing_key(),&self.discovery,None).map_err(|_|KernelClientError::InvalidCommand)?;
            let result=match self.submit_structure_read(&signed,cancel,false).await {
                Err(KernelClientError::Transport(TransportError::Network|TransportError::Timeout|TransportError::SubmittedUncertain)|KernelClientError::ServerRejected(500..=599))=>self.submit_structure_read(&signed,cancel,false).await?,
                result=>result?,
            };
            let data=parse_wire_json_bounded(result.structure_result_json.as_ref().ok_or(KernelClientError::InvalidResult)?.as_bytes(),32,1024*1024).map_err(|_|KernelClientError::InvalidResult)?;
            if result.outcome_state()=="REJECTED"{return Ok(StructureIntentOutcome::Pending{command_id:command_id.clone(),code:"OBSERVATION_REFUSED",phase:"OBSERVATION",retryable:false,recovery:"OBSERVE_SAME_OPERATION"});}
            let job=data.get("maintenance").ok_or(KernelClientError::InvalidResult)?;
            for field in ["workspace_id","instance_id","job_id","kind","actor_id","membership_id","command_id","intent_digest","protocol_digest","base_revision","base_event_revision","source_generation","target_generation","deadline_at","created_at"] {
                if job.get(field)!=initial.get(field){return Err(KernelClientError::InvalidResult);}
            }
            if job.get("status").and_then(WireValue::as_string).as_deref()!=Some("ORDERED"){
                return Ok(StructureIntentOutcome::Completed{command_id,result});
            }
            tokio::select!{_=cancel.cancelled()=>return Err(TransportError::Cancelled.into()),_=tokio::time::sleep(Duration::from_millis(500))=>{}}
        }
        Ok(pending(&command_id,"IN_PROGRESS","MAINTENANCE",true))
    }

    pub(crate) async fn refresh_authorization_context(&self,cancel:&CancellationToken)->Result<(),KernelClientError>{
        let _refresh = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled.into()),
            guard = self.transport.context_refresh.lock() => guard,
        };
        self.transport.invalidate_context(self.discovery.receipt_public_key());
        self.load_authorization_context(cancel).await
    }

    async fn load_authorization_context(&self,cancel:&CancellationToken)->Result<(),KernelClientError>{
        let mut nonce=[0u8;32];OsRng.try_fill_bytes(&mut nonce).map_err(|_|KernelClientError::InvalidCommand)?;
        let nonce=base64url(&nonce);let started=Instant::now();let response=self.transport.structure_context(&nonce,cancel).await?;
        if response.status==404{return Err(KernelClientError::UnsupportedStructureProfile);}
        if !(200..300).contains(&response.status){return Err(classify_http_rejection(response.status,&response.wire));}
        if started.elapsed()>Duration::from_secs(30){return Err(TransportError::Timeout.into());}
        let context=verify_structure_context(&response.wire,&nonce,self.discovery.audience_utf16(),self.discovery.receipt_public_key()).map_err(|_|JournalError::InvalidReceipt)?;
        self.transport.remember_context(self.discovery.receipt_public_key(),&context,started);Ok(())
    }

    pub(crate) async fn fresh_structure_context(&self,cancel:&CancellationToken)->Result<crate::transport::AuthorizationWindow,KernelClientError>{
        if cancel.is_cancelled(){return Err(TransportError::Cancelled.into());}
        let pin = self.discovery.receipt_public_key();
        if let Some(context) = self.transport.cached_context(pin) { return Ok(context); }
        let _refresh = tokio::select! {
            _ = cancel.cancelled() => return Err(TransportError::Cancelled.into()),
            guard = self.transport.context_refresh.lock() => guard,
        };
        if let Some(context) = self.transport.cached_context(pin) { return Ok(context); }
        self.load_authorization_context(cancel).await?;
        self.transport.cached_context(pin).ok_or_else(||TransportError::Timeout.into())
    }

    pub(super) fn structure_command(&self, identity: &KernelIdentity, authority: &str, intent_wire: &[u8])
        -> Result<(String, WireValue, bool), KernelClientError> {
        let invalid = || KernelClientError::InvalidCommand;
        let request = parse_wire_json_bounded(intent_wire, 38, peerwork_core::structure_content::MAX_BODY_REQUEST_BYTES).map_err(|_| invalid())?;
        let WireValue::Object(fields) = &request else { return Err(invalid()); };
        let allowed = ["action", "body", "command_id", "idempotency_key", "workspace_id", "instance_id", "protocol_digest", "plaintext_contents", "plaintext_message",
            "expected_workspace_revision", "expected_instance_revision", "exact_input_refs", "expected_membership_id", "record_id", "default_execution"];
        if fields.iter().any(|(key, _)| !allowed.iter().any(|name| key.iter().copied().eq(name.encode_utf16()))) { return Err(invalid()); }
        let action = request.get("action").and_then(WireValue::as_string).ok_or_else(invalid)?;
        if !is_structure_action(&action) { return Err(invalid()); }
        if action.starts_with("structure.conversation.")&&!self.discovery.protocol_features().contains(&peerwork_core::communication::CONVERSATION_FEATURE.encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        let retained_conversation = action.starts_with("structure.conversation.retention.")
            || action == "structure.conversation.post" && request.get("body").and_then(|body|body.get("retention")).is_some();
        if retained_conversation && !self.discovery.protocol_features().contains(
            &peerwork_core::communication::CONVERSATION_RETENTION_FEATURE.encode_utf16().collect::<Vec<_>>(),
        ) {
            return Err(KernelClientError::UnsupportedStructureProfile);
        }
        if action == "structure.records.read" {
            if let Some(entity) = request.get("body").and_then(|body| body.get("entity_id")) {
                if entity.as_string().is_none_or(|id| !crate::workspace_urls::token(&id)) {
                    return Err(invalid());
                }
                if !self.discovery.protocol_features().contains(&"entity-current-record-v1".encode_utf16().collect::<Vec<_>>()) {
                    return Err(KernelClientError::UnsupportedStructureProfile);
                }
            }
        }
        let targeted_conversations = self.discovery.protocol_features().contains(
            &"space-conversation-targeted-v1".encode_utf16().collect::<Vec<_>>(),
        );
        if action == "structure.conversation.post" && !self.discovery.protocol_features().contains(
            &SHARED_WRITES_FEATURE.encode_utf16().collect::<Vec<_>>(),
        ) {
            return Err(KernelClientError::UnsupportedStructureProfile);
        }
        if action == "structure.stats.read"
            && !self.discovery.protocol_features().contains(
                &"protocol-action-stats-v1".encode_utf16().collect::<Vec<_>>(),
            )
        {
            return Err(KernelClientError::UnsupportedStructureProfile);
        }
        if action=="structure.protocol.upgrade"||action=="structure.instance.records.read"||request.get("body").and_then(|b|b.get("execution_context_id")).is_some() {
            if !self.discovery.protocol_features().contains(&peerwork_core::structure_execution::PROTOCOL_UPGRADE_FEATURE.encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
            if request.get("body").and_then(|b|b.get("execution_context_id")).is_some_and(|v|v.as_string().is_none_or(|s|!crate::workspace_urls::token(&s))){return Err(invalid());}
        }
        if action=="structure.member.availability.set"&&!self.discovery.protocol_features().contains(&"member-availability-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        let member_projection=action=="structure.member.name.set"||action=="structure.members.read"&&request.get("body").is_some_and(|b|["view","actor_id","actor_ids","membership_id","name"].iter().any(|k|b.get(k).is_some_and(|v|!matches!(v,WireValue::Null))));
        if member_projection&&!self.discovery.protocol_features().contains(&"workspace-members-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}

        if peerwork_core::structure_execution::is_communication_action(&action)&&!self.discovery.protocol_features().contains(&peerwork_core::communication::FEATURE.encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if action.starts_with("structure.delivery.")&&!self.discovery.protocol_features().contains(&"agent-delivery-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if action=="structure.protocol.bind"&&!self.discovery.protocol_features().contains(&"owner-protocol-bundle-binding-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if (action.starts_with("structure.protocol.")||action=="structure.adopt"&&(request.get("body").and_then(|b|b.get("bundle")).is_some()||request.get("body").and_then(|b|b.get("package_digest")).is_some()))&&!self.discovery.protocol_features().contains(&"protocol-role-bundles-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if matches!(action.as_str(),"structure.workspace.delete"|"structure.workspace.deletion.get"|"structure.workspace.deletions.read")&&!self.discovery.protocol_features().contains(&"durable-workspace-deletion-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if action=="structure.record.withdraw"&&!self.discovery.protocol_features().contains(&"selected-record-withdrawal-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if action.starts_with("structure.content-key.history.")&&!self.discovery.protocol_features().contains(&"owner-retained-key-delivery-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if action=="structure.publication.prepare.get"&&!self.discovery.protocol_features().contains(&"selected-publication-snapshot-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if action.starts_with("structure.publication.")&&!self.discovery.protocol_features().contains(&"owner-selected-publication-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
        if matches!(action.as_str(),"structure.content-key.set"|"structure.content-key.get"|"structure.content-key.deliver"|"structure.content-key.delivery.get")||request.get("plaintext_contents").is_some()||request.get("plaintext_message").is_some(){self.require_content_key_epochs()?;}
        if matches!(action.as_str(),"structure.content-key.deliver"|"structure.content-key.delivery.get"){self.require_current_key_delivery()?;}
        if let Some(times)=request.get("body").and_then(|b|b.get("document_times")){
            if action!="structure.action"{return Err(invalid());}
            if !self.discovery.protocol_features().contains(&"signed-document-time-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
            peerwork_core::document_time::at(Some(times),0).map_err(|_|KernelClientError::InvalidDocumentTime)?;
        }
        if let Some(time)=request.get("body").and_then(|b|b.get("source")).and_then(|s|s.get("document_time")){
            if !self.discovery.protocol_features().contains(&"signed-document-time-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
            if action!="structure.publication.entry.set"||time.object_len()!=Some(2){return Err(invalid());}
            peerwork_core::document_time::normalized(time).map_err(|_|KernelClientError::InvalidDocumentTime)?;
        }
        let mut already_signed_public=false;
        let body=request.get("body").ok_or_else(invalid)?;
        if matches!(action.as_str(),"structure.publication.policy.set"|"structure.publication.policy.get"|"structure.publication.entry.withdraw")||body.get("publication").is_some(){
            if !self.discovery.protocol_features().contains(&"member-public-actions-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
            if let Some(publication)=body.get("publication"){
                if action!="structure.action"||request.get("plaintext_contents").is_some()||body.get("contents").is_some_and(|v|!matches!(v,WireValue::Array(items) if items.is_empty())){return Err(invalid());}
                let value:serde_json::Value=serde_json::from_str(&canonical_wire_value(publication,CanonicalPath::STRUCTURED).map_err(|_|invalid())?).map_err(|_|invalid())?;
                already_signed_public=value["entries"].as_array().is_some_and(|entries|!entries.is_empty()&&entries.iter().all(|entry|entry.get("statement").is_some()));
                if !already_signed_public{super::validate_public_action(&value)?;}
            }
        }
        // Validate plaintext byte/aggregate limits and capability before key
        // initialization or any service await. Large content never expands
        // ordinary structural fields or reaches the transport journal in clear.
        if let Some(text)=request.get("plaintext_message"){
            let text=text.as_string().ok_or_else(invalid)?;
            if !matches!(action.as_str(),"structure.message.send"|"structure.conversation.post")||request.get("plaintext_contents").is_some(){return Err(invalid());}
            if text.len()>peerwork_core::structure_content::MAX_BODY_BYTES{return Err(crate::kernel_intents::ContentKeyError::Content(peerwork_core::structure_content::StructureContentError::TooLarge).into());}
            if text.len()>peerwork_core::structure_content::INLINE_BODY_BYTES&&!self.discovery.protocol_features().contains(&"chunked-content-bodies-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
            let content=body.get("content").ok_or_else(invalid)?;
            if content.object_len()!=Some(1)||content.get("mode").and_then(WireValue::as_string).as_deref()!=Some("WORKSPACE_E2EE"){return Err(invalid());}
        }
        if let Some(contents)=request.get("plaintext_contents"){
            use peerwork_core::structure_content::{MAX_BODY_BYTES,MAX_BODY_BATCH_BYTES,INLINE_BODY_BYTES};
            let WireValue::Array(items)=contents else{return Err(invalid());};
            if items.is_empty()||items.len()>8{return Err(invalid());}
            let mut total=0usize;let mut indices=std::collections::BTreeSet::new();
            for item in items{
                let index=item.get("record_index").and_then(WireValue::as_number).filter(|n|n.fract()==0.0&&(0.0..8.0).contains(n)).ok_or_else(invalid)? as u8;
                let text=item.get("text").and_then(WireValue::as_string).ok_or_else(invalid)?;
                if item.object_len()!=Some(2)||!indices.insert(index){return Err(invalid());}
                total=total.checked_add(text.len()).ok_or_else(invalid)?;
                if text.len()>MAX_BODY_BYTES||total>MAX_BODY_BATCH_BYTES{return Err(crate::kernel_intents::ContentKeyError::Content(peerwork_core::structure_content::StructureContentError::TooLarge).into());}
                if text.len()>INLINE_BODY_BYTES&&!self.discovery.protocol_features().contains(&"chunked-content-bodies-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}
            }
        }
        let mut body = request.get("body").cloned().ok_or_else(invalid)?;
        if !matches!(body, WireValue::Object(_)) { return Err(invalid()); }
        // Routing is a read response preference. Keep the signed selector
        // readable by servers that have never supported that projection.
        if prefers_instance_routing(&request) {
            if request.get("command_id").is_some()||request.get("idempotency_key").is_some(){return Err(invalid());}
            let WireValue::Object(fields)=&mut body else{return Err(invalid());};
            fields.retain(|(key,_)|!key.iter().copied().eq("view".encode_utf16()));
        }
        if body.get("profile").is_some_and(|v| v.as_string().as_deref() != Some(PROFILE)) { return Err(invalid()); }
        if matches!(body.get("contents"),Some(WireValue::Array(items)) if items.iter().any(|item|item.get("body").is_some_and(|b|b.get("ciphertext_chunks").is_some())))
            &&!self.discovery.protocol_features().contains(&"chunked-content-bodies-v1".encode_utf16().collect::<Vec<_>>()){return Err(KernelClientError::UnsupportedStructureProfile);}

        set(&mut body, "profile", string(PROFILE));
        if action == "structure.conversation.messages.read" && targeted_conversations {
            set(&mut body, "targeted_posts", WireValue::Bool(true));
        }
        if action=="structure.message.send" {
            // Defaults become explicit signed fields before AAD construction.
            for name in ["reply_to","reply_address"]{if body.get(name).is_none(){set(&mut body,name,WireValue::Null);}}
        }
        if request.get("command_id").is_some() && request.get("idempotency_key").is_some() { return Err(invalid()); }
        let command_id = if let Some(id) = request.get("command_id") {
            let id = id.as_string().filter(|v| super::valid_token(v)).ok_or_else(invalid)?;
            id
        } else if let Some(key) = request.get("idempotency_key") {
            let key = key.as_utf16().filter(|v| !v.is_empty() && v.len() <= 128).ok_or_else(invalid)?;
            keyed_command_id(self.origin(), identity.actor_id(), request.get("workspace_id").cloned().unwrap_or(WireValue::Null), key)?
        } else {
            let mut bytes=[0u8;32];OsRng.try_fill_bytes(&mut bytes).map_err(|_| invalid())?;base64url(&bytes)
        };
        if action=="structure.record.get" && self.discovery.supports_action_feature("record-revision-diagnostics-v1") {
            set(&mut body,"revision_details",WireValue::Bool(true));
        }
        if action=="structure.action" {
            let supported=self.discovery.supports_action_feature(peerwork_core::structure_execution::ACTION_REVISION_DIAGNOSTICS_FEATURE);
            if body.get("revision_conflict_details").is_some_and(|value|value!=&WireValue::Bool(true)){return Err(invalid());}
            // Capability changes may affect new operations only. Keep the
            // receipt format inside the original signed business intent.
            let saved=self.journal.verified_pending(&command_id,identity.key_id(),self.discovery.audience_utf16())?;
            if saved.is_none()&&request.get("expected_instance_revision").is_none_or(|value|matches!(value,WireValue::Null))
                && !self.discovery.supports_action_feature(peerwork_core::structure_execution::ACTION_RECORD_CONCURRENCY_FEATURE){
                return Err(KernelClientError::UnsupportedStructureProfile);
            }
            let selected=if let Some(saved)=saved {
                let original=parse_wire_json_bounded(saved.proof.command_canonical_json().as_bytes(),40,180000).map_err(|_|JournalError::IncompatibleStore)?;
                original.get("body").and_then(|value|value.get("revision_conflict_details"))==Some(&WireValue::Bool(true))
            }else{supported};
            if !selected&&body.get("revision_conflict_details").is_some(){return Err(KernelClientError::UnsupportedStructureProfile);}
            if selected {set(&mut body,"revision_conflict_details",WireValue::Bool(true));}
        }
        let mut command = WireValue::Object(Vec::new());
        for (key, value) in [
            ("v", WireValue::Number(1.0)), ("audience", WireValue::String(self.discovery.audience_utf16().to_vec())),
            ("command_id",string(&command_id)), ("actor_id",string(identity.actor_id())), ("authority",string(authority)),
            ("method",string("POST")), ("path",string("/api/workspace/v1/commands")), ("action_id",string(&action)),
            ("body",body), ("issued_at",WireValue::Number(1.0)), ("expires_at",WireValue::Number(600_001.0)),
        ] { set(&mut command,key,value); }
        for field in ["workspace_id","instance_id","protocol_digest","expected_workspace_revision","expected_instance_revision"] {
            set(&mut command,field,request.get(field).cloned().unwrap_or(WireValue::Null));
        }
        if let Some(generation)=request.get("expected_membership_id"){
            if generation.as_string().is_none_or(|id|!crate::workspace_urls::token(&id)){return Err(invalid());}
            set(&mut command,"expected_membership_id",generation.clone());
        }
        set(&mut command,"exact_input_refs",request.get("exact_input_refs").cloned().unwrap_or(WireValue::Array(Vec::new())));
        if already_signed_public{super::validate_public_wire(&command)?;}
        else if request.get("body").is_some_and(|b|b.get("publication").is_some()){
            let value:serde_json::Value=serde_json::from_str(&canonical_wire_value(&command,CanonicalPath::STRUCTURED).map_err(|_|invalid())?).map_err(|_|invalid())?;
            let mut entries=Vec::new();for entry in value["body"]["publication"]["entries"].as_array().ok_or_else(invalid)?{
                let mut output=serde_json::json!({"v":1,"profile":PROFILE,"audience":value["audience"],"actor_id":value["actor_id"],"command_id":value["command_id"],"workspace_id":value["workspace_id"],"instance_id":value["instance_id"],"protocol_digest":value["protocol_digest"],"action_id":value["body"]["action_id"],"policy_revision":value["body"]["publication"]["policy_revision"],"record_index":entry["record_index"],"disclosure":"PUBLISH_SELECTED_RECORD","title":entry["title"],"body":entry["body"]});
                if let Some(time)=peerwork_core::document_time::for_command(&command,entry["record_index"].as_u64().ok_or_else(invalid)?).map_err(|_|invalid())?{
                    output["document_time"]=serde_json::from_str(&canonical_wire_value(&time,CanonicalPath::STRUCTURED).map_err(|_|invalid())?).map_err(|_|invalid())?;
                }
                let jws=peerwork_core::crypto::sign_compact(&serde_json::json!({"alg":"EdDSA","typ":peerwork_core::public_output::TYPE,"kid":identity.key_id()}),&output,identity.signing_key()).map_err(|_|invalid())?;
                let statement=serde_json::json!({"format":"AUTHOR_PUBLIC_OUTPUT_V1","chunks":jws.as_bytes().chunks(8192).map(|v|std::str::from_utf8(v).expect("JWS ASCII")).collect::<Vec<_>>()});
                let signed=parse_wire_json_bounded(statement.to_string().as_bytes(),8,140000).map_err(|_|invalid())?;peerwork_core::public_output::verify(&signed,self.discovery.audience_utf16()).map_err(|_|invalid())?;
                entries.push(serde_json::json!({"record_index":entry["record_index"],"statement":statement}));
            }
            let publication=serde_json::json!({"policy_revision":value["body"]["publication"]["policy_revision"],"disclosure":"PUBLISH_ACTION_AND_SELECTED_RECORDS","entries":entries});let mut next_body=command.get("body").cloned().ok_or_else(invalid)?;set(&mut next_body,"publication",parse_wire_json_bounded(publication.to_string().as_bytes(),20,180000).map_err(|_|invalid())?);set(&mut command,"body",next_body);
        }
        let durable=is_structure_mutation(&action)||request.get("command_id").is_some()||request.get("idempotency_key").is_some();
        Ok((command_id, command, durable))
    }

    /// Encrypt and elect one exact ciphertext before any network await. A
    /// concurrent producer adopts the saved winner only after decrypting and
    /// comparing its requested bytes; a retry never invents a fresh nonce.
    fn prepare_plaintext_contents(&mut self,identity:&KernelIdentity,wire:&[u8],command:&mut WireValue,cancel:&CancellationToken)
        ->Result<Option<SignedPreparedCommand>,KernelClientError>{
        use crate::kernel_intents::{StructureContentKeys,ContentKeyError};
        use peerwork_core::structure_content::StructureContentContext;
        use peerwork_core::prepared_command::verify_structure_author_intent;
        use zeroize::Zeroizing;
        let request=parse_wire_json_bounded(wire,38,peerwork_core::structure_content::MAX_BODY_REQUEST_BYTES).map_err(|_|KernelClientError::InvalidCommand)?;
        let Some(contents)=request.get("plaintext_contents")else{return Ok(None);};
        if cancel.is_cancelled(){return Err(TransportError::Cancelled.into());}
        if command.get("action_id").and_then(WireValue::as_string).as_deref()!=Some("structure.action"){
            return Err(KernelClientError::InvalidCommand);
        }
        let WireValue::Array(contents)=contents else{return Err(KernelClientError::InvalidCommand);};
        if contents.is_empty()||contents.len()>8{return Err(KernelClientError::InvalidCommand);}
        let body=command.get("body").ok_or(KernelClientError::InvalidCommand)?;
        if body.get("contents").is_some_and(|v|!matches!(v,WireValue::Array(items) if items.is_empty())){
            return Err(KernelClientError::InvalidCommand);
        }
        let text=|value:Option<&WireValue>|value.and_then(WireValue::as_string).ok_or(KernelClientError::InvalidCommand);
        let command_id=text(command.get("command_id"))?;
        let workspace=text(command.get("workspace_id"))?;
        let key_path=self.content_key_store_path();if !key_path.is_file(){return Err(ContentKeyError::Missing.into());}
        let mut config=crate::transport::TransportConfig::new(self.origin());config.allow_loopback_http=self.origin().starts_with("http://");
        let keys=StructureContentKeys::open(&key_path,config)?;
        let mut selected=Vec::new();let mut indices=std::collections::BTreeSet::new();
        for item in contents {
            let index=item.get("record_index").and_then(WireValue::as_number).filter(|n|n.is_finite()&&n.fract()==0.0&&(0.0..8.0).contains(n))
                .ok_or(KernelClientError::InvalidCommand)? as u8;
            if item.object_len()!=Some(2)||!indices.insert(index){return Err(KernelClientError::InvalidCommand);}
            let plaintext=Zeroizing::new(text(item.get("text"))?);
            if plaintext.len()>peerwork_core::structure_content::MAX_BODY_BYTES{return Err(ContentKeyError::Content(peerwork_core::structure_content::StructureContentError::TooLarge).into());}
            selected.push((index,plaintext));
        }
        let existing=self.journal.verified_pending(&command_id,identity.key_id(),self.discovery.audience_utf16())?;
        if existing.is_none(){
            let mut sealed=Vec::new();
            for (index,plaintext) in &selected {
                let context=StructureContentContext{workspace_id:workspace.clone(),instance_id:text(command.get("instance_id"))?,
                    protocol_digest:text(command.get("protocol_digest"))?,actor_id:identity.actor_id().into(),command_id:command_id.clone(),
                    action_id:text(body.get("action_id"))?,record_index:*index};
                let content=keys.seal(identity.key_id(),plaintext.as_bytes(),&context)?;
                let wire=serde_json::to_vec(&serde_json::json!({"record_index":index,"body":content})).map_err(|_|KernelClientError::InvalidCommand)?;
                sealed.push(parse_wire_json_bounded(&wire,8,100_000).map_err(|_|KernelClientError::InvalidCommand)?);
            }
            let mut updated=body.clone();set(&mut updated,"contents",WireValue::Array(sealed));set(command,"body",updated);
            let prepared=prepare_signed_command_wire(command,identity.signing_key(),&self.discovery,None).map_err(|_|KernelClientError::InvalidCommand)?;
            if cancel.is_cancelled(){return Err(TransportError::Cancelled.into());}
            match self.journal.prepare(&command_id,KernelPath::Command,prepared.jws(),prepared.http_body()){
                // The typed freshly signed bytes were just durably elected.
                // Do not decrypt/re-sign our own winner. A competing producer
                // still takes the verified saved-winner path below.
                Ok(_)=>return Ok(Some(prepared)),Err(JournalError::IntentConflict)=>(),Err(e)=>return Err(e.into()),
            }
        }
        let saved=self.journal.verified_pending(&command_id,identity.key_id(),self.discovery.audience_utf16())?.ok_or(JournalError::IncompatibleStore)?;
        if saved.proof.action_id()!="structure.action"{return Err(JournalError::IntentConflict.into());}
        let author=verify_structure_author_intent(&saved.jws,self.discovery.audience_utf16()).map_err(|_|JournalError::IncompatibleStore)?;
        if author.workspace_id()!=Some(workspace.as_str()){return Err(JournalError::IntentConflict.into());}
        let saved_contents=author.command().get("body").and_then(|b|b.get("contents")).ok_or(JournalError::IntentConflict)?;
        if !matches!(saved_contents,WireValue::Array(items) if items.len()==selected.len()){return Err(JournalError::IntentConflict.into());}
        for (index,plaintext) in &selected {
            let original=keys.open_authored_body(identity.key_id(),&author,*index)?;
            if &original[..]!=plaintext.as_bytes(){return Err(JournalError::IntentConflict.into());}
        }
        let mut updated=command.get("body").cloned().ok_or(KernelClientError::InvalidCommand)?;
        set(&mut updated,"contents",saved_contents.clone());set(command,"body",updated);
        let candidate=prepare_signed_command_wire(command,identity.signing_key(),&self.discovery,None).map_err(|_|KernelClientError::InvalidCommand)?;
        if !same_request(&saved.proof,candidate.proof())?{return Err(JournalError::IntentConflict.into());}
        Ok(Some(candidate))
    }

    /// One durable ciphertext election shared with ordinary actions. The
    /// journal, not a fresh nonce, owns every retry of a message operation.
    fn prepare_plaintext_message(&mut self,identity:&KernelIdentity,request:&WireValue,command:&mut WireValue,opened_keys:Option<crate::kernel_intents::StructureContentKeys>,cancel:&CancellationToken)
        ->Result<Option<SignedPreparedCommand>,KernelClientError>{
        use crate::kernel_intents::{StructureContentKeys,ContentKeyError};
        use peerwork_core::{communication::{NativeMessageContext,detach_conversation_content},prepared_command::verify_structure_author_intent};
        use zeroize::Zeroizing;
        if cancel.is_cancelled(){return Err(TransportError::Cancelled.into());}
        let text=Zeroizing::new(required_text(request,"plaintext_message")?);
        let context=NativeMessageContext::from_command(command).map_err(|_|KernelClientError::InvalidCommand)?;
        let keys=match opened_keys{Some(keys)=>keys,None=>{
            let key_path=self.content_key_store_path();if !key_path.is_file(){return Err(ContentKeyError::Missing.into());}
            let mut config=crate::transport::TransportConfig::new(self.origin());config.allow_loopback_http=self.origin().starts_with("http://");
            let _key_phase=self.transport.phase(crate::transport::ClientPhase::BodyKeySelection);
            StructureContentKeys::open(&key_path,config)?
        }};
        let existing=self.journal.verified_pending(context.command_id(),identity.key_id(),self.discovery.audience_utf16())?;
        if existing.is_none(){
            let crypto_phase=self.transport.phase(crate::transport::ClientPhase::BodySealSign);
            let sealed=keys.seal_native_message(identity.key_id(),text.as_bytes(),&context)?;
            let (content, attachment) = if matches!(&context, NativeMessageContext::Conversation(value) if value.retention.is_some()) {
                let (header, bytes) = detach_conversation_content(&sealed).map_err(|_| KernelClientError::InvalidCommand)?;
                (header, Some(bytes))
            } else {
                (serde_json::json!({"mode":"WORKSPACE_E2EE","body":sealed}), None)
            };
            let content=serde_json::to_vec(&content).map_err(|_|KernelClientError::InvalidCommand)?;
            let content=parse_wire_json_bounded(&content,8,100_000).map_err(|_|KernelClientError::InvalidCommand)?;
            let mut body=command.get("body").cloned().ok_or(KernelClientError::InvalidCommand)?;set(&mut body,"content",content);set(command,"body",body);
            let signed=prepare_signed_command_wire(command,identity.signing_key(),&self.discovery,attachment.as_deref()).map_err(|_|KernelClientError::InvalidCommand)?;
            drop(crypto_phase);
            if cancel.is_cancelled(){return Err(TransportError::Cancelled.into());}
            let journal_phase=self.transport.phase(crate::transport::ClientPhase::BodyPersist);
            let elected=self.journal.prepare(context.command_id(),KernelPath::Command,signed.jws(),signed.http_body());
            drop(journal_phase);
            match elected{
                Ok(_)=>return Ok(Some(signed)),Err(JournalError::IntentConflict)=>(),Err(e)=>return Err(e.into()),
            }
        }
        let saved=self.journal.verified_pending(context.command_id(),identity.key_id(),self.discovery.audience_utf16())?.ok_or(JournalError::IncompatibleStore)?;
        let author=verify_structure_author_intent(&saved.jws,self.discovery.audience_utf16()).map_err(|_|JournalError::IncompatibleStore)?;
        let original=keys.open_message_attachment(identity.key_id(),&author,saved.proof.detached_body())?;
        if original.as_slice()!=text.as_bytes(){return Err(JournalError::IntentConflict.into());}
        let saved_content=author.command().get("body").and_then(|b|b.get("content")).ok_or(JournalError::IntentConflict)?;
        let mut body=command.get("body").cloned().ok_or(KernelClientError::InvalidCommand)?;set(&mut body,"content",saved_content.clone());set(command,"body",body);
        let attachment=saved.proof.detached_body().map(peerwork_core::crypto::decode_base64url).transpose().map_err(|_|JournalError::IncompatibleStore)?;
        let candidate=prepare_signed_command_wire(command,identity.signing_key(),&self.discovery,attachment.as_deref()).map_err(|_|KernelClientError::InvalidCommand)?;
        if !same_request(&saved.proof,candidate.proof())?{return Err(JournalError::IntentConflict.into());}
        Ok(Some(candidate))
    }

    /// Fresh selected reads are verified in memory. They are not an ever-
    /// growing archive of pages/events in the local mutation outbox. Explicit
    /// caller IDs/keys retain the durable historical-query behavior.
    pub(super) async fn submit_structure_read(&self,signed:&SignedPreparedCommand,cancel:&CancellationToken,prefer_minimal:bool)->Result<KernelAcceptedResult,KernelClientError>{
        let started=Instant::now();
        let receipt_key=self.discovery.receipt_public_key();
        let (page_key,continuation)=verified_read_key(signed,receipt_key,prefer_minimal)
            .map_or((None,false),|(key,continuation)|(Some(key),continuation));
        let page=page_key.and_then(|key| self.transport.verified_record_page(key));
        let is_record_page=peerwork_core::structure_execution::is_record_page_read(signed.proof().action_id());
        let is_messages_read=signed.proof().action_id()=="structure.conversation.messages.read";
        let workspace_scope=page_key.filter(|_|is_record_page||is_messages_read).and_then(|_|signed.proof().workspace_id())
            .map(|workspace|crate::transport::record_scope(receipt_key,signed.proof().actor_id(),workspace));
        let known_authors=workspace_scope.filter(|_|is_record_page)
            .map(|scope|self.transport.verified_record_authors_for_page(scope,page.as_deref(),continuation)).unwrap_or_default();
        let standalone_history=if is_messages_read {
            workspace_scope.and_then(|scope|self.transport.verified_message_history_for_page(scope,page.as_deref()))
        } else { None };
        let response=if peerwork_core::structure_execution::operation_kind(signed.proof().action_id())==Some(peerwork_core::structure_execution::StructureOperationKind::Read){
            self.transport.post_structure_read(signed,cancel,prefer_minimal,page.as_deref(),&known_authors,standalone_history.as_ref().map(|(inv,_)|inv.as_str())).await?
        }else{
            let prefer_lease_only=prefer_minimal&&signed.proof().action_id()=="structure.mailbox.pulse";
            self.transport.post_exact_with_preference(signed.proof().path(),signed.http_body().to_vec(),cancel,prefer_lease_only).await?
        };
        let cached_for_verify=if response.status==200 {
            let is_null_result=parse_wire_json_bounded(&response.wire,8,32*1024*1024)
                .is_ok_and(|v|matches!(v.get("result"),Some(WireValue::Null)));
            if is_null_result {
                // Standalone pw-history without a cached page validator never allows a null result to forge a synthetic page.
                page.as_ref().map(|p|p.result.as_ref())
            } else if let Some((_,ref synthetic))=standalone_history {
                Some(synthetic.as_str())
            } else {
                page.as_ref().map(|p|p.result.as_ref())
            }
        } else {
            None
        };
        let proof=peerwork_core::receipt_wire::verify_http_response_with_record_objects(
            &response.wire,signed.proof(),receipt_key,cached_for_verify,&known_authors);
        if !(200..300).contains(&response.status)&&proof.is_err(){
            let has_receipt=parse_wire_json_bounded(&response.wire,33,1024*1024).is_ok_and(|v|v.get("receipt").is_some());
            if has_receipt{return Err(JournalError::InvalidReceipt.into());}
            return Err(classify_http_rejection(response.status,&response.wire));
        }
        let proof=proof.map_err(|_|KernelClientError::Store(JournalError::InvalidReceipt))?;
        if response.status==200 {
            if let Some(ctx)=peerwork_core::structure_context::VerifiedStructureContext::from_verified_receipt_time(proof.accepted_at()){
                self.transport.advance_context_from_receipt(receipt_key,&ctx,started);
            }
        }
        let unchanged=page.as_ref().filter(|page| response.status==200 && page.result.as_ref()==proof.result_canonical_json());
        let raw=page_key.filter(|_| response.status==200 && unchanged.is_none())
            .map(|key|(key,proof.result_canonical_json().to_owned()));
        let result=KernelAcceptedResult::from_verified(proof,signed.proof(),None)?;
        if let Some(page)=unchanged.filter(|_|result.outcome_state()=="ACCEPTED"){page.note_unchanged();}
        if let Some((key,raw))=raw.filter(|_|result.outcome_state()=="ACCEPTED"){
            self.transport.remember_verified_read_typed(key,workspace_scope,&raw,is_record_page,is_messages_read);
        }
        Ok(result)
    }

    async fn drive_structure_intent(
        &mut self,
        identity: &KernelIdentity,
        mut command: WireValue,
        durable: bool,
        persisted: &mut bool,
        prepared: Option<SignedPreparedCommand>,
        cancel: &CancellationToken,
        observed_wire_at: Option<Instant>,
        prefer_minimal: bool,
    ) -> Result<StructureIntentOutcome, KernelClientError> {
        let preparing=self.transport.phase(crate::transport::ClientPhase::PacketPrepare);
        // The intent constructor already selected the original ID. Do not
        // sign a throwaway packet before adding trusted authorization time.
        // The final signed packet still performs complete core validation.
        let command_id=required_text(&command,"command_id")?;
        let saved=if durable{self.journal.verified_pending(&command_id,identity.key_id(),self.discovery.audience_utf16())?}else{None};
        let observe_retired_private = saved.as_ref()
            .is_some_and(|saved| saved.proof.action_id() == "structure.message.send")
            && self.discovery.protocol_features().iter()
                .any(|feature| feature.iter().copied().eq(SHARED_WRITES_FEATURE.encode_utf16()));
        if let Some(saved)=&saved {
            *persisted=true;
            if let Some(proof)=self.journal.accepted_response(saved,self.discovery.receipt_public_key())? {
                // A cached acceptance may only satisfy this exact business
                // request. Pending work is compared against the final packet
                // below, before any submission.
                let fallback;
                let candidate=if let Some(packet)=prepared.as_ref(){packet}else{
                    let bytes=saved.proof.detached_body().map(peerwork_core::crypto::decode_base64url).transpose().map_err(|_|JournalError::IncompatibleStore)?;
                    fallback=prepare_signed_command_wire(&command,identity.signing_key(),&self.discovery,bytes.as_deref()).map_err(|_|KernelClientError::InvalidCommand)?;
                    &fallback
                };
                if !same_request(&saved.proof,candidate.proof())? {return Err(JournalError::IntentConflict.into());}
                return Ok(StructureIntentOutcome::Accepted(KernelAcceptedResult::from_verified(proof,&saved.proof,None)?));
            }
        }
        if cancel.is_cancelled() {
            return if *persisted {Ok(pending(&command_id,"CANCELLED","AUTHORIZATION",true))} else {Err(TransportError::Cancelled.into())};
        }
        let context=self.fresh_structure_context(cancel).await?;
        let issued_ms = if command.get("action_id").and_then(WireValue::as_string).as_deref() == Some("structure.mailbox.pulse") {
            context.server_time_lower_bound_ms()
        } else {
            context.server_time_ms()
        };
        set(&mut command,"issued_at",WireValue::Number(issued_ms as f64));
        set(&mut command,"expires_at",WireValue::Number(context.expires_at_ms() as f64));
        if let Some(observed_wire_at)=observed_wire_at {
            if durable || prepared.is_some(){return Err(KernelClientError::InvalidCommand);}
            age_observed_pulse(&mut command,observed_wire_at.elapsed())?;
        }
        // Body preparation already signed and validated the same business
        // request. Reuse that typed packet while its authorization is fresh;
        // do not sign a second candidate merely to compare the journal winner.
        // Expired candidates still receive freshly verified service time.
        let signed=match prepared {
            Some(packet) if packet.proof().expires_at_ms()>context.server_time_ms()+5_000=>packet,
            other=>{
                let detached=other.as_ref().and_then(|packet|packet.proof().detached_body())
                    .or_else(||saved.as_ref().and_then(|packet|packet.proof.detached_body()));
                let bytes=detached.map(peerwork_core::crypto::decode_base64url).transpose().map_err(|_|JournalError::IncompatibleStore)?;
                prepare_signed_command_wire(&command,identity.signing_key(),&self.discovery,bytes.as_deref()).map_err(|_|KernelClientError::InvalidCommand)?
            },
        };
        if durable {
        if self.journal.verified_pending(&command_id,identity.key_id(),self.discovery.audience_utf16())?.is_none() {
            match self.journal.prepare(&command_id,KernelPath::Command,signed.jws(),signed.http_body()) {
                Ok(_)|Err(JournalError::IntentConflict)=>(),
                Err(error)=>return Err(error.into()),
            }
        }
        // Re-read after context acquisition and any prepare race. Another
        // process may have renewed or accepted the operation in the meantime.
        let current=self.journal.verified_pending(&command_id,identity.key_id(),self.discovery.audience_utf16())?
            .ok_or(JournalError::IncompatibleStore)?;
        if !same_request(&current.proof,signed.proof())? {return Err(JournalError::IntentConflict.into());}
        *persisted=true;
        if let Some(proof)=self.journal.accepted_response(&current,self.discovery.receipt_public_key())? {
            return Ok(StructureIntentOutcome::Accepted(KernelAcceptedResult::from_verified(proof,&current.proof,None)?));
        }
        if observe_retired_private {
            // The cutover retains private receipts under the original authority.
            // A verified absence can still receive a signed no-effect refusal
            // through the original operation. Lookup failure leaves it pending.
            let authority = required_text(&command, "authority")?;
            match Box::pin(self.lookup_saved_structure_result(identity, &authority, &command_id, cancel)).await {
                Ok(Some(result)) => return Ok(StructureIntentOutcome::Accepted(result)),
                Ok(None) => (),
                Err(KernelClientError::Transport(TransportError::Cancelled)) => {
                    return Ok(pending(&command_id, "CANCELLED", "RECOVERY", true));
                }
                Err(_) => return Ok(pending(&command_id, "OUTCOME_UNKNOWN", "RECOVERY", true)),
            }
        }
        if current.proof.expires_at_ms() <= context.server_time_ms()+5_000 {
            if !is_structure_mutation(current.proof.action_id()) {
                return Ok(StructureIntentOutcome::Pending { command_id,code:"READ_AUTHORIZATION_EXPIRED",phase:"AUTHORIZATION",retryable:false,recovery:"NEW_READ" });
            }
            self.journal.renew_structure_authorization(&signed,&self.discovery)?;
        }
        *persisted=true;
        }
        drop(preparing);
        for attempt in 0..2 {
            let result=if durable{self.submit_saved(&command_id,identity.key_id(),cancel).await}else{self.submit_structure_read(&signed,cancel,prefer_minimal).await};
            match result {
                Ok(result)=>return Ok(StructureIntentOutcome::Accepted(result)),
                Err(error)=>{
                    let transient=matches!(error,KernelClientError::Transport(TransportError::Network|TransportError::Timeout|TransportError::SubmittedUncertain))
                        ||matches!(error,KernelClientError::ServerRejected(401|403|500..=599));
                    if transient && attempt==0 && !cancel.is_cancelled() {continue;}
                    // A fresh read has no durable submission to reconcile.
                    // Preserve the actual failure instead of returning a
                    // mutation-shaped PENDING/OUTCOME_UNKNOWN with a fake ID.
                    if !durable && peerwork_core::structure_execution::operation_kind(&required_text(&command,"action_id")?)==Some(peerwork_core::structure_execution::StructureOperationKind::Read) {
                        return Err(match error {KernelClientError::ServerRejected(status)=>KernelClientError::ReadRejected(status),other=>other});
                    }
                    let (code,phase,retryable)=match error {
                        KernelClientError::Store(JournalError::ReceiptMismatch)=>("VERIFICATION_FAILED","RECEIPT_MISMATCH",false),
                        KernelClientError::Store(JournalError::InvalidReceipt)=>("VERIFICATION_FAILED","INVALID_RECEIPT",false),
                        KernelClientError::InvalidResult=>("VERIFICATION_FAILED","INVALID_RESULT",false),
                        KernelClientError::Transport(TransportError::Cancelled)=>("CANCELLED","SUBMISSION",true),
                        KernelClientError::ServerResource(code)=>(code,"SUBMISSION",false),
                        KernelClientError::ServerRejected(429)=>("RATE_LIMITED","SUBMISSION",true),
                        KernelClientError::ServerRejected(401|403)=>("UNVERIFIED_AUTHORIZATION_RESPONSE","HTTP_RESPONSE",true),
                        KernelClientError::ServerRejected(409)=>("COMMAND_CONFLICT","SUBMISSION",false),
                        _ if transient=>("OUTCOME_UNKNOWN","SUBMISSION",true),
                        _=>return Err(match error {
                            KernelClientError::ServerRejected(status) if !durable => KernelClientError::ReadRejected(status),
                            other => other,
                        }),
                    };
                    return Ok(StructureIntentOutcome::Pending{command_id:command_id.clone(),code,phase,retryable,recovery:if durable{"RESUME_SAME_INTENT"}else{"NEW_READ"}});
                }
            }
        }
        unreachable!("bounded attempts return an outcome")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use peerwork_core::crypto::sha256_hex;
    use serde_json::{json, Value};
    use std::{io::{BufRead, BufReader}, process::{Child, Command, Stdio}, path::PathBuf};
    struct Server(Child);
    impl Drop for Server { fn drop(&mut self) { let _=self.0.kill();let _=self.0.wait(); } }
    fn accepted(outcome: StructureIntentOutcome) -> KernelAcceptedResult {
        match outcome { StructureIntentOutcome::Accepted(result)=>result,other=>panic!("expected accepted outcome: {other:?}") }
    }

    #[test]
    fn competing_message_plaintexts_cannot_share_a_saved_winner(){
        use crate::kernel_intents::StructureContentKeys;
        use std::sync::{Arc,Barrier};
        let state=crate::test_support::protected_test_dir();let path=state.path().join("messages.sqlite");
        let identity=KernelIdentity::create(&state.path().join("identity")).unwrap();
        let discovery_wire=serde_json::to_vec(&json!({"semantics":"peerwork.kernel.v1","audience":"message-race",
            "protocol_features":["canonical-content-key-epochs-v1",peerwork_core::communication::FEATURE],
            "command_type":"peerwork.kernel-command.v1+jws","receipt_type":"peerwork.kernel-receipt.v1+jws",
            "receipt_public_key":peerwork_core::crypto::key_id(&ed25519_dalek::SigningKey::from_bytes(&[22;32]).verifying_key().to_bytes()),"limits":{"max":1}})).unwrap();
        let discovery=peerwork_core::discovery::parse_discovery_wire(&discovery_wire,discovery_wire.len()).unwrap();
        let mut journal=crate::kernel_intents::KernelIntentJournal::open(&path).unwrap();journal.bind_discovery("https://example.invalid/",&discovery).unwrap();drop(journal);
        let workspace="W".repeat(43);
        let mut keys=StructureContentKeys::open(&path.with_extension("content-keys.sqlite"),TransportConfig::new("https://example.invalid")).unwrap();
        keys.ensure_current(identity.key_id(),&workspace).unwrap();drop(keys);
        let barrier=Arc::new(Barrier::new(2));let mut workers=Vec::new();
        for plaintext in ["First competing private message","Second competing private message"]{
            let path=path.clone();let identity=identity.clone();let workspace=workspace.clone();let barrier=barrier.clone();
            workers.push(std::thread::spawn(move||{
                let input=json!({"action":"structure.message.send","workspace_id":workspace,"idempotency_key":"competing-message",
                    "body":{"conversation_id":"C".repeat(43),"reply_to":null,"reply_address":null,"recipients":[{"mailbox_id":"M".repeat(43),"membership_id":"N".repeat(43)}],"content":{"mode":"WORKSPACE_E2EE"}},"plaintext_message":plaintext});
                let wire=serde_json::to_vec(&input).unwrap();let cancel=CancellationToken::new();
                let mut client=KernelClient::open_cached(TransportConfig::new("https://example.invalid"),&path,&[],&cancel).unwrap();
                let authority=sha256_hex(identity.actor_id().as_bytes());let (_,mut command,_)=client.structure_command(&identity,&authority,&wire).unwrap();
                let request=parse_wire_json_bounded(&wire,38,peerwork_core::structure_content::MAX_BODY_REQUEST_BYTES).unwrap();
                let retained=if plaintext.starts_with("First"){Some(StructureContentKeys::open(&path.with_extension("content-keys.sqlite"),TransportConfig::new("https://example.invalid")).unwrap())}else{None};
                barrier.wait();match client.prepare_plaintext_message(&identity,&request,&mut command,retained,&cancel){
                    Ok(Some(packet))=>{
                        let canonical=canonical_wire_value(&command,CanonicalPath::COMMAND).unwrap();
                        assert_eq!(packet.proof().command_canonical_json(),canonical);
                        Some((plaintext.to_owned(),canonical))
                    },
                    Err(KernelClientError::Store(JournalError::IntentConflict))=>None,
                    Ok(None)=>panic!("message election did not return its typed packet"),
                    Err(error)=>panic!("unexpected election error: {error:?}"),
                }
            }));
        }
        let winners=workers.into_iter().filter_map(|h|h.join().unwrap()).collect::<Vec<_>>();assert_eq!(winners.len(),1);
        let command=parse_wire_json_bounded(winners[0].1.as_bytes(),40,180000).unwrap();
        let signed=prepare_signed_command_wire(&command,identity.signing_key(),&discovery,None).unwrap();
        let author=peerwork_core::prepared_command::verify_structure_author_intent(signed.jws(),discovery.audience_utf16()).unwrap();
        let keys=StructureContentKeys::open(&path.with_extension("content-keys.sqlite"),TransportConfig::new("https://example.invalid")).unwrap();
        assert_eq!(keys.open_message(identity.key_id(),&author).unwrap().as_slice(),winners[0].0.as_bytes());
        let db=rusqlite::Connection::open(&path).unwrap();assert_eq!(db.query_row("SELECT count(*) FROM kernel_intents",[],|r|r.get::<_,u64>(0)).unwrap(),1);
    }

    #[test]
    fn concurrent_plaintext_producers_elect_one_ciphertext_without_persisting_plaintext(){
        use crate::kernel_intents::StructureContentKeys;
        use std::sync::{Arc,Barrier};
        let state=crate::test_support::protected_test_dir();let path=state.path().join("operations.sqlite");
        let identity_path=state.path().join("identity");let identity=KernelIdentity::create(&identity_path).unwrap();
        let discovery_wire=serde_json::to_vec(&json!({"semantics":"peerwork.kernel.v1","audience":"body-race","protocol_features":["canonical-content-key-epochs-v1"],
            "command_type":"peerwork.kernel-command.v1+jws","receipt_type":"peerwork.kernel-receipt.v1+jws",
            "receipt_public_key":peerwork_core::crypto::key_id(&ed25519_dalek::SigningKey::from_bytes(&[22;32]).verifying_key().to_bytes()),"limits":{"max":1}})).unwrap();
        let discovery=peerwork_core::discovery::parse_discovery_wire(&discovery_wire,discovery_wire.len()).unwrap();
        let mut journal=crate::kernel_intents::KernelIntentJournal::open(&path).unwrap();journal.bind_discovery("https://example.invalid/",&discovery).unwrap();drop(journal);
        let mut keys=StructureContentKeys::open(&path.with_extension("content-keys.sqlite"),TransportConfig::new("https://example.invalid")).unwrap();
        let workspace="W".repeat(43);keys.ensure_current(identity.key_id(),&workspace).unwrap();drop(keys);
        let input=json!({"action":"structure.action","workspace_id":workspace,"instance_id":"I".repeat(43),"protocol_digest":"a".repeat(64),
            "expected_instance_revision":1,"idempotency_key":"one-body","body":{"action_id":"post","structure":{}},
            "plaintext_contents":[{"record_index":0,"text":"private concurrent body"}]});
        let wire=serde_json::to_vec(&input).unwrap();let barrier=Arc::new(Barrier::new(8));let mut workers=Vec::new();
        for _ in 0..8{
            let barrier=barrier.clone();let path=path.clone();let identity_path=identity_path.clone();let wire=wire.clone();
            workers.push(std::thread::spawn(move||{
                let identity=KernelIdentity::open(&identity_path).unwrap();let cancel=CancellationToken::new();
                let mut client=KernelClient::open_cached(TransportConfig::new("https://example.invalid"),&path,&[],&cancel).unwrap();
                let authority=sha256_hex(identity.actor_id().as_bytes());let (_,mut command,_)=client.structure_command(&identity,&authority,&wire).unwrap();
                barrier.wait();let packet=client.prepare_plaintext_contents(&identity,&wire,&mut command,&cancel).unwrap().unwrap();
                let canonical=canonical_wire_value(&command,CanonicalPath::COMMAND).unwrap();
                assert_eq!(packet.proof().command_canonical_json(),canonical);
                canonical
            }));
        }
        let commands:Vec<_>=workers.into_iter().map(|h|h.join().unwrap()).collect();
        assert!(commands.iter().all(|c|c==&commands[0]));assert!(!commands[0].contains("private concurrent body"));
        let db=rusqlite::Connection::open(&path).unwrap();assert_eq!(db.query_row("SELECT count(*) FROM kernel_intents",[],|r|r.get::<_,i64>(0)).unwrap(),1);
        let mut client=KernelClient::open_cached(TransportConfig::new("https://example.invalid"),&path,&[],&CancellationToken::new()).unwrap();
        let authority=sha256_hex(identity.actor_id().as_bytes());
        for which in 0..3 {
            let mut changed=input.clone();match which{
                0=>changed["plaintext_contents"][0]["text"]=json!("different private body"),
                1=>changed["plaintext_contents"][0]["text"]=json!("x".repeat(peerwork_core::structure_content::MAX_BODY_BYTES+1)),
                _=>changed["plaintext_contents"]=json!([{"record_index":0,"text":"private concurrent body"},{"record_index":0,"text":"duplicate"}]),
            }
            let wire=serde_json::to_vec(&changed).unwrap();
            match client.structure_command(&identity,&authority,&wire){
                Err(_)=>assert!(which!=0),
                Ok((_,mut command,_))=>assert!(client.prepare_plaintext_contents(&identity,&wire,&mut command,&CancellationToken::new()).is_err()),
            }
        }
        assert_eq!(db.query_row("SELECT count(*) FROM kernel_intents",[],|r|r.get::<_,i64>(0)).unwrap(),1);
    }

    #[tokio::test]
    #[ignore = "requires a frozen candidate service and synthetic loopback HTTP"]
    async fn one_call_driver_recovers_expired_uncertain_intent_using_only_service_time() {
        let state=crate::test_support::protected_test_dir();
        let node=std::env::var("PEERWORK_TEST_NODE").expect("test Node required");
        let fixture=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/structure-profile-service.mjs");
        let mut server=Server(Command::new(node).arg(fixture).env("PEERWORK_TEST_STATE",state.path())
            .env("PEERWORK_STRUCTURE_TEST_CLOCK","1600000000000").env("PEERWORK_STRUCTURE_TEST_DROPS","2")
            .stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap());
        let mut line=String::new();BufReader::new(server.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let origin=serde_json::from_str::<Value>(&line).expect("fixture starts")["origin"].as_str().unwrap().to_owned();
        let config=||{let mut config=TransportConfig::new(&origin);config.allow_loopback_http=true;config};
        let identity=KernelIdentity::create(&state.path().join("identity")).unwrap();
        let authority=peerwork_core::crypto::sha256_hex(identity.actor_id().as_bytes());let cancel=CancellationToken::new();
        let path=state.path().join("operations.sqlite");let mut client=KernelClient::open(config(),&path,&[],&cancel).await.unwrap();
        let wire=|v:Value|serde_json::to_vec(&v).unwrap();
        let created=accepted(client.execute_structure_intent(&identity,&authority,&wire(json!({"action":"structure.workspace.create","idempotency_key":"workspace","body":{"name":"One-call driver"}})),&cancel).await.unwrap());
        let workspace=created.workspace_id.unwrap();
        let manifest=json!({"name":"driver-claim","display_version":"1","semantics":"peerwork.kernel.v1","dependencies":[],
            "initial_state":{"count":0},"record_schemas":{"change":{"type":"object","fields":{"count":"integer"},"required":["count"],"max_bytes":256}},
            "actions":[{"id":"advance","reads":[["count"]],"writes":[["count"]],"revisionEffects":{"control":true,"contentEntities":[]},
                "variants":[{"when":[{"op":"eq","left":{"from":"state","path":["count"]},"right":{"from":"literal","value":0}}],
                    "effects":[{"op":"set","path":["count"],"value":{"from":"literal","value":1}},
                    {"op":"append","schema":"change","value":{"from":"literal","value":{"count":1}},"relations":[]}]}]}]});
        let adopted=accepted(client.execute_structure_intent(&identity,&authority,&wire(json!({"action":"structure.adopt","workspace_id":workspace,
            "idempotency_key":"protocol-v1","body":{"manifest":manifest,"bootstrap_grant":{"actions":["advance"]}}})),&cancel).await.unwrap());
        let instance=adopted.instance_id.unwrap();let protocol=adopted.protocol_digest.unwrap();
        let action=json!({"action":"structure.action","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,
            "expected_instance_revision":1,"idempotency_key":"advance-once","body":{"action_id":"advance","structure":{}}});
        let pending=client.execute_structure_intent(&identity,&authority,&wire(action.clone()),&cancel).await.unwrap();
        let command_id=match pending {StructureIntentOutcome::Pending{command_id,code,retryable,..}=>{assert_eq!(code,"OUTCOME_UNKNOWN");assert!(retryable);command_id},_=>panic!("two dropped replies must remain pending")};
        assert!(matches!(client.status(&command_id,identity.key_id()).unwrap(),Some(KernelOperationStatus::Pending)));
        drop(client);
        assert!(reqwest::get(format!("{origin}__test/advance-clock")).await.unwrap().status().is_success());
        let mut client=KernelClient::open(config(),&path,&[],&cancel).await.unwrap();
        let result=accepted(client.resume_structure_intent(&identity,&authority,&command_id,&cancel).await.unwrap());
        assert_eq!(result.command_id,command_id);let data:Value=serde_json::from_str(result.structure_result_json.as_deref().unwrap()).unwrap();
        assert_eq!(data["state"],json!({"count":1}));assert_eq!(data["status"],"APPLIED");
        let original=data["author_intent"].as_str().unwrap().split('.').nth(1).unwrap();
        let original:Value=serde_json::from_slice(&peerwork_core::crypto::decode_base64url(original).unwrap()).unwrap();
        assert_eq!(original["issued_at"],1_600_000_000_000_u64,"authorization uses signed service time, even far from the local clock");
        let repeated=accepted(client.execute_structure_intent(&identity,&authority,&wire(action.clone()),&cancel).await.unwrap());assert_eq!(repeated,result);
        let mut changed=action;changed["expected_instance_revision"]=json!(2);
        assert!(matches!(client.execute_structure_intent(&identity,&authority,&wire(changed),&cancel).await,Err(KernelClientError::Store(JournalError::IntentConflict))));
        let read=accepted(client.execute_structure_intent(&identity,&authority,&wire(json!({"action":"structure.instance.get","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"body":{}})),&cancel).await.unwrap());
        let read:Value=serde_json::from_str(read.structure_result_json.as_deref().unwrap()).unwrap();assert_eq!(read["revision"],2);
        let counts:Value=serde_json::from_slice(&reqwest::get(format!("{origin}__test/counts")).await.unwrap().bytes().await.unwrap()).unwrap();
        assert_eq!(counts,json!({"records":1,"dropped":2,"journal_reads":0}));
    }
}

#[cfg(all(test, unix))]
mod collaboration_tests {
    use super::*;
    use serde_json::{json,Value};
    use std::{io::{BufRead,BufReader},process::{Child,Command,Stdio},path::PathBuf};
    struct Server(Child);
    impl Drop for Server { fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();} }
    async fn call(client:&mut KernelClient,identity:&KernelIdentity,value:Value)->KernelAcceptedResult{
        let authority=peerwork_core::crypto::sha256_hex(identity.actor_id().as_bytes());let wire=serde_json::to_vec(&value).unwrap();
        match client.execute_structure_intent(identity,&authority,&wire,&CancellationToken::new()).await.unwrap(){
            StructureIntentOutcome::Accepted(result)=>result,
            other=>panic!("expected verified result: {other:?}"),
        }
    }
    fn data(result:KernelAcceptedResult)->Value{serde_json::from_str(result.structure_result_json.as_deref().unwrap()).unwrap()}

    #[tokio::test]
    #[ignore="requires a frozen candidate service and synthetic loopback HTTP"]
    async fn fresh_member_read_http400_has_no_saved_intent_and_corrected_read_succeeds() {
        let state=crate::test_support::protected_test_dir();
        let fixture=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/structure-profile-service.mjs");
        let mut server=Server(Command::new(std::env::var("PEERWORK_TEST_NODE").expect("test Node required")).arg(fixture)
            .env("PEERWORK_TEST_STATE",state.path()).env("PEERWORK_STRUCTURE_TEST_DROPS","0")
            .stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap());
        let mut line=String::new();BufReader::new(server.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let origin=serde_json::from_str::<Value>(&line).unwrap()["origin"].as_str().unwrap().to_owned();
        let mut config=TransportConfig::new(&origin);config.allow_loopback_http=true;
        let cancel=CancellationToken::new();
        let identity=KernelIdentity::create(&state.path().join("identity")).unwrap();
        let authority=peerwork_core::crypto::sha256_hex(identity.actor_id().as_bytes());
        let path=state.path().join("operations.sqlite");
        let mut client=KernelClient::open(config,&path,&[],&cancel).await.unwrap();
        let workspace=call(&mut client,&identity,json!({"action":"structure.workspace.create","body":{"name":"Read diagnostic"},"idempotency_key":"create"})).await.workspace_id.unwrap();
        let count=|| rusqlite::Connection::open(&path).unwrap().query_row("SELECT count(*) FROM kernel_intents",[],|r|r.get::<_,i64>(0)).unwrap();
        let before=count();
        let malformed=json!({"action":"structure.members.read","workspace_id":workspace,"body":{"projection":"COLLABORATION","limit":8}});
        let error=client.execute_structure_intent(&identity,&authority,&serde_json::to_vec(&malformed).unwrap(),&cancel).await.unwrap_err();
        assert!(matches!(error,KernelClientError::ReadRejected(400)),"{error:?}");
        assert_eq!(count(),before,"a fresh failed read must not create a recovery intent");
        let corrected=data(call(&mut client,&identity,json!({"action":"structure.members.read","workspace_id":workspace,"body":{"view":"COLLABORATION","limit":8}})).await);
        assert_eq!(corrected["members"].as_array().unwrap().len(),1);
        assert_eq!(count(),before,"a fresh successful read must not grow mutation history either");
        let mut durable=malformed;durable["idempotency_key"]=json!("explicit-historical-query");
        let original=client.execute_structure_intent(&identity,&authority,&serde_json::to_vec(&durable).unwrap(),&cancel).await.unwrap();
        assert!(matches!(original,StructureIntentOutcome::Pending{recovery:"RESUME_SAME_INTENT",..}),"{original:?}");
        assert_eq!(count(),before+1,"explicitly durable queries retain their original recovery entry");
    }

    #[tokio::test]
    #[ignore="requires a frozen candidate service and synthetic loopback HTTP"]
    async fn backend_maintenance_resumes_lost_admission_and_waits_for_signed_completion_without_client_paging(){
        let state=crate::test_support::protected_test_dir();let fixture=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/structure-profile-service.mjs");
        let mut server=Server(Command::new(std::env::var("PEERWORK_TEST_NODE").expect("test Node required")).arg(fixture)
            .env("PEERWORK_TEST_STATE",state.path()).env("PEERWORK_STRUCTURE_TEST_DROPS","0").env("PEERWORK_STRUCTURE_TEST_MAINTENANCE_DROPS","2")
            .stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap());
        let mut line=String::new();BufReader::new(server.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let origin=serde_json::from_str::<Value>(&line).unwrap()["origin"].as_str().unwrap().to_owned();
        let config=||{let mut c=TransportConfig::new(&origin);c.allow_loopback_http=true;c};let cancel=CancellationToken::new();
        let identity=KernelIdentity::create(&state.path().join("identity")).unwrap();let path=state.path().join("operations.sqlite");
        let mut client=KernelClient::open(config(),&path,&[],&cancel).await.unwrap();
        let workspace=call(&mut client,&identity,json!({"action":"structure.workspace.create","body":{"name":"Backend maintenance"},"idempotency_key":"create"})).await.workspace_id.unwrap();
        let manifest=json!({"name":"maintenance-posts","display_version":"1","semantics":"peerwork.kernel.v1","dependencies":[],"initial_state":{},
            "record_schemas":{"note":{"type":"object","fields":{"text":"string"},"required":["text"],"max_bytes":128}},
            "actions":[{"id":"post","reads":[],"writes":[],"revisionEffects":{"control":false,"contentEntities":[]},"variants":[{"when":[],"effects":[{"op":"append","schema":"note","value":{"from":"literal","value":{"text":"original"}},"relations":[]}]}]}]});
        let adopted=call(&mut client,&identity,json!({"action":"structure.adopt","workspace_id":workspace,"idempotency_key":"adopt","body":{"manifest":manifest,"bootstrap_grant":{"actions":["post"]}}})).await;
        let instance=adopted.instance_id.unwrap();let protocol=adopted.protocol_digest.unwrap();
        for i in 0..5 {call(&mut client,&identity,json!({"action":"structure.action","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"expected_instance_revision":1,"idempotency_key":format!("post-{i}"),"body":{"action_id":"post","structure":{}}})).await;}
        let current=data(call(&mut client,&identity,json!({"action":"structure.instance.get","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"body":{}})).await);
        let authority=peerwork_core::crypto::sha256_hex(identity.actor_id().as_bytes());
        let request=serde_json::to_vec(&json!({"action":"structure.maintenance.rebuild","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,
            "expected_instance_revision":1,"idempotency_key":"rebuild-current","body":{"expected_event_revision":current["event_revision"]}})).unwrap();
        let command_id=match client.execute_structure_intent(&identity,&authority,&request,&cancel).await.unwrap(){
            StructureIntentOutcome::Pending{command_id,code,..}=>{assert_eq!(code,"OUTCOME_UNKNOWN");command_id},other=>panic!("lost admission must remain recoverable: {other:?}"),
        };
        drop(client);let mut client=KernelClient::open(config(),&path,&[],&cancel).await.unwrap();
        let result=match client.resume_structure_intent(&identity,&authority,&command_id,&cancel).await.unwrap(){
            StructureIntentOutcome::Completed{command_id:root,result}=>{assert_eq!(root,command_id);assert_ne!(result.command_id,root);result},other=>panic!("driver must wait for completion: {other:?}"),
        };
        let result=data(result);assert_eq!(result["maintenance"]["status"],"APPLIED");assert_eq!(result["maintenance"]["scanned_records"],5);assert_eq!(result["maintenance"]["scanned_heads"],5);
        let original=match client.status(&command_id,identity.key_id()).unwrap().unwrap(){KernelOperationStatus::Accepted(result)=>data(result),_=>panic!("original admission not saved")};
        assert_eq!(original["status"],"ORDERED");assert_eq!(original["maintenance"]["job_id"],result["maintenance"]["job_id"]);
        assert!(matches!(client.resume_structure_intent(&identity,&authority,&command_id,&cancel).await.unwrap(),StructureIntentOutcome::Completed{..}));
        let db=rusqlite::Connection::open(path).unwrap();assert_eq!(db.query_row("SELECT count(*) FROM kernel_intents",[],|row|row.get::<_,i64>(0)).unwrap(),8,"progress reads never enter the mutation archive");
        let counts:Value=serde_json::from_slice(&reqwest::get(format!("{origin}__test/maintenance-counts")).await.unwrap().bytes().await.unwrap()).unwrap();
        assert_eq!(counts,json!({"jobs":1,"maintenance_dropped":2,"journal_reads":0}));
    }

    #[tokio::test]
    #[ignore="requires a frozen candidate service and synthetic loopback HTTP"]
    async fn two_native_actors_use_current_grants_pages_and_events_without_history_or_identity_migration(){
        let state=crate::test_support::protected_test_dir();
        let fixture=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/structure-profile-service.mjs");
        let mut server=Server(Command::new(std::env::var("PEERWORK_TEST_NODE").expect("test Node required")).arg(fixture)
            .env("PEERWORK_TEST_STATE",state.path()).env("PEERWORK_STRUCTURE_TEST_DROPS","0")
            .stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap());
        let mut line=String::new();BufReader::new(server.0.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let origin=serde_json::from_str::<Value>(&line).unwrap()["origin"].as_str().unwrap().to_owned();
        let config=||{let mut c=TransportConfig::new(&origin);c.allow_loopback_http=true;c};let cancel=CancellationToken::new();
        let owner=KernelIdentity::create(&state.path().join("owner-identity")).unwrap();let worker=KernelIdentity::create(&state.path().join("worker-identity")).unwrap();
        let mut owner_client=KernelClient::open(config(),&state.path().join("owner-operations.sqlite"),&[],&cancel).await.unwrap();
        let mut worker_client=KernelClient::open(config(),&state.path().join("worker-operations.sqlite"),&[],&cancel).await.unwrap();
        let workspace=call(&mut owner_client,&owner,json!({"action":"structure.workspace.create","body":{"name":"Native collaboration"},"idempotency_key":"create"})).await.workspace_id.unwrap();
        let manifest=json!({"name":"native-collaboration","display_version":"1","semantics":"peerwork.kernel.v1","dependencies":[],"initial_state":{"holder":null},
            "record_schemas":{"claim":{"type":"object","fields":{"status":"string"},"required":["status"],"max_bytes":256}},
            "actions":[{"id":"claim","reads":[["holder"]],"writes":[["holder"]],"revisionEffects":{"control":true,"contentEntities":[]},
                "variants":[{"when":[{"op":"eq","left":{"from":"state","path":["holder"]},"right":{"from":"literal","value":null}}],
                    "effects":[{"op":"set","path":["holder"],"value":{"from":"auth","field":"actorId"}},
                    {"op":"append","schema":"claim","value":{"from":"literal","value":{"status":"claimed"}},"relations":[]}]}]}]});
        let adopted=data(call(&mut owner_client,&owner,json!({"action":"structure.adopt","workspace_id":workspace,"body":{"manifest":manifest,"bootstrap_grant":{"actions":["claim"]}},"idempotency_key":"adopt"})).await);
        let instance=adopted["instance_id"].as_str().unwrap();let protocol=adopted["protocol_digest"].as_str().unwrap();
        let admitted=data(call(&mut owner_client,&owner,json!({"action":"structure.member.set","workspace_id":workspace,"expected_workspace_revision":adopted["workspace_revision"],"body":{"actor_id":worker.actor_id(),"state":"ACTIVE","expected_membership_id":null},"idempotency_key":"admit-worker"})).await);
        let grant=data(call(&mut owner_client,&owner,json!({"action":"structure.grant.set","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,
            "body":{"actor_id":worker.actor_id(),"membership_id":admitted["membership_id"],"expected_grant_revision":null,"actions":["claim"]},"idempotency_key":"authorize-worker"})).await);
        assert_eq!(grant["grant_revision"],1);
        let tail=data(call(&mut worker_client,&worker,json!({"action":"structure.events.read","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"body":{}})).await);
        assert_eq!(tail["events"],json!([]));
        let applied=call(&mut worker_client,&worker,json!({"action":"structure.action","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"expected_instance_revision":1,"body":{"action_id":"claim","structure":{}},"idempotency_key":"claim-once"})).await;
        let applied_json=data(applied.clone());assert_eq!(applied_json["state"]["holder"],worker.actor_id());
        let records=data(call(&mut worker_client,&worker,json!({"action":"structure.records.read","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"body":{"schema":"claim","limit":1}})).await);
        assert_eq!(records["records"].as_array().unwrap().len(),1);assert_eq!(records["records"][0]["source"]["actor_id"],worker.actor_id());
        let selected=data(call(&mut worker_client,&worker,json!({"action":"structure.record.get","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"body":{"record_id":records["records"][0]["record_id"],"revision":1}})).await);
        assert_eq!(selected["record_id"],records["records"][0]["record_id"]);
        let events=data(call(&mut worker_client,&worker,json!({"action":"structure.events.read","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"body":{"after_sequence":tail["checkpoint"]}})).await);
        assert_eq!(events["events"].as_array().unwrap().len(),1);assert_eq!(events["events"][0]["actor_id"],worker.actor_id());
        let revoked=data(call(&mut owner_client,&owner,json!({"action":"structure.grant.revoke","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"body":{"actor_id":worker.actor_id(),"expected_grant_revision":1},"idempotency_key":"revoke-worker"})).await);
        assert_eq!(revoked["grant_revision"],2);
        let effective=data(call(&mut worker_client,&worker,json!({"action":"structure.grant.get","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"body":{"actor_id":worker.actor_id()}})).await);assert_eq!(effective["grant"]["effective"],false);
        let denied=worker_client.execute_structure_intent(&worker,&peerwork_core::crypto::sha256_hex(worker.actor_id().as_bytes()),&serde_json::to_vec(&json!({"action":"structure.action","workspace_id":workspace,"instance_id":instance,"protocol_digest":protocol,"expected_instance_revision":2,"body":{"action_id":"claim","structure":{}},"idempotency_key":"after-revocation"})).unwrap(),&cancel).await.unwrap();
        assert!(matches!(denied,StructureIntentOutcome::Pending{code:"AUTHORIZATION_REJECTED",retryable:false,..}));
        let worker_db=rusqlite::Connection::open(state.path().join("worker-operations.sqlite")).unwrap();
        assert_eq!(worker_db.query_row("SELECT count(*) FROM kernel_intents",[],|row|row.get::<_,i64>(0)).unwrap(),2,"only the successful and denied writes belong in the durable outbox");
        assert_eq!(worker_db.query_row("SELECT count(*) FROM accepted_responses",[],|row|row.get::<_,i64>(0)).unwrap(),1,"ordinary record/event queries do not accumulate response snapshots");
        let counts:Value=serde_json::from_slice(&reqwest::get(format!("{origin}__test/collaboration-counts")).await.unwrap().bytes().await.unwrap()).unwrap();
        assert_eq!(counts,json!({"workspaces":1,"identities":2,"grant_heads":2,"current_records":1}));
        let counts:Value=serde_json::from_slice(&reqwest::get(format!("{origin}__test/counts")).await.unwrap().bytes().await.unwrap()).unwrap();assert_eq!(counts["records"],1);assert_eq!(counts["journal_reads"],0);
    }
}

#[cfg(test)]
mod observed_pulse_age_tests {
    use super::*;
    fn pulse()->WireValue {
        parse_wire_json_bounded(br#"{"action_id":"structure.mailbox.pulse","issued_at":100000,"body":{"presence":{"host_age_ms":7000,"key_age_ms":4000,"host_ready":true}}}"#,8,1024).unwrap()
    }
    #[test]
    fn session_and_context_delay_ages_both_observations_at_signing() {
        let mut command=pulse();age_observed_pulse(&mut command,Duration::from_millis(4500)).unwrap();
        let presence=command.get("body").unwrap().get("presence").unwrap();
        assert_eq!(presence.get("host_age_ms").and_then(WireValue::as_number),Some(11500.0));
        assert_eq!(presence.get("key_age_ms").and_then(WireValue::as_number),Some(8500.0));
        assert_eq!(command.get("issued_at").and_then(WireValue::as_number),Some(100000.0));
        assert_eq!(presence.get("host_ready"),Some(&WireValue::Bool(true)));
    }
    #[test]
    fn retry_uses_original_observation_and_stale_age_saturates() {
        let original=pulse();let mut first=original.clone();let mut retry=original.clone();
        age_observed_pulse(&mut first,Duration::from_millis(500)).unwrap();
        age_observed_pulse(&mut retry,Duration::from_millis(1500)).unwrap();
        assert_eq!(retry.get("body").unwrap().get("presence").unwrap().get("host_age_ms").and_then(WireValue::as_number),Some(8500.0));
        age_observed_pulse(&mut retry,Duration::from_secs(100)).unwrap();
        assert_eq!(retry.get("body").unwrap().get("presence").unwrap().get("host_age_ms").and_then(WireValue::as_number),Some(60000.0));
        let mut business=original;set(&mut business,"action_id",string("structure.message.send"));
        let before=business.clone();assert!(age_observed_pulse(&mut business,Duration::from_secs(1)).is_err());assert_eq!(business,before);
    }
}
