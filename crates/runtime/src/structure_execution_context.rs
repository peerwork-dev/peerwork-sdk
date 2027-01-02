//! Bounded context selection before signing. Immutable record routing is
//! cached; mutable default choices carry a binding revision fence. The native
//! parent journal elects each mutation's original and resolved intent once.
use super::*;
use serde_json::{json,Value};
use std::{collections::BTreeMap,sync::{Mutex,OnceLock}};
fn invalid()->KernelClientError{KernelClientError::InvalidCommand}
fn encode(value:&Value)->Result<Vec<u8>,KernelClientError>{serde_json::to_vec(value).map_err(|_|invalid())}
fn cache()->&'static Mutex<BTreeMap<String,(String,String)>>{static CACHE:OnceLock<Mutex<BTreeMap<String,(String,String)>>>=OnceLock::new();CACHE.get_or_init(||Mutex::new(BTreeMap::new()))}
fn cached_route(key:&str)->Result<Option<(String,String)>,KernelClientError>{
    Ok(cache().lock().map_err(|_|invalid())?.get(key).cloned())
}
fn remember_route(key:&str,context:&str,protocol:&str){
    if let Ok(mut saved)=cache().lock(){
        if saved.len()>=128 && !saved.contains_key(key){
            if let Some(first)=saved.keys().next().cloned(){saved.remove(&first);}
        }
        saved.insert(key.to_owned(),(context.to_owned(),protocol.to_owned()));
    }
}
async fn cached_or_fetch_route<F,Fut>(key:&str,fetch:F)->Result<(String,String),KernelClientError>
where
    F:FnOnce()->Fut,
    Fut:std::future::Future<Output=Result<(String,String),KernelClientError>>,
{
    let found=cached_route(key)?;
    if let Some(pair)=found{
        return Ok(pair);
    }
    let pair=fetch().await?;
    remember_route(key,&pair.0,&pair.1);
    Ok(pair)
}
type Gate=tokio::sync::Mutex<()>;
fn route_gate(key:&str)->Option<std::sync::Arc<Gate>>{
    static GATES:OnceLock<Mutex<BTreeMap<String,std::sync::Weak<Gate>>>>=OnceLock::new();
    let mut gates=GATES.get_or_init(Default::default).lock().ok()?;
    if let Some(gate)=gates.get(key).and_then(std::sync::Weak::upgrade){return Some(gate);}
    gates.retain(|_,gate|gate.strong_count()>0);
    if gates.len()>=128{return None;}
    let gate=std::sync::Arc::new(Gate::new(()));
    gates.insert(key.to_owned(),std::sync::Arc::downgrade(&gate));
    Some(gate)
}
fn action_kind_cache()->&'static Mutex<BTreeMap<String,String>>{
    static KINDS:OnceLock<Mutex<BTreeMap<String,String>>>=OnceLock::new();
    KINDS.get_or_init(||Mutex::new(BTreeMap::new()))
}
fn remember_action_kinds(protocol:&str,manifest:&Value){
    let Some(actions)=manifest["execution_contexts"]["actions"].as_object() else{return;};
    let Ok(mut saved)=action_kind_cache().lock() else{return;};
    for (act_id,decl) in actions{
        let Some(kind)=decl["kind"].as_str() else{continue;};
        let key=format!("{protocol}\n{act_id}");
        if saved.len()>=512 && !saved.contains_key(&key){
            if let Some(first)=saved.keys().next().cloned(){saved.remove(&first);}
        }
        saved.insert(key,kind.to_owned());
    }
}
fn cached_action_kind(protocol:&str,action_id:&str)->Option<String>{
    action_kind_cache().lock().ok()?.get(&format!("{protocol}\n{action_id}")).cloned()
}
fn routed(action:&str)->bool{crate::participant_actions::execution_routed(action)}
impl KernelClient {
    #[cfg(test)]
    pub(crate) fn clear_execution_route_cache_for_test() {
        if let Ok(mut saved) = cache().lock() {
            saved.clear();
        }
    }
    pub(crate) async fn select_execution_intent(&mut self,identity:&KernelIdentity,authority:&str,wire:&[u8],cancel:&CancellationToken)->Result<Vec<u8>,KernelClientError>{
        let request:Value=serde_json::from_slice(wire).map_err(|_|invalid())?;
        let action=request["action"].as_str().ok_or_else(invalid)?;
        if !routed(action)||!self.discovery.protocol_features().contains(&peerwork_core::structure_execution::PROTOCOL_UPGRADE_FEATURE.encode_utf16().collect::<Vec<_>>()){return Ok(wire.to_vec());}
        self.structure_command(identity,authority,wire)?;
        self.resolve_execution_intent(identity,authority,request,cancel).await
    }
    pub(crate) fn execution_protocol_selection(&self,identity:&KernelIdentity,request:&Value)->Result<Option<String>,KernelClientError>{
        if let Some(protocol)=request["protocol_digest"].as_str(){return Ok(Some(protocol.into()));}
        let Some(action)=request["action"].as_str()else{return Err(invalid());};
        if !peerwork_core::structure_execution::has_body_instance_selector(action){return Ok(None);}
        let Some(instance)=request["body"]["instance_id"].as_str()else{return Ok(None);};
        if let Some(protocol)=request["body"]["protocol_digest"].as_str(){return Ok(Some(protocol.into()));}
        let Some(workspace)=request["workspace_id"].as_str()else{return Err(invalid());};
        let selection=if let Some(context)=request["body"]["execution_context_id"].as_str(){format!("ctx:{context}")}else if let Some(record)=request["body"]["record_id"].as_str(){record.into()}else{return Ok(None);};
        let key=json!([self.origin(),self.discovery.receipt_public_key(),identity.actor_id(),workspace,instance,selection]).to_string();
        cached_route(&key)?.map(|(_,protocol)|Some(protocol)).ok_or(KernelClientError::InvalidResult)
    }
    pub(crate) async fn prepare_execution_intent(&mut self,identity:&KernelIdentity,authority:&str,wire:&[u8],cancel:&CancellationToken)->Result<Vec<u8>,KernelClientError>{
        let request:Value=serde_json::from_slice(wire).map_err(|_|invalid())?;
        let action=request["action"].as_str().ok_or_else(invalid)?;
        if !routed(action)||!self.discovery.protocol_features().contains(&peerwork_core::structure_execution::PROTOCOL_UPGRADE_FEATURE.encode_utf16().collect::<Vec<_>>()){return Ok(wire.to_vec());}
        let (id,_,durable)=self.structure_command(identity,authority,wire)?;
        if !durable{return self.resolve_execution_intent(identity,authority,request,cancel).await;}
        let saved=self.journal.verified_pending(&id,identity.key_id(),self.discovery.audience_utf16())?.is_some();
        let parent=self.journal.parent_selection(&id,identity,self.origin(),self.discovery.audience_utf16(),authority,None)?;
        // Rows and packets admitted by older SDKs retain their old legacy
        // interpretation even after a later default upgrade.
        if saved&&parent.as_ref().is_none_or(|p|p.kind!="EXECUTION_INTENT")||parent.as_ref().is_some_and(|p|p.kind!="EXECUTION_INTENT"){return Ok(wire.to_vec());}
        let mut original=request;original.as_object_mut().ok_or_else(invalid)?.remove("idempotency_key");original["command_id"]=json!(id);
        let original=String::from_utf8(encode(&original)?).map_err(|_|invalid())?;
        let child=peerwork_core::crypto::base64url(&peerwork_core::crypto::sha256(json!([id,"execution-resolution"]).to_string().as_bytes()));
        if let Some(plan)=self.journal.parent_selection(&child,identity,self.origin(),self.discovery.audience_utf16(),authority,None)?{
            if plan.kind!="EXECUTION_RESOLUTION"{return Err(invalid());}
            let prior=parent.ok_or_else(invalid)?;
            let compare=|s:&str|serde_json::from_str::<Value>(s).map_err(|_|invalid());
            if compare(&original)?!=compare(&prior.wire)?&&compare(&original)?!=compare(&plan.wire)?{return Err(JournalError::IntentConflict.into());}
            return Ok(plan.wire.as_bytes().to_vec());
        }
        let workspace=serde_json::from_str::<Value>(&original).map_err(|_|invalid())?["workspace_id"].as_str().map(str::to_owned);
        self.bind_structure_parent(identity,authority,&id,"EXECUTION_INTENT",workspace.as_deref(),&original)?;
        let resolved=self.resolve_execution_intent(identity,authority,serde_json::from_str(&original).map_err(|_|invalid())?,cancel).await?;
        let resolved=String::from_utf8(resolved).map_err(|_|invalid())?;
        self.bind_structure_parent(identity,authority,&child,"EXECUTION_RESOLUTION",workspace.as_deref(),&resolved)?;
        Ok(resolved.into_bytes())
    }
    async fn execution_instance(&mut self,identity:&KernelIdentity,authority:&str,workspace:&str,instance:&str,mut body:Value,routing:bool,cancel:&CancellationToken)->Result<Value,KernelClientError>{
        body["instance_id"]=json!(instance);
        if routing{body["view"]=json!("ROUTING");}
        let request=json!({"action":"structure.instance.resolve","workspace_id":workspace,"body":body});
        let out=self.execute_structure_intent_prepared(identity,authority,&encode(&request)?,cancel).await?;
        let StructureIntentOutcome::Accepted(out)=out else{return Err(KernelClientError::InvalidResult);};
        let data=structure_access_client::data(&out)?;
        if routing&&data["instance"]["instance_id"]!=instance{return Err(KernelClientError::InvalidResult);}
        Ok(data)
    }
    async fn record_execution(&mut self,identity:&KernelIdentity,authority:&str,workspace:&str,instance:&str,record:&str,cancel:&CancellationToken)->Result<(String,String),KernelClientError>{
        if !crate::workspace_urls::token(record){return Err(invalid());}
        let key=json!([self.origin(),self.discovery.receipt_public_key(),identity.actor_id(),workspace,instance,record]).to_string();
        if let Some(found)=cached_route(&key)?{return Ok(found);}
        let scope=crate::transport::record_scope(self.discovery.receipt_public_key(),identity.actor_id(),workspace);
        let (context,protocol)=if let Some(route)=self.transport.verified_record_route(scope,instance,record){
            route
        }else{
            // Only serialize concurrent misses for the same immutable route.
            // The leader releases the gate even on cancellation or failure.
            let gate=route_gate(&key);
            let _guard=if let Some(gate)=&gate{
                Some(tokio::select! {
                    _=cancel.cancelled()=>return Err(crate::transport::TransportError::Cancelled.into()),
                    guard=gate.lock()=>guard,
                })
            }else{None};
            if let Some(found)=cached_route(&key)?{return Ok(found);}
            let data=self.execution_instance(identity,authority,workspace,instance,json!({"record_id":record}),true,cancel).await?;
            let selected=&data["instance"];
            let context=selected["execution_context_id"].as_str().filter(|s|crate::workspace_urls::token(s)).ok_or(KernelClientError::InvalidResult)?.to_owned();
            let protocol=selected["protocol_digest"].as_str().filter(|s|crate::participant_migration::digest(s)).ok_or(KernelClientError::InvalidResult)?.to_owned();
            remember_route(&key,&context,&protocol);
            (context,protocol)
        };
        let context_key=json!([self.origin(),self.discovery.receipt_public_key(),identity.actor_id(),workspace,instance,format!("ctx:{context}")]).to_string();
        remember_route(&context_key,&context,&protocol);
        Ok((context,protocol))
    }
    async fn resolve_execution_intent(&mut self,identity:&KernelIdentity,authority:&str,mut request:Value,cancel:&CancellationToken)->Result<Vec<u8>,KernelClientError>{
        let action=request["action"].as_str().ok_or_else(invalid)?.to_owned();
        let workspace=request["workspace_id"].as_str().ok_or_else(invalid)?.to_owned();
        let Some(instance)=request["instance_id"].as_str().or_else(||request["body"]["instance_id"].as_str()).map(str::to_owned)else{return encode(&request);};
        if let Some(context)=request["body"]["execution_context_id"].as_str().map(str::to_owned){
            if action=="structure.action" && request["body"].get("expected_binding_revision").is_none() {
                let data=self.execution_instance(identity,authority,&workspace,&instance,json!({"execution_context_id":context}),false,cancel).await?;
                let protocol=bind_selected_action(&mut request,&data,&context)?;
                request["protocol_digest"]=json!(protocol);
                return encode(&request);
            }
            let key=json!([self.origin(),self.discovery.receipt_public_key(),identity.actor_id(),workspace,instance,format!("ctx:{context}")]).to_string();
            let (_,protocol)=cached_or_fetch_route(&key,||{
                let context=context.clone();
                async move{
                    let data=self.execution_instance(identity,authority,&workspace,&instance,json!({"execution_context_id":context}),true,cancel).await?;
                    let protocol=data["instance"]["protocol_digest"].as_str().ok_or(KernelClientError::InvalidResult)?.to_owned();
                    Ok((context,protocol))
                }
            }).await?;
            if !peerwork_core::structure_execution::has_body_instance_selector(&action){request["protocol_digest"]=json!(protocol);}return encode(&request);
        }
        let mut records=Vec::new();
        if let Some(record)=request["record_id"].as_str(){records.push(record.to_owned());}
        if matches!(action.as_str(),"structure.record.get"|"structure.publication.prepare.get"|"structure.instance.resolve"|"structure.protocol.resolve"|"structure.protocol.resource.get"){
            if let Some(record)=request["body"]["record_id"].as_str(){records.push(record.to_owned());}
        }
        if action=="structure.action" {
            if let Some(refs)=request["exact_input_refs"].as_array(){if refs.len()>32{return Err(invalid());}for r in refs{records.push(r["record_id"].as_str().ok_or_else(invalid)?.to_owned());}}
        }
        records.sort();records.dedup();
        let mut selected=None;
        for record in records {
            let context=self.record_execution(identity,authority,&workspace,&instance,&record,cancel).await?;
            if selected.as_ref().is_some_and(|old|old!=&context){return Err(KernelClientError::InvalidCommand);}
            selected=Some(context);
        }
        if selected.is_none()&&peerwork_core::structure_execution::has_body_instance_selector(&action) {
            if let Some(protocol)=request["body"]["protocol_digest"].as_str().map(str::to_owned){
                let key=json!([self.origin(),self.discovery.receipt_public_key(),identity.actor_id(),&workspace,&instance,format!("proto:{protocol}")]).to_string();
                let pair=cached_or_fetch_route(&key,||async{
                    let data=self.execution_instance(identity,authority,&workspace,&instance,json!({"protocol_digest":&protocol}),true,cancel).await?;
                    Ok((
                        data["instance"]["execution_context_id"].as_str().ok_or(KernelClientError::InvalidResult)?.to_owned(),
                        data["instance"]["protocol_digest"].as_str().ok_or(KernelClientError::InvalidResult)?.to_owned(),
                    ))
                }).await?;
                selected=Some(pair);
            }
        }
        if selected.is_none()&&(request["default_execution"]==true||matches!(action.as_str(),"structure.protocol.resolve"|"structure.protocol.resource.get")) {
            let current=self.execution_instance(identity,authority,&workspace,&instance,json!({}),true,cancel).await?;
            let pair=(current["default_binding"]["execution_context_id"].as_str().ok_or(KernelClientError::InvalidResult)?.to_owned(),current["default_binding"]["protocol_digest"].as_str().ok_or(KernelClientError::InvalidResult)?.to_owned());
            let proto_key=json!([self.origin(),self.discovery.receipt_public_key(),identity.actor_id(),&workspace,&instance,format!("proto:{}",pair.1)]).to_string();
            remember_route(&proto_key,&pair.0,&pair.1);
            selected=Some(pair);
        }
        if selected.is_none()&&action!="structure.action" {
            if let Some(protocol)=request["protocol_digest"].as_str().map(str::to_owned){
                let key=json!([self.origin(),self.discovery.receipt_public_key(),identity.actor_id(),&workspace,&instance,format!("proto:{protocol}")]).to_string();
                let pair=cached_or_fetch_route(&key,||async{
                    let data=self.execution_instance(identity,authority,&workspace,&instance,json!({"protocol_digest":&protocol}),true,cancel).await?;
                    Ok((
                        data["instance"]["execution_context_id"].as_str().ok_or(KernelClientError::InvalidResult)?.to_owned(),
                        protocol.clone(),
                    ))
                }).await?;
                selected=Some(pair);
            }
        }
        if selected.is_none()&&action=="structure.action" {
            let selector=request["protocol_digest"].as_str().map(|protocol|json!({"protocol_digest":protocol})).unwrap_or_else(||json!({}));
            let legacy=self.execution_instance(identity,authority,&workspace,&instance,selector,false,cancel).await?;
            if let Some(p)=legacy["instance"]["protocol_digest"].as_str(){remember_action_kinds(p,&legacy["instance"]["manifest"]);}
            let action_id=request["body"]["action_id"].as_str().ok_or_else(invalid)?;
            let mut declaration=legacy["instance"]["manifest"]["execution_contexts"]["actions"][action_id].clone();
            // A newly added CREATE action may not exist in the alias's old
            // pinned manifest. Select its default generation before applying
            // the action declaration; exact old-work selectors already won.
            if declaration.is_null()&&legacy["default_binding"]["execution_context_id"]!=legacy["instance"]["execution_context_id"] {
                let context=legacy["default_binding"]["execution_context_id"].as_str().ok_or(KernelClientError::InvalidResult)?;
                let current=self.execution_instance(identity,authority,&workspace,&instance,json!({"execution_context_id":context}),false,cancel).await?;
                if let Some(p)=current["instance"]["protocol_digest"].as_str(){remember_action_kinds(p,&current["instance"]["manifest"]);}
                declaration=current["instance"]["manifest"]["execution_contexts"]["actions"][action_id].clone();
            }
            match declaration["kind"].as_str(){
                Some("CONTINUE_ROOT")=>{
                    let mut reference=&request["body"]["structure"];
                    for field in declaration["root_ref_path"].as_array().ok_or_else(invalid)?{reference=reference.get(field.as_str().ok_or_else(invalid)?).ok_or_else(invalid)?;}
                    let record=reference.as_str().or_else(||reference["record_id"].as_str()).ok_or_else(invalid)?;
                    selected=Some(self.record_execution(identity,authority,&workspace,&instance,record,cancel).await?);
                },
                Some("CREATE_ROOT")=>{
                    let binding=&legacy["default_binding"];
                    selected=Some((binding["execution_context_id"].as_str().filter(|s|crate::workspace_urls::token(s)).ok_or(KernelClientError::InvalidResult)?.to_owned(),binding["protocol_digest"].as_str().filter(|s|crate::participant_migration::digest(s)).ok_or(KernelClientError::InvalidResult)?.to_owned()));
                    if request["body"].get("expected_binding_revision").is_none(){request["body"]["expected_binding_revision"]=binding["default_revision"].clone();}
                },
                _=>(),
            }
            if selected.is_none(){selected=Some((legacy["instance"]["execution_context_id"].as_str().unwrap_or(&instance).to_owned(),legacy["instance"]["protocol_digest"].as_str().ok_or(KernelClientError::InvalidResult)?.to_owned()));}
        }
        if let Some((context,protocol))=selected {
            // Exact inputs select an immutable context, but CREATE_ROOT still
            // needs the mutable default revision. Never move the inputs.
            let known_non_create = action=="structure.action"
                && request["body"]["action_id"].as_str()
                    .and_then(|act| cached_action_kind(&protocol, act))
                    .is_some_and(|kind| kind != "CREATE_ROOT");
            if action=="structure.action" && !known_non_create && request["body"].get("expected_binding_revision").is_none()
                && (request["record_id"].is_string() || request["default_execution"]==true
                    || request["exact_input_refs"].as_array().is_some_and(|refs|!refs.is_empty())) {
                let data=self.execution_instance(identity,authority,&workspace,&instance,json!({"execution_context_id":context}),false,cancel).await?;
                if let Some(p)=data["instance"]["protocol_digest"].as_str(){remember_action_kinds(p,&data["instance"]["manifest"]);}
                if bind_selected_action(&mut request,&data,&context)?!=protocol{return Err(KernelClientError::InvalidResult);}
            }
            let key=json!([self.origin(),self.discovery.receipt_public_key(),identity.actor_id(),workspace,instance,format!("ctx:{context}")]).to_string();
            remember_route(&key,&context,&protocol);
            if !peerwork_core::structure_execution::has_body_instance_selector(&action){request["protocol_digest"]=json!(protocol);}
            // Protocol role/schema resolution selects by record before role;
            // its public record selector and explicit context are exclusive.
            if !peerwork_core::structure_execution::has_body_instance_selector(&action)||request["body"].get("record_id").is_none()&&request["body"].get("protocol_digest").is_none(){request["body"]["execution_context_id"]=json!(context);}
        }
        encode(&request)
    }
}

fn bind_selected_action(request:&mut Value,data:&Value,context:&str)->Result<String,KernelClientError>{
    let instance=&data["instance"];
    if instance["execution_context_id"]!=context{return Err(KernelClientError::InvalidResult);}
    let action=request["body"]["action_id"].as_str().ok_or_else(invalid)?;
    if instance["manifest"]["execution_contexts"]["actions"][action]["kind"]=="CREATE_ROOT" {
        let revision=data["default_binding"]["default_revision"].as_u64().ok_or(KernelClientError::InvalidResult)?;
        request["body"]["expected_binding_revision"]=json!(revision);
    }
    instance["protocol_digest"].as_str().map(str::to_owned).ok_or(KernelClientError::InvalidResult)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[test]
    fn cold_route_cache_miss_releases_mutex_before_await_on_single_thread_local_set() {
        KernelClient::clear_execution_route_cache_for_test();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let fetches = Arc::new(AtomicUsize::new(0));
            let key_a = "test-cold-grant-get-proto-route";
            let key_b = "test-cold-protocol-resolve-body-route";

            let fetches_a = fetches.clone();
            let first = tokio::task::spawn_local(async move {
                cached_or_fetch_route(key_a, || async move {
                    fetches_a.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    Ok(("ctx-alpha".to_owned(), "proto-alpha".to_owned()))
                })
                .await
            });

            let fetches_b = fetches.clone();
            let second = tokio::task::spawn_local(async move {
                cached_or_fetch_route(key_b, || async move {
                    fetches_b.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Ok(("ctx-beta".to_owned(), "proto-beta".to_owned()))
                })
                .await
            });

            let (ra, rb) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                (first.await.unwrap().unwrap(), second.await.unwrap().unwrap())
            })
            .await
            .expect("single-thread LocalSet route resolution must never deadlock");

            assert_eq!(ra, ("ctx-alpha".to_owned(), "proto-alpha".to_owned()));
            assert_eq!(rb, ("ctx-beta".to_owned(), "proto-beta".to_owned()));
            assert_eq!(fetches.load(Ordering::SeqCst), 2);

            // Subsequent lookups hit the populated route cache without re-fetching.
            let hit = cached_or_fetch_route(key_a, || async {
                panic!("warm route must not re-fetch");
            })
            .await
            .unwrap();
            assert_eq!(hit, ("ctx-alpha".to_owned(), "proto-alpha".to_owned()));
        });
    }
}
