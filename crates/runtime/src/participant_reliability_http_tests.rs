//! Fault injection uses the real product HTTP/SSE service and synthetic keys.
use super::*;
struct Member {
    scope: Scope,
    mailbox: Value,
    options: WatchOptions,
    watch: ProgramWatch,
}
struct Cohort {
    service: Service,
    _temp: crate::test_support::ProtectedTestDir,
    config: ParticipantConfig,
    client: ParticipantClient,
    members: Vec<Member>,
}
impl Cohort {
    async fn start(count: usize) -> Self {
        Self::with_destination(count,None).await
    }
    async fn with_destination(count: usize, destination: Option<String>) -> Self {
        let service=Service::start();
        let temp=crate::test_support::protected_test_dir();
        let mut config=configuration(temp.path(),&service.origin);
        config.transport.request_timeout_ms=30000;
        if let Some(root)=service.bootstrap["tls_root"].as_str(){
            config.transport.additional_root_pem_files.push(PathBuf::from(root));
        }
        let client=ParticipantClient::open(config.clone()).await.unwrap();
        let mut members=Vec::new();
        for index in 0..count {
            let ws=mutate(&client,&format!("create-{index}"),"structure.workspace.create",&Scope::default(),json!({"name":format!("Reliability {index}")})).await["workspace_id"].as_str().unwrap().to_owned();
            let scope=Scope{workspace_id:Some(ws.clone()),..Default::default()};
            let meta=selected(&client,"structure.workspace.get",&scope,json!({})).await;
            let mailbox=mutate(&client,&format!("grant-{index}"),"structure.communication.grant.set",&scope,json!({"actor_id":client.actor_id(),"membership_id":meta["membership"]["membership_id"],"expected_revision":null,"send":true,"receive":true})).await["mailbox"].clone();
            let key=install_synthetic_key(&config,&ws,&[42;32],None);
            mutate(&client,&format!("key-{index}"),"structure.content-key.set",&scope,json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
            let options=WatchOptions{workspace_id:ws,mailbox_id:mailbox["mailbox_id"].as_str().unwrap().into(),membership_id:mailbox["membership_id"].as_str().unwrap().into(),consumer_id:format!("receiver-{index}"),host_destination:destination.clone()};
            let mut watch=client.watch(options.clone()).await.unwrap();
            watch_until(&mut watch,|s|s.receiver_link_verified).await;
            members.push(Member{scope,mailbox,options,watch});
        }
        Self{service,_temp:temp,config,client,members}
    }
    async fn post_to_watch(&self, index: usize, id: &str) -> Value { self.post_text(index, id, id).await }
    async fn post_text(&self, index: usize, id: &str, text: &str) -> Value {
        let member = &self.members[index];
        let room = peerwork_core::communication::space_conversation_id(&member.options.workspace_id).unwrap();
        let mut post = Invoke::new(id, "structure.conversation.post", member.scope.clone(), json!({
            "conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,
            "context":null,"mentions":[self.client.actor_id()],"delivery_mode":"MENTIONS",
            "content":{"mode":"WORKSPACE_E2EE"}
        }));
        post.plaintext_message = Some(text.into());
        structure(&self.client.invoke(post,Duration::from_secs(5)).await.unwrap())
    }
    async fn send(&self,index:usize,id:&str)->Value {
        let member=&self.members[index];
        structure(&self.client.invoke(native_message(id,&member.scope,&member.mailbox,&member.mailbox,&"v".repeat(43),id),Duration::from_secs(5)).await.unwrap())
    }
}
async fn fault(watch:&mut ProgramWatch)->WatchSnapshot {
    tokio::time::timeout(Duration::from_secs(10),async {
        loop {let s=watch.next().await.unwrap();if s.verification_failure.is_some(){return s;}}
    }).await.unwrap()
}
#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn managed_mcp_and_cli_repair_generated_directory_clients_without_replacing_original_authority(){
    use crate::{communication_runtime as ipc,participant_connect::{Connect,ConnectRequest,Registration},agent_tools::{AgentTools,AgentRequest}};
    use tokio::io::AsyncWriteExt;
    let service=Service::start();let root=crate::test_support::protected_test_dir();let config=configuration(root.path(),&service.origin);
    let owner=ParticipantClient::open(config.clone()).await.unwrap();
    let ws=mutate(&owner,"directory-space","structure.workspace.create",&Scope::default(),json!({"name":"Directory recovery"})).await["workspace_id"].as_str().unwrap().to_owned();
    let key=install_synthetic_key(&config,&ws,&[85;32],None);
    mutate(&owner,"directory-key","structure.content-key.set",&Scope{workspace_id:Some(ws.clone()),..Default::default()},json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
    let scope=Scope{workspace_id:Some(ws.clone()),..Default::default()};
    let bundle:Value=serde_json::from_str(include_str!("../../../tests/fixtures/protocol-role-bundle-v1.json")).unwrap();
    let package=mutate(&owner,"register-directory-protocol","structure.protocol.register",&scope,json!({"bundle":bundle["bundle"]})).await;
    let adopted=mutate(&owner,"adopt-directory-protocol","structure.adopt",&scope,json!({"package_digest":package["package_digest"],"bootstrap_grant":{"actions":["claim"],"protocol_roles":["WORKER"]}})).await;
    let instance=adopted["instance_id"].as_str().unwrap().to_owned();
    let unaliased=mutate(&owner,"adopt-unaliased-protocol","structure.adopt",&scope,json!({"package_digest":package["package_digest"],"bootstrap_grant":{"actions":["claim"],"protocol_roles":["WORKER"]}})).await["instance_id"].as_str().unwrap().to_owned();
    owner.close().await.unwrap();
    let runtime=ipc::RuntimeConfig{format:"peerwork.participant-runtime.v1".into(),state_directory:root.path().join("runtime"),hosts:vec![],engines:vec![ipc::EngineConfig{name:"original".into(),origin:config.origin.clone(),expected_actor:config.expected_actor.clone(),identity_path:config.identity_path.clone(),state_directory:config.state_directory.clone(),journal_path:Some(config.journal_path.clone()),authority:config.authority.clone(),allow_loopback_http:true,transport:config.transport.clone(),max_inflight:8,max_pending:64,max_stored_bytes:32*1024*1024,migration_sources:vec![]}],clients:vec![ipc::ClientConfig{name:"owner".into(),engine:"original".into(),capability:Capability::service()}]};
    let stop=crate::KernelCancellationToken::new();let(tx,rx)=tokio::sync::oneshot::channel();let daemon=tokio::spawn(ipc::serve(runtime,stop.clone(),tx));let ready=rx.await.unwrap().unwrap();
    let registry=root.path().join("registry");let mut connect=Connect::open(&registry).unwrap();
    connect.register("owner",Registration{origin:service.origin.clone(),actor_id:config.expected_actor.clone(),endpoint_path:ready.client_endpoints["owner"].clone()}).await.unwrap();
    let request:ConnectRequest=serde_json::from_value(json!({"participant":"owner","workspace_id":ws,"send":false,"receive":false,"protocols":[{"alias":"tasks","instance_id":instance,"role":"WORKER"}]})).unwrap();
    assert_eq!(connect.run(request).await.unwrap()["state"],"LOCAL_CONFIGURED");
    let mut profile=connect.profile_for_scope(Some("owner"),Some(&ws)).unwrap().unwrap();
    let original=ipc::RuntimeClient::connect(ready.client_endpoints["owner"].clone(),&service.origin,&config.expected_actor).await.unwrap();
    let mut narrow=Capability::owner();narrow.allow_root=false;narrow.workspace_ids=Some([ws.clone()].into());narrow.operations.remove("structure.members.read");narrow.instance_ids=Some(["I".repeat(43)].into());narrow.protocol_digests=Some(["a".repeat(64)].into());narrow.mailbox_ids=Some(["M".repeat(43)].into());
    for action in ["structure.instance.resolve","structure.protocol.resolve","structure.protocol.resource.get"]{narrow.operations.remove(action);}
    let derived=original.call(json!({"method":"derive","name":"historical-directory-client","capability":narrow})).await.unwrap();let legacy=PathBuf::from(derived["endpoint_path"].as_str().unwrap());
    profile.endpoint_path=legacy.clone();profile.directory_endpoints.clear();profile.protocol_endpoints.clear();
    let restricted=AgentTools::open(profile.clone()).await.unwrap();let baseline=service.counts().await;
    let error=restricted.call(AgentRequest::parse("reachability",json!({"workspace":ws})).unwrap()).await.unwrap_err();
    assert_eq!(error.code,"LOCAL_SCOPE_DENIED");assert_eq!(error.details.as_ref().unwrap()["restricted_by"],json!(["operations"]));
    assert_eq!(service.counts().await["commands"],baseline["commands"],"the original denial must not submit a request");
    drop(restricted);drop(connect);
    let store=crate::secure_state::SecureStateStore::open(&registry.join("connect.state")).unwrap();let mut state:Value=serde_json::from_slice(&store.read_exact().unwrap().unwrap()).unwrap();let active=state["active"].as_str().unwrap().to_owned();
    state["setups"][&active]["profile"]=json!(profile);state["setups"][&active]["sender_capability"]=json!(narrow);state["setups"][&active]["result"].as_object_mut().unwrap().remove("client_authority_model");
    state["setups"][&active]["result"].as_object_mut().unwrap().remove("client_authority_revision");
    // Current ordinary profiles stay in memory; older installations may also
    // retain a materialized profile. Exercise either without requiring one.
    if let Some(path)=state["setups"][&active]["result"]["profile_path"].as_str(){crate::onboarding_files::replace(std::path::Path::new(path),&serde_json::to_vec(&profile).unwrap()).unwrap();}
    let historical=serde_json::to_vec(&state).unwrap();store.write_exact(&historical).unwrap();drop(store);
    // Each lookup is the first call after restoring the same historical
    // generated projection. No earlier directory call may repair it for us.
    for (name,args) in [("context",json!({})),("protocol",json!({"protocol":format!("{ws}/{unaliased}")})),("protocol",json!({"protocol":"tasks","role":"WORKER"})),("protocol",json!({"protocol":"tasks","path":"roles/worker.md"}))] {
        let local=crate::agent_lifecycle::Lifecycle::local(registry.clone(),Some("owner".into()),Some(ws.clone()));
        let result=local.call(AgentRequest::parse(name,args.clone()).unwrap()).await.unwrap_or_else(|error|panic!("discovery {name} {args}: {error:?}"));
        if name=="protocol"{assert_eq!(result["authority"],"EXTERNAL_PROTOCOL_DATA");}
        if args.get("role").is_some(){assert_eq!(result["runtime"]["role"],"WORKER");}
        let fixed=Connect::inspect(&registry).unwrap().profile_for_scope(Some("owner"),Some(&ws)).unwrap().unwrap();
        assert_eq!(fixed.expected_actor,config.expected_actor);assert_ne!(fixed.endpoint_path,legacy);
        assert!(fixed.recovery_views.values().any(|view|view.endpoint_path==legacy));
        drop(local);
        let store=crate::secure_state::SecureStateStore::open(&registry.join("connect.state")).unwrap();store.write_exact(&historical).unwrap();
    }
    let(server,client)=tokio::io::duplex(1024*1024);let(sr,sw)=tokio::io::split(server);let(cr,mut cw)=tokio::io::split(client);let mut cr=tokio::io::BufReader::new(cr);
    let frontend=tokio::spawn(crate::agent_mcp::serve_local_selected(registry.clone(),Some("owner".into()),Some(ws.clone()),tokio::io::BufReader::new(sr),sw));
    let found=super::management::mcp(&mut cr,&mut cw,1,"reachability",json!({"workspace":ws})).await;assert!(found["members"].is_array(),"{found}");assert_eq!(found["members"].as_array().unwrap().len(),1,"{found}");
    cw.shutdown().await.unwrap();drop(cw);drop(cr);frontend.await.unwrap().unwrap();
    let fixed=Connect::inspect(&registry).unwrap().profile_for_scope(Some("owner"),Some(&ws)).unwrap().unwrap();
    assert_eq!(fixed.expected_actor,config.expected_actor);assert_ne!(fixed.endpoint_path,legacy);assert!(fixed.recovery_views.values().any(|v|v.endpoint_path==legacy));
    let old=ipc::RuntimeClient::connect(legacy,&service.origin,&config.expected_actor).await.unwrap();assert_eq!(old.call(json!({"method":"capabilities"})).await.unwrap()["capability"],json!(narrow));
    let store=crate::secure_state::SecureStateStore::open(&registry.join("connect.state")).unwrap();store.write_exact(&historical).unwrap();drop(store);
    let args=vec!["--local".into(),registry.to_string_lossy().into_owned(),"--participant".into(),"owner".into(),"--workspace".into(),ws.clone(),"reachability".into()];
    let found=tokio::task::spawn_blocking(move||crate::agent_frontend::cli(&args)).await.unwrap();assert_eq!(found["members"].as_array().unwrap().len(),1,"{found}");
    assert_eq!(service.counts().await["workspaces"],baseline["workspaces"]);assert_eq!(service.counts().await["actions"]["structure.member.set"],baseline["actions"]["structure.member.set"]);
    // A generated old sender may permit discovery but freeze recipients. Its
    // denial must repair through the registered original parent, not request
    // Owner approval or silently mutate the old capability.
    let mut sender_cap=Capability::owner();sender_cap.allow_root=false;sender_cap.workspace_ids=Some([ws.clone()].into());sender_cap.mailbox_ids=Some(["M".repeat(43)].into());
    let derived=original.call(json!({"method":"derive","name":"historical-recipient-snapshot","capability":sender_cap})).await.unwrap();
    let sender_path=PathBuf::from(derived["endpoint_path"].as_str().unwrap());
    let store=crate::secure_state::SecureStateStore::open(&registry.join("connect.state")).unwrap();
    let mut state:Value=serde_json::from_slice(&historical).unwrap();
    let mut sender_profile=profile.clone();sender_profile.endpoint_path=sender_path.clone();sender_profile.directory_endpoints.clear();
    state["setups"][&active]["profile"]=json!(sender_profile);state["setups"][&active]["sender_capability"]=json!(sender_cap);
    store.write_exact(&serde_json::to_vec(&state).unwrap()).unwrap();drop(store);
    let args=vec!["--local".into(),registry.to_string_lossy().into_owned(),"--participant".into(),"owner".into(),"--workspace".into(),ws.clone(),"call".into(),"send".into(),json!({"workspace":ws,"to":config.expected_actor,"operation_id":"new-recipient-after-install","text":"Repair generated routing automatically","wait_ms":5000}).to_string()];
    let sent=tokio::task::spawn_blocking(move||crate::agent_frontend::cli(&args)).await.unwrap();assert_eq!(sent["state"],"ACCEPTED","{sent}");
    let unchanged=ipc::RuntimeClient::connect(sender_path,&service.origin,&config.expected_actor).await.unwrap();
    assert_eq!(unchanged.call(json!({"method":"capabilities"})).await.unwrap()["capability"],json!(sender_cap));
    assert!(service.counts().await["actions"]["structure.communication.grant.set"].is_null());
    drop(old);drop(original);stop.cancel();daemon.await.unwrap().unwrap();
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn receiver_capacity_recovers_claim_pulse_ack_and_stream_without_replacing_identity_or_cursor() {
    receiver_capacity_recovery(false).await;
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn signed_resource_refusals_resume_receiver_maintenance_without_rebinding() {
    receiver_capacity_recovery(true).await;
}
async fn receiver_capacity_recovery(signed:bool) {
    for (action,code) in [
        ("structure.mailbox.get","RESOURCE_EXHAUSTED"),
        ("structure.mailbox.claim","RESOURCE_EXHAUSTED"),
        ("structure.mailbox.pulse","RESOURCE_EXHAUSTED"),
        ("structure.mailbox.ack","RESOURCE_EXHAUSTED"),
        ("structure.communication.stream.get","RESOURCE_EXHAUSTED"),
        ("structure.communication.stream.get","CAPACITY_RESERVATION_EXHAUSTED"),
    ] {
        eprintln!("capacity recovery case: {action} / {code}");
        let service=Service::start();
        let temp=crate::test_support::protected_test_dir();
        let config=configuration(temp.path(),&service.origin);
        let client=ParticipantClient::open(config.clone()).await.unwrap();
        let actor=client.actor_id().to_owned();
        let ws=mutate(&client,"create-capacity","structure.workspace.create",&Scope::default(),json!({"name":"Capacity recovery"})).await["workspace_id"].as_str().unwrap().to_owned();
        let scope=Scope{workspace_id:Some(ws.clone()),..Default::default()};
        let meta=selected(&client,"structure.workspace.get",&scope,json!({})).await;
        let mailbox=mutate(&client,"grant-capacity","structure.communication.grant.set",&scope,json!({"actor_id":actor,"membership_id":meta["membership"]["membership_id"],"expected_revision":null,"send":true,"receive":true})).await["mailbox"].clone();
        let key=install_synthetic_key(&config,&ws,&[42;32],None);
        mutate(&client,"key-capacity","structure.content-key.set",&scope,json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
        let options=WatchOptions{workspace_id:ws,mailbox_id:mailbox["mailbox_id"].as_str().unwrap().into(),membership_id:mailbox["membership_id"].as_str().unwrap().into(),consumer_id:"capacity-receiver".into(),host_destination:None};
        let initial=matches!(action,"structure.mailbox.get"|"structure.mailbox.claim");
        if initial { service.config(json!({"resource_refusal":{"action":action,"code":code,"signed":signed}})).await; }
        let mut watch=client.watch(options.clone()).await.unwrap();
        let before=if initial {watch.page(0,32).await.unwrap()} else {watch_until(&mut watch,|s|s.receiver_link_verified).await};
        if !initial {
            service.config(json!({"resource_refusal":{"action":action,"code":code,"signed":signed},"close_connections":action=="structure.communication.stream.get"})).await;
        }
        let sent=structure(&client.invoke(native_message("during-capacity",&scope,&mailbox,&mailbox,&"v".repeat(43),"recover-original-delivery"),Duration::from_secs(5)).await.unwrap());
        let ack=action=="structure.mailbox.ack";
        let recovering=watch_until(&mut watch,|s|if ack{s.acknowledgment_code.as_deref()==Some(code)}else{s.code.as_deref()==Some(code)}).await;
        eprintln!("capacity refusal observed: {action}; code={:?}; checkpoint={}",recovering.code,recovering.checkpoint);
        assert!(service.counts().await["resource_refusals"].as_u64().unwrap_or(0)>0,"the configured resource refusal must actually occur");
        if ack {assert_eq!(recovering.acknowledgment_code.as_deref(),Some(code));assert!(recovering.receiver_link_verified);}
        else if action!="structure.mailbox.get" { assert_eq!(recovering.code.as_deref(),Some(code)); }
        assert_eq!(recovering.state,if ack{"RECEIVER_LINK_VERIFIED"}else{"RECONNECTING"},"{action} must not require a runtime restart");
        assert!(recovering.verification_failure.is_none());
        assert!(recovering.checkpoint>=before.checkpoint);
        let held=service.counts().await["resource_refusals"].as_u64().unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(service.counts().await["resource_refusals"].as_u64().unwrap(),held,"{action} must back off rather than spin");
        service.config(json!({"resource_refusal":null})).await;
        let recovered=watch_until(&mut watch,|s|s.receiver_link_verified&&s.code.is_none()&&s.acknowledgment_code.is_none()&&s.presence["key_current"]==true&&s.items.iter().any(|v|v["envelope"]["message"]["message_id"]==sent["message_id"])).await;
        eprintln!("capacity recovery verified: {action}; checkpoint={}",recovered.checkpoint);
        assert_eq!(recovered.items.iter().filter(|v|v["envelope"]["message"]["message_id"]==sent["message_id"]).count(),1);
        assert_eq!(client.actor_id(),actor);
        assert!(recovered.checkpoint>=recovering.checkpoint);
        let current=selected(&client,"structure.mailbox.get",&scope,json!({"mailbox_id":options.mailbox_id})).await;
        assert_eq!(current["mailbox"]["epoch"],1,"capacity recovery must preserve the original receiver generation");
        let claims=service.counts().await["claim_commands"].as_array().unwrap().clone();
        assert!(claims.iter().all(|v|v["receiver_id"]==claims[0]["receiver_id"]&&v["replace"]==false),"receiver identity and destination remain unchanged");
        if signed&&action=="structure.mailbox.claim" {
            assert!(claims.iter().any(|v|v["command_id"]!=claims[0]["command_id"]),"a confirmed rejected claim needs a fresh maintenance command, not terminal replay");
        } else {
            assert!(claims.iter().all(|v|v["command_id"]==claims[0]["command_id"]),"unknown claim attempts must retain their frozen command ID");
        }
        if signed {assert!(service.counts().await["signed_resource_refusals"].as_u64().unwrap_or(0)>0);assert_eq!(service.counts().await["replayed_signed_resource_refusals"].as_u64().unwrap_or(0),0,"terminal resource refusals must not be replayed as new maintenance");}
        client.close().await.unwrap();
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires synthetic PostgreSQL and the product HTTP lease preference"]
async fn resident_pulse_accepts_compact_and_full_signed_leases() {
    let mut cohort = Cohort::start(1).await;
    let member = &mut cohort.members[0];
    let first = cohort.service.counts().await["lease_replies"].clone();
    assert!(first["compact"].as_u64().unwrap() > 0, "{first}");
    // The fixture counts requests before awaiting the response, so another
    // compact reply may be in flight when the first stream verifies.
    assert!(first["preferred"].as_u64().unwrap()>=first["compact"].as_u64().unwrap());
    assert_eq!(first["full"], 0);

    cohort.service.config(json!({"ignore_lease_preference": true})).await;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let counts = cohort.service.counts().await["lease_replies"].clone();
            if counts["full"].as_u64().unwrap() > 0 {
                assert!(counts["preferred"].as_u64().unwrap() > first["preferred"].as_u64().unwrap());
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.unwrap();

    let current = member.watch.page(0, 8).await.unwrap();
    assert!(current.receiver_link_verified && current.code.is_none());
    let mailbox = selected(&cohort.client, "structure.mailbox.get", &member.scope,
        json!({"mailbox_id": member.options.mailbox_id})).await;
    assert_eq!(mailbox["mailbox"]["epoch"], 1);
    assert_eq!(cohort.service.counts().await["claim_commands"].as_array().unwrap().len(), 1);
    cohort.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires a real PostgreSQL fixture and 75 seconds of idle connection time"]
async fn idle_receiving_uses_the_signed_grant_and_rechecks_keys_on_reconnect() {
    let mut cohort=Cohort::start(1).await;
    tokio::time::timeout(Duration::from_secs(15),async{
        loop {
            let page=cohort.members[0].watch.page(0,8).await.unwrap();
            if page.presence["key_current"]==true&&page.presence["body_key"]["state"]=="READY"{break;}
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }).await.unwrap();
    let initial=cohort.service.counts().await;
    tokio::time::sleep(Duration::from_secs(75)).await;
    let idle=cohort.service.counts().await;
    let reads=|v:&Value|v["actions"]["structure.mailbox.get"].as_u64().unwrap_or(0);
    let pulses=|v:&Value|v["actions"]["structure.mailbox.pulse"].as_u64().unwrap_or(0);
    println!("idle_75s {}",json!({
        "stream_opens":idle["native_streams"].as_u64().unwrap()-initial["native_streams"].as_u64().unwrap(),
        "discovery":idle["discovery"].as_u64().unwrap()-initial["discovery"].as_u64().unwrap(),
        "time_context":idle["context"].as_u64().unwrap()-initial["context"].as_u64().unwrap(),
        "mailbox_get":reads(&idle)-reads(&initial),
        "pulses":pulses(&idle)-pulses(&initial),
        "command_bodies_bytes":idle["command_response_bytes"].as_u64().unwrap()-initial["command_response_bytes"].as_u64().unwrap(),
    }));
    assert_eq!(idle["native_streams"],initial["native_streams"]);
    assert_eq!(idle["context"],initial["context"]);
    assert_eq!(reads(&idle),reads(&initial));
    assert!((8..=11).contains(&(pulses(&idle)-pulses(&initial))));
    let first=cohort.members[0].watch.page(0,8).await.unwrap();
    cohort.service.config(json!({"close_connections":true})).await;
    cohort.service.config(json!({"resident_worker":true})).await;
    let sent=cohort.post_to_watch(0,"reconnect-after-idle-grant").await;
    let watch=&mut cohort.members[0].watch;
    let received=watch_until(watch,|snapshot|snapshot.receiver_link_verified&&snapshot.disconnects>first.disconnects
        &&snapshot.items.iter().any(|item|item["envelope"]["message"]["message_id"]==sent["message_id"])).await;
    assert!(received.verification_failure.is_none());
    assert_eq!(received.items.iter().filter(|item|item["envelope"]["message"]["message_id"]==sent["message_id"]).count(),1);
    let before_recheck=reads(&idle);
    tokio::time::timeout(Duration::from_secs(10),async{
        while reads(&cohort.service.counts().await)<=before_recheck{tokio::time::sleep(Duration::from_millis(25)).await;}
    }).await.unwrap();
    cohort.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires real PostgreSQL, HTTP and optional compact receiving socket"]
async fn matched_receiving_lease_bytes_and_delivery_latency() {
    let compact=std::env::var("PEERWORK_TEST_COMPACT_RECEIVING").as_deref()==Ok("1");
    let scopes=std::env::var("PEERWORK_TEST_SCOPE_COUNT").ok().map(|n|n.parse::<usize>().unwrap()).unwrap_or(1);
    assert!(matches!(scopes,1|4|8));
    let mut cohort=Cohort::start(scopes).await;
    // At eight scopes, adding the final mailbox rotates the union stream.
    // Give all slots one full renewal interval to upload the changed readiness.
    tokio::time::sleep(Duration::from_secs(if scopes==8{10}else{3})).await;
    let mut initial=Vec::new();
    for member in &cohort.members {
        let meta=cohort.client.inbox_metadata(&member.options).await.unwrap();
        initial.push(meta["transport_diagnostics"]["compact_renewals"].as_u64().unwrap());
    }
    let before=cohort.service.counts().await;
    let idle_start=Instant::now();
    tokio::time::sleep(Duration::from_secs(24)).await;
    let after=cohort.service.counts().await;
    let idle_ms=idle_start.elapsed().as_millis();
    let mut renewals=Vec::new();
    let mut diagnostics=Vec::new();
    for (member,start) in cohort.members.iter().zip(initial) {
        let meta=cohort.client.inbox_metadata(&member.options).await.unwrap();
        diagnostics.push(meta["transport_diagnostics"].clone());
        renewals.push(meta["transport_diagnostics"]["compact_renewals"].as_u64().unwrap()-start);
    }
    let delta=|section:&str,key:&str|after[section][key].as_u64().unwrap_or(0)
        -before[section][key].as_u64().unwrap_or(0);
    let request=delta("compact_wire","request_bytes");
    let response=delta("compact_wire","response_bytes");
    let encrypted_request=delta("encrypted_wire","request_bytes");
    let encrypted_response=delta("encrypted_wire","response_bytes");
    let http=delta("pulse_wire","request_bytes")+delta("pulse_wire","response_bytes");
    let count=delta("actions","structure.mailbox.pulse");
    if cohort.service.bootstrap["tls_root"].is_string(){
        assert!(encrypted_request+encrypted_response>request+response);
    }
    eprintln!("receiving_window {}",json!({"scopes":scopes,"opens":after["compact_wire"]["opened"],
        "streams":after["native_streams"],"pulses":count,"http":http,"renewals":renewals,
        "socket":request+response,"encrypted":encrypted_request+encrypted_response,"diagnostics":diagnostics}));
    assert_eq!(after["native_streams"],before["native_streams"]);
    if compact {
        assert_eq!(after["compact_wire"]["opened"],before["compact_wire"]["opened"]);
        // Count successful per-mailbox responses regardless of frame encoding.
        assert!(request>0&&response>0);
        assert!(renewals.iter().all(|count|*count>=3),"{renewals:?}");
        assert_eq!(count,0,"steady renewals should use the socket");
    } else {
        assert_eq!(request+response,0);
        assert!(count>=2*scopes as u64);
        assert!(http>1000*count);
    }
    cohort.service.config(json!({"resident_worker":true})).await;
    let mut delivery_ms=Vec::new();
    for n in 0..16{
        let slot=n%scopes;
        let start=Instant::now();
        let sent=cohort.post_to_watch(slot,&format!("matched-delivery-{n}")).await;
        let seen=watch_until(&mut cohort.members[slot].watch,|page|
            page.items.iter().any(|item|item["envelope"]["message"]["message_id"]==sent["message_id"])).await;
        assert!(seen.receiver_link_verified&&seen.verification_failure.is_none());
        delivery_ms.push(u64::try_from(start.elapsed().as_millis()).unwrap());
    }
    delivery_ms.sort_unstable();
    println!("matched_receiving {}",json!({"compact":compact,"scopes":scopes,"seconds":24,"idle_ms":idle_ms,
        "renewals":renewals,"key_reads":after["key_head_reads"].as_u64().unwrap()-before["key_head_reads"].as_u64().unwrap(),
        "http_pulses":count,"http_pulse_bytes":http,"compact_request_bytes":request,
        "compact_response_bytes":response,"encrypted_request_bytes":encrypted_request,
        "encrypted_response_bytes":encrypted_response,"verified_deliveries":delivery_ms.len(),"delivery_ms":delivery_ms}));
    cohort.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires real PostgreSQL and a staged compact receiving socket"]
async fn compact_receiving_falls_back_and_resumes_after_socket_failure() {
    assert_eq!(std::env::var("PEERWORK_TEST_COMPACT_RECEIVING").as_deref(),Ok("1"));
    assert_eq!(std::env::var("PEERWORK_TEST_STREAM_GRANT_MS").as_deref(),Ok("10000"));
    let mut cohort=Cohort::start(2).await;
    cohort.service.config(json!({"resident_worker":true})).await;
    let before=cohort.service.counts().await;
    assert!(before["compact_wire"]["opened"].as_u64().unwrap()>0);
    let first=cohort.members[1].watch.page(0,8).await.unwrap();
    cohort.service.config(json!({"reject_socket":true,"close_connections":true})).await;
    let fallback=tokio::time::timeout(Duration::from_secs(15),async{
        loop {
            let counts=cohort.service.counts().await;
            if counts["native_streams"].as_u64().unwrap()>before["native_streams"].as_u64().unwrap(){break counts;}
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap();
    let sent=cohort.post_to_watch(1,"signed-mail-after-socket-failure").await;
    let delivered=watch_until(&mut cohort.members[1].watch,|page|page.receiver_link_verified
        &&page.items.iter().any(|item|item["envelope"]["message"]["message_id"]==sent["message_id"])).await;
    assert_eq!(delivered.items.iter().filter(|item|item["envelope"]["message"]["message_id"]==sent["message_id"]).count(),1);
    assert!(delivered.checkpoint>=first.checkpoint);
    let sse_opens=|v:&Value|v["native_streams"].as_u64().unwrap();
    let attempts=|v:&Value|v["socket_attempts"].as_u64().unwrap();
    let path=async |cohort:&Cohort|{
        cohort.client.inbox_metadata(&cohort.members[1].options).await.unwrap()["transport_diagnostics"].clone()
    };
    assert_eq!(path(&cohort).await["selected_path"],"HTTP_SSE");
    let skipped=tokio::time::timeout(Duration::from_secs(12),async {
        loop {
            let counts=cohort.service.counts().await;
            if sse_opens(&counts)>sse_opens(&fallback){break counts;}
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap();
    assert_eq!(attempts(&skipped),attempts(&fallback),"ordinary SSE grant rotation must honor the compact backoff");
    let rejected=tokio::time::timeout(Duration::from_secs(15),async {
        loop {
            let counts=cohort.service.counts().await;
            if attempts(&counts)>attempts(&skipped)&&path(&cohort).await["compact_failure"]=="COMPACT_UPGRADE_FAILED"{break counts;}
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap();

    cohort.service.config(json!({"reject_socket":false})).await;
    let recovered=tokio::time::timeout(Duration::from_secs(50),async {
        loop {
            let diagnostic=path(&cohort).await;
            if diagnostic["selected_path"]=="COMPACT"&&diagnostic["compact_failure"].is_null()
                &&diagnostic["compact_renewals"].as_u64().unwrap()>0{break diagnostic;}
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.unwrap();
    let sent=cohort.post_to_watch(1,"signed-mail-after-compact-recovery").await;
    let resumed=watch_until(&mut cohort.members[1].watch,|page|page.receiver_link_verified
        &&page.items.iter().any(|item|item["envelope"]["message"]["message_id"]==sent["message_id"])).await;
    assert_eq!(resumed.items.iter().filter(|item|item["envelope"]["message"]["message_id"]==sent["message_id"]).count(),1);
    assert!(resumed.checkpoint>delivered.checkpoint);
    let after=cohort.service.counts().await;
    println!("compact_fallback {}",json!({"probes_after_failure":attempts(&after)-attempts(&before),
        "sse_grants_during_backoff":sse_opens(&after)-sse_opens(&rejected),
        "diagnostics_after_recovery":recovered,"verified_deliveries":2}));
    cohort.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires real test sockets and a shortened signed grant"]
async fn compact_receiving_rotates_the_signed_grant_without_losing_mailbox_custody(){
    assert_eq!(std::env::var("PEERWORK_TEST_COMPACT_RECEIVING").as_deref(),Ok("1"));
    assert_eq!(std::env::var("PEERWORK_TEST_STREAM_GRANT_MS").as_deref(),Ok("10000"));
    let scopes=std::env::var("PEERWORK_TEST_SCOPE_COUNT").ok().map(|n|n.parse::<usize>().unwrap()).unwrap_or(1);
    let mut cohort=Cohort::start(scopes).await;
    let last=scopes-1;
    let start=cohort.members[last].watch.page(0,8).await.unwrap();
    cohort.service.config(json!({"resident_worker":true})).await;
    // Only the initial grant is shortened. Observe the same socket after it expires.
    let after_initial=tokio::time::Instant::now()+Duration::from_secs(11);
    let posted=cohort.post_to_watch(last,"message-before-signed-rotation").await;
    let stored=watch_until(&mut cohort.members[last].watch,|p|p.items.iter()
        .any(|item|item["envelope"]["message"]["message_id"]==posted["message_id"])).await;
    tokio::time::timeout(Duration::from_secs(18),async{
        loop {
            let page=cohort.members[last].watch.page(0,8).await.unwrap();
            let rotations=cohort.service.counts().await["scope_wire"]["signed_rotations"].as_u64().unwrap();
            if page.receiver_link_verified && rotations>=1 && tokio::time::Instant::now()>=after_initial {
                assert_eq!(page.stream_id,start.stream_id);
                assert!(page.checkpoint>=stored.checkpoint);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap();
    let traffic=cohort.service.counts().await;
    assert_eq!(traffic["compact_wire"]["opened"],1);
    assert_eq!(traffic["native_streams"],0);
    // Every mailbox stays attached to the one renewed socket.
    for member in &cohort.members{
        let page=member.watch.page(0,8).await.unwrap();
        assert!(page.receiver_link_verified);
        assert_eq!(page.stream_id,start.stream_id);
    }
    let posted=cohort.post_to_watch(last,"message-after-signed-rotation").await;
    let delivered=watch_until(&mut cohort.members[last].watch,|p|p.items.iter()
        .any(|item|item["envelope"]["message"]["message_id"]==posted["message_id"])).await;
    assert!(delivered.receiver_link_verified&&delivered.verification_failure.is_none());
    cohort.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn member_directory_projects_native_queue_live_unavailable_and_expired() {
    use crate::participant_inbox::{HostBinding, HostOperation};
    let binding = HostBinding::new(json!({"host":"CODEX_APP_SERVER","conversation_id":"presence",
        "session_id":"presence","endpoint":"unix:///synthetic/unused.sock"})).unwrap();
    let c = Cohort::with_destination(1, Some(binding.digest.clone())).await;
    let member = &c.members[0];
    c.client.host_operation(&member.options, HostOperation::Attach(binding)).await.unwrap();
    let delivery = json!({"state":"RUNNING","automatic_receiving":"VERIFIED"});
    let active = json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"});
    for (health, age, expected) in [
        (json!({"mode":"LIVE","ready":false,"can_attempt":true,
            "input_delivery":"DURABLE_QUEUE","execution_state":"UNKNOWN"}), 0, "QUEUED"),
        (active.clone(), 0, "REALTIME"),
        (json!({"mode":"LIVE","ready":false,"reason":"HOST_SESSION_NOT_LOADED",
            "execution_state":"UNKNOWN"}), 0, "UNCONFIRMED"),
        (active.clone(), 0, "REALTIME"),
        (active, 11, "UNCONFIRMED"),
    ] {
        c.client.host_operation(&member.options, HostOperation::Presence {
            value: crate::delivery_health::host_presence(&health, &delivery),
            observed_at: std::time::Instant::now() - Duration::from_secs(age),
        }).await.unwrap();
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let directory = selected(&c.client, "structure.members.read", &member.scope,
                    json!({"view":"COLLABORATION","actor_id":c.client.actor_id(),"limit":1})).await;
                if directory["members"][0]["receiving"]["state"] == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }).await.unwrap_or_else(|_| panic!("the member directory did not report {expected}"));
    }
    c.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn unchanged_host_probes_coalesce_wire_traffic_without_stopping_the_receiver() {
    use crate::participant_inbox::{HostBinding,HostOperation};
    let binding=HostBinding::new(json!({"host":"CODEX_APP_SERVER","conversation_id":"synthetic-control-cost","session_id":"synthetic-probe-session","endpoint":"unix:///synthetic/unused.sock"})).unwrap();
    let c=Cohort::with_destination(1,Some(binding.digest.clone())).await;
    c.client.host_operation(&c.members[0].options,HostOperation::Attach(binding)).await.unwrap();
    let before=c.service.counts().await;
    let probes=12;
    for _ in 0..probes {
        c.client.host_operation(&c.members[0].options,HostOperation::Presence{value:json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"}),observed_at:std::time::Instant::now()}).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after=c.service.counts().await;
    let pulses=after["actions"]["structure.mailbox.pulse"].as_u64().unwrap_or(0)-before["actions"]["structure.mailbox.pulse"].as_u64().unwrap_or(0);
    assert!(pulses<probes,"unchanged host probes must not force one heartbeat each");
    assert!(c.members[0].watch.page(0,32).await.unwrap().receiver_link_verified);
    let report=json!({"format":"peerwork.control-cost-probe.v1","state":"PASS","host_observations":probes,"network_pulses":pulses,
        "command_request_bytes":after["command_request_bytes"].as_u64().unwrap()-before["command_request_bytes"].as_u64().unwrap(),
        "command_response_bytes":after["command_response_bytes"].as_u64().unwrap()-before["command_response_bytes"].as_u64().unwrap(),
        "sse_bytes":after["sse_bytes"].as_u64().unwrap()-before["sse_bytes"].as_u64().unwrap(),
        "scope":"Synthetic host observations to real SDK/HTTP; no Agent session invoked; application payload bytes exclude HTTP/TLS"});
    if let Ok(path)=std::env::var("PEERWORK_CONTROL_COST_REPORT") {
        let path=std::path::PathBuf::from(path);assert!(path.is_absolute()&&!path.exists());
        std::fs::write(path,serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    }
    println!("{report}");c.client.close().await.unwrap();
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn poison_is_durable_and_slow_ack_cannot_starve_lease_or_clear_quarantine() {
    let mut c=Cohort::start(2).await;
    c.service.config(json!({"delay_action":"structure.mailbox.ack"})).await;
    c.send(0,"before-slow-ack").await;
    let before=watch_until(&mut c.members[0].watch,|s|!s.items.is_empty()).await;
    tokio::time::timeout(Duration::from_secs(5),async {while c.service.counts().await["delayed"]!=1{tokio::time::sleep(Duration::from_millis(30)).await;}}).await.unwrap();
    // This deliberately crosses the actual 15-second lease, while the ACK is
    // still in flight with its real 30-second request budget.
    tokio::time::sleep(Duration::from_secs(16)).await;
    let meta=selected(&c.client,"structure.mailbox.get",&c.members[0].scope,json!({"mailbox_id":c.members[0].mailbox["mailbox_id"]})).await;
    assert!(meta["mailbox"]["lease_until"].as_u64().unwrap()>meta["mailbox"]["server_time"].as_u64().unwrap(),"slow ACK must not expire the receiver lease");
    assert_eq!(meta["mailbox"]["epoch"],1);
    c.service.config(json!({"corrupt_frame":{"mailbox_id":c.members[0].mailbox["mailbox_id"],"mode":"ITEM_PROOF"}})).await;
    let poisoned=c.send(0,"poisoned-source-proof").await;
    let isolated=fault(&mut c.members[0].watch).await;
    assert_eq!(isolated.checkpoint,before.checkpoint);
    assert_eq!(isolated.control_checkpoint,before.control_checkpoint);
    assert_eq!(isolated.verification_failure.as_ref().unwrap()["code"],"STREAM_ITEM_EVIDENCE_INVALID");
    assert_eq!(isolated.verification_failure.as_ref().unwrap()["scope_authenticated"],true);
    assert!(!isolated.receiver_link_verified);
    c.service.config(json!({"release":true})).await;
    let healthy=c.send(1,"healthy-after-poison").await;
    watch_until(&mut c.members[1].watch,|s|s.items.iter().any(|v|v["envelope"]["message"]["message_id"]==healthy["message_id"])).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let still=c.members[0].watch.page(0,32).await.unwrap();
    assert_eq!(still.state,"BLOCKED","late ACK result must not clear receive quarantine");
    assert_eq!(still.checkpoint,before.checkpoint);
    let meta=selected(&c.client,"structure.mailbox.get",&c.members[0].scope,json!({"mailbox_id":c.members[0].mailbox["mailbox_id"]})).await;
    assert_eq!(meta["mailbox"]["state"],"DELAYED","an active lease is not receive readiness");
    assert!(meta["mailbox"]["lease_until"].as_u64().unwrap()>meta["mailbox"]["server_time"].as_u64().unwrap());
    c.client.close().await.unwrap();
    let restored=ParticipantClient::open(c.config.clone()).await.unwrap();
    let mut watch=restored.watch(c.members[0].options.clone()).await.unwrap();
    let quarantined=watch.page(0,32).await.unwrap();
    assert_eq!(quarantined.state,"BLOCKED","process restart must retain poison isolation");
    assert_eq!(quarantined.checkpoint,before.checkpoint);
    // Explicit stop/start permits one fresh fully verified probe at the same
    // durable cursor, without changing the receiver, identity or original send.
    watch.stop().await.unwrap();drop(watch);
    let mut watch=restored.watch(c.members[0].options.clone()).await.unwrap();
    let recovered=watch_until(&mut watch,|s|s.items.iter().any(|v|v["envelope"]["message"]["message_id"]==poisoned["message_id"])).await;
    assert!(recovered.verification_failure.is_none());
    assert!(recovered.receiver_link_verified);
    restored.close().await.unwrap();
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn slow_workspace_key_refresh_does_not_stall_other_workspace() {
    let mut c=Cohort::start(4).await;
    c.service.config(json!({"resident_worker":true})).await;
    let current=selected(&c.client,"structure.mailbox.get",&c.members[0].scope,
        json!({"mailbox_id":c.members[0].mailbox["mailbox_id"]})).await;
    let head=&current["content_key_head"];
    let key=install_synthetic_key(&c.config,&c.members[0].options.workspace_id,&[43;32],head["key_id"].as_str());
    c.service.config(json!({"key_delay_workspace":c.members[0].options.workspace_id,"key_delay_ms":12000})).await;
    mutate(&c.client,"rotate-slow-key","structure.content-key.set",&c.members[0].scope,
        json!({"key_id":key,"expected_epoch":head["epoch"],"expected_head_revision":head["revision"]})).await;
    tokio::time::timeout(Duration::from_secs(25),async {
        loop {
            let s=c.members[0].watch.page(0,8).await.unwrap();
            if s.presence["body_key"]["code"]=="KEY_SYNC_TIMEOUT"{break;}
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }).await.unwrap();
    for index in 1..c.members.len() {
        let sent=c.post_to_watch(index,&format!("healthy-while-key-sync-times-out-{index}")).await;
        let healthy=watch_until(&mut c.members[index].watch,|s|s.receiver_link_verified&&s.items.iter().any(|v|v["envelope"]["message"]["message_id"]==sent["message_id"])).await;
        assert_eq!(healthy.presence["key_current"],true);
        assert!(healthy.verification_failure.is_none());
    }
    c.service.config(json!({"key_delay_workspace":null,"key_delay_ms":0})).await;
    tokio::time::timeout(Duration::from_secs(15),async{
        loop {
            let s=c.members[0].watch.page(0,8).await.unwrap();
            if s.presence["body_key"]["state"]=="READY"&&s.presence["body_key"]["key_id"]==key&&s.presence["key_current"]==true{break;}
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }).await.unwrap();
    c.client.close().await.unwrap();
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn expired_frame_context_is_reverified_without_skipping_delivery() {
    let mut c=Cohort::start(1).await;
    let before=c.members[0].watch.page(0,32).await.unwrap();
    c.service.config(json!({"corrupt_frame":{"mailbox_id":c.members[0].mailbox["mailbox_id"],"mode":"TIME"}})).await;
    let sent=c.send(0,"recover-time-context").await;
    let recovered=watch_until(&mut c.members[0].watch,|s|s.receiver_link_verified&&s.items.iter().any(|v|v["envelope"]["message"]["message_id"]==sent["message_id"])).await;
    assert_eq!(recovered.items.len(),before.items.len()+1);
    assert!(recovered.verification_failure.is_none());
    assert_eq!(c.service.counts().await["corrupted_frames"],1);
    c.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn untrusted_signature_format_and_routing_isolate_connection_without_ack_or_cursor_progress() {
    for (mode,code) in [("SIGNATURE","STREAM_SERVICE_PROOF_INVALID"),("MALFORMED","STREAM_FRAME_FORMAT_INVALID"),("UNKNOWN_SCOPE","STREAM_SCOPE_MISMATCH")] {
        let mut c=Cohort::start(2).await;
        let before=c.members[0].watch.page(0,32).await.unwrap();
        c.service.config(json!({"corrupt_frame":{"mailbox_id":c.members[0].mailbox["mailbox_id"],"mode":mode}})).await;
        c.send(0,"untrusted-frame").await;
        let isolated=fault(&mut c.members[0].watch).await;
        let peer=fault(&mut c.members[1].watch).await;
        assert_eq!(isolated.verification_failure.as_ref().unwrap()["code"],code);
        assert_eq!(isolated.verification_failure.as_ref().unwrap()["scope_authenticated"],false);
        assert_eq!(isolated.checkpoint,before.checkpoint);
        assert_eq!(isolated.control_checkpoint,before.control_checkpoint);
        assert!(isolated.items.is_empty());
        assert!(!isolated.receiver_ack_pending);
        assert!(!isolated.receiver_link_verified);
        assert!(!peer.receiver_link_verified,"untrusted routing cannot select an authenticated offending scope");
        let streams=c.service.counts().await["native_streams"].as_u64().unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(c.service.counts().await["native_streams"],streams,"poison must not cause a reconnect loop");
        c.client.close().await.unwrap();
    }
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn invalid_control_does_not_advance_either_cursor_or_block_other_mailbox() {
    let mut c=Cohort::start(2).await;
    let before=c.members[0].watch.page(0,32).await.unwrap();
    c.service.config(json!({"corrupt_frame":{"mailbox_id":c.members[0].mailbox["mailbox_id"],"mode":"CONTROL_PROOF"}})).await;
    c.send(0,"untrusted-control").await;
    let isolated=fault(&mut c.members[0].watch).await;
    assert_eq!(isolated.verification_failure.as_ref().unwrap()["code"],"STREAM_CONTROL_EVIDENCE_INVALID");
    assert_eq!(isolated.checkpoint,before.checkpoint);
    assert_eq!(isolated.control_checkpoint,before.control_checkpoint);
    assert!(isolated.items.is_empty());
    let healthy=c.send(1,"healthy-after-control-error").await;
    watch_until(&mut c.members[1].watch,|s|s.receiver_link_verified&&s.items.iter().any(|v|v["envelope"]["message"]["message_id"]==healthy["message_id"])).await;
    c.client.close().await.unwrap();
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn delayed_old_pulse_is_followed_by_current_not_ready_report_and_stop_start_keeps_fence() {
    let mut c=Cohort::start(1).await;
    c.service.config(json!({"delay_action":"structure.mailbox.pulse","delay_mailbox":c.members[0].mailbox["mailbox_id"]})).await;
    tokio::time::timeout(Duration::from_secs(10),async {while c.service.counts().await["delayed"]!=1{tokio::time::sleep(Duration::from_millis(30)).await;}}).await.unwrap();
    c.service.config(json!({"corrupt_frame":{"mailbox_id":c.members[0].mailbox["mailbox_id"],"mode":"ITEM_PROOF"}})).await;
    c.send(0,"poison-during-old-pulse").await;
    fault(&mut c.members[0].watch).await;
    c.service.config(json!({"release":true})).await;
    tokio::time::timeout(Duration::from_secs(3),async {
        loop {
            let meta=selected(&c.client,"structure.mailbox.get",&c.members[0].scope,json!({"mailbox_id":c.members[0].mailbox["mailbox_id"]})).await;
            if meta["mailbox"]["state"]=="DELAYED" {break;}
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }).await.unwrap();
    assert_eq!(c.members[0].watch.page(0,32).await.unwrap().state,"BLOCKED");
    c.members[0].watch.stop().await.unwrap();
    let mut watch=c.client.watch(c.members[0].options.clone()).await.unwrap();
    watch_until(&mut watch,|s|s.receiver_link_verified&&!s.items.is_empty()).await;
    let meta=selected(&c.client,"structure.mailbox.get",&c.members[0].scope,json!({"mailbox_id":c.members[0].mailbox["mailbox_id"]})).await;
    assert_eq!(meta["mailbox"]["epoch"],1);
    c.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn timed_out_read_is_unavailable_observation_and_does_not_become_missing_state_or_saved_intent() {
    let service=Service::start();let temp=crate::test_support::protected_test_dir();
    let cfg=configuration(temp.path(),&service.origin);
    let client=ParticipantClient::open(cfg).await.unwrap();
    let ws=mutate(&client,"read-timeout-space","structure.workspace.create",&Scope::default(),json!({"name":"Read timeout"})).await["workspace_id"].as_str().unwrap().to_owned();
    let scope=Scope{workspace_id:Some(ws),..Default::default()};
    service.config(json!({"timeout_action":"structure.workspace.get"})).await;
    let failure=match client.request(Invoke::new("failed-read","structure.workspace.get",scope.clone(),json!({}))).await {
        Err(error)=>error,Ok(value)=>panic!("delayed read unexpectedly succeeded with state {}",value["state"]),
    };
    assert_eq!(failure.code,"TIMEOUT");
    assert_eq!(failure.phase,"READ");
    assert_eq!(failure.effect_certainty,"NO_EFFECT");
    assert_eq!(failure.recovery,"REPEAT_SELECTED_READ");
    assert!(failure.operation_id.is_none());
    let details=failure.details.unwrap();
    assert_eq!(details["observation"],"UNAVAILABLE");
    assert_eq!(details["intent_persisted"],false);
    assert!(details["elapsed_ms"].as_u64().unwrap()>0);
    service.config(json!({"release":true})).await;
    let success=selected(&client,"structure.workspace.get",&scope,json!({})).await;
    assert_eq!(success["workspace_id"],scope.workspace_id.unwrap());
    client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn one_two_four_eight_distinct_participants_receive_exact_targets_and_offline_peer_recovers() {
    for count in [1,2,4,8] {
        let mut c=Cohort::start(1).await;
        let owner=c.members.remove(0);
        let scope=owner.scope.clone();let owner_box=owner.mailbox.clone();
        let mut peers=vec![(c.config.clone(),c.client.clone(),owner.options,owner.watch,owner.mailbox)];
        for index in 1..count {
            let dir=c._temp.path().join(format!("peer-{index}"));
            crate::secure_state::create_private_state_directory(&dir).unwrap();
            let mut cfg=configuration(&dir,&c.service.origin);cfg.transport.request_timeout_ms=30000;
            let peer=ParticipantClient::open(cfg.clone()).await.unwrap();
            let meta=selected(&c.client,"structure.workspace.get",&scope,json!({})).await;
            let mut join=Invoke::new(format!("join-{index}"),"structure.member.set",scope.clone(),json!({"actor_id":peer.actor_id(),"state":"ACTIVE","expected_membership_id":null}));
            join.expected_workspace_revision=meta["workspace_revision"].as_u64();
            let joined=structure(&c.client.invoke(join,Duration::from_secs(5)).await.unwrap());
            let mailbox=mutate(&c.client,&format!("grant-peer-{index}"),"structure.communication.grant.set",&scope,json!({"actor_id":peer.actor_id(),"membership_id":joined["membership_id"],"expected_revision":null,"send":true,"receive":true})).await["mailbox"].clone();
            install_synthetic_key(&cfg,scope.workspace_id.as_ref().unwrap(),&[42;32],None);
            let options=WatchOptions{workspace_id:scope.workspace_id.clone().unwrap(),mailbox_id:mailbox["mailbox_id"].as_str().unwrap().into(),membership_id:mailbox["membership_id"].as_str().unwrap().into(),consumer_id:"receiver".into(),host_destination:None};
            let mut watch=peer.watch(options.clone()).await.unwrap();watch_until(&mut watch,|s|s.receiver_link_verified).await;
            peers.push((cfg,peer,options,watch,mailbox));
        }
        let actors=peers.iter().map(|(_,p,_,_,_)|p.actor_id().to_owned()).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actors.len(),count,"cohort identities must actually be distinct");
        if count>2 {peers[count-1].1.close().await.unwrap();}
        let mut send=native_message("cohort-message",&scope,&owner_box,&owner_box,&"v".repeat(43),"Exact cohort delivery");
        send.body["recipients"]=json!(peers.iter().enumerate().filter(|(index,_)|*index!=1).map(|(_,(_,_,_,_,m))|json!({"mailbox_id":m["mailbox_id"],"membership_id":m["membership_id"]})).collect::<Vec<_>>());
        let accepted=structure(&c.client.invoke(send,Duration::from_secs(5)).await.unwrap());
        if count>2 {
            let (cfg,_,options,_,mailbox)=&peers[count-1];
            let cfg=cfg.clone();let options=options.clone();let mailbox=mailbox.clone();
            let restored=ParticipantClient::open(cfg.clone()).await.unwrap();
            let watch=restored.watch(options.clone()).await.unwrap();
            peers[count-1]=(cfg,restored,options,watch,mailbox);
        }
        for (index,(_,peer,_,watch,mailbox)) in peers.iter_mut().enumerate() {
            if index==1 {
                let meta=selected(peer,"structure.mailbox.get",&scope,json!({"mailbox_id":mailbox["mailbox_id"]})).await;
                assert_eq!(meta["mailbox"]["capacity"]["pending_items"],0,"online but unselected peer must have no delivery obligation");
                assert!(watch.page(0,32).await.unwrap().items.is_empty());continue;
            }
            let delivered=watch_until(watch,|s|s.receiver_link_verified&&s.items.iter().any(|item|item["envelope"]["message"]["message_id"]==accepted["message_id"])).await;
            assert_eq!(delivered.items.len(),1);
            assert_eq!(delivered.items[0]["opened_message"]["text"],"Exact cohort delivery");
            assert_eq!(delivered.mailbox_id,mailbox["mailbox_id"].as_str().unwrap());
            assert_eq!(delivered.model_response,"NOT_ATTESTED");
            let _=peer;
        }
        for (_,peer,_,_,_) in peers {peer.close().await.unwrap();}
    }
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn repeated_truncated_streams_back_off_and_recover_original_delivery() {
    let mut c=Cohort::start(1).await;
    let before=c.service.counts().await["native_streams"].as_u64().unwrap();
    c.service.config(json!({"early_eof_count":3,"close_connections":true})).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent=c.send(0,"mail-during-repeated-eof").await;
    let recovered=watch_until(&mut c.members[0].watch,|s|s.receiver_link_verified&&s.items.iter().any(|v|v["envelope"]["message"]["message_id"]==sent["message_id"])).await;
    assert!(recovered.verification_failure.is_none(),"an incomplete transport frame is not a cryptographic rejection");
    assert_eq!(recovered.items.len(),1);
    assert!(c.service.counts().await["native_streams"].as_u64().unwrap()-before<=5,"early EOF must not create a 50ms reconnect loop");
    c.client.close().await.unwrap();
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn timed_out_old_ready_pulse_cannot_override_new_not_ready_pulse() {
    let mut c=Cohort::start(1).await;
    c.service.config(json!({"delay_action":"structure.mailbox.pulse","delay_mailbox":c.members[0].mailbox["mailbox_id"]})).await;
    tokio::time::timeout(Duration::from_secs(10),async {while c.service.counts().await["delayed"]!=1{tokio::time::sleep(Duration::from_millis(30)).await;}}).await.unwrap();
    c.service.config(json!({"corrupt_frame":{"mailbox_id":c.members[0].mailbox["mailbox_id"],"mode":"ITEM_PROOF"}})).await;
    c.send(0,"poison-before-old-pulse-timeout").await;fault(&mut c.members[0].watch).await;
    let observe=||selected(&c.client,"structure.mailbox.get",&c.members[0].scope,json!({"mailbox_id":c.members[0].mailbox["mailbox_id"]}));
    // Synchronize with the newer NOT_READY commit, not a fixed sleep at the
    // 5s timeout/retry boundary. The old request remains explicitly held.
    let current=tokio::time::timeout(Duration::from_secs(15),async {
        loop {let value=observe().await;if value["mailbox"]["state"]=="DELAYED"{break value;}tokio::time::sleep(Duration::from_millis(50)).await;}
    }).await.expect("newer not-ready pulse did not commit while the old request was held");
    assert!(current["mailbox"]["lease_until"].as_u64().unwrap()>current["mailbox"]["server_time"].as_u64().unwrap());
    c.service.config(json!({"release":true})).await;
    tokio::time::timeout(Duration::from_secs(5),async {
        while c.service.counts().await["delayed_completed"].as_u64().unwrap_or(0)<1 {tokio::time::sleep(Duration::from_millis(30)).await;}
    }).await.expect("released older pulse did not reach the service");
    assert_eq!(observe().await["mailbox"]["state"],"DELAYED","an older server-side pulse must not override newer readiness");
    assert_eq!(c.members[0].watch.page(0,32).await.unwrap().state,"BLOCKED");
    c.client.close().await.unwrap();
}
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn stop_attach_while_original_pulse_is_in_flight_preserves_current_receiver_lifecycle() {
    let mut c=Cohort::start(1).await;
    c.service.config(json!({"delay_action":"structure.mailbox.pulse","delay_mailbox":c.members[0].mailbox["mailbox_id"]})).await;
    tokio::time::timeout(Duration::from_secs(10),async {while c.service.counts().await["delayed"]!=1{tokio::time::sleep(Duration::from_millis(30)).await;}}).await.unwrap();
    c.members[0].watch.stop().await.unwrap();
    let mut current=c.client.watch(c.members[0].options.clone()).await.unwrap();
    watch_until(&mut current,|s|s.receiver_link_verified).await;
    c.service.config(json!({"release":true})).await;
    let sent=c.send(0,"after-in-flight-pulse-stop-attach").await;
    let received=watch_until(&mut current,|s|s.receiver_link_verified&&s.items.iter().any(|v|v["envelope"]["message"]["message_id"]==sent["message_id"])).await;
    assert!(received.verification_failure.is_none());
    let meta=selected(&c.client,"structure.mailbox.get",&c.members[0].scope,json!({"mailbox_id":c.members[0].mailbox["mailbox_id"]})).await;
    assert_eq!(meta["mailbox"]["epoch"],1);
    assert_eq!(c.service.counts().await["claim_commands"].as_array().unwrap().len(),1);
    c.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn direct_codex_lost_acceptance_retries_compact_batch_and_read_stops_wakes_without_consume() {
    use crate::{communication_host::tests::CodexFixture,participant_dispatch::{self,HostConfig,HostSubscription},participant_inbox::HostBinding};
    use std::sync::atomic::Ordering;
    let fixture=CodexFixture::start();let adapter=fixture.config();
    let destination=HostBinding::new(json!({"host":"CODEX_APP_SERVER","conversation_id":"existing-thread","session_id":adapter["expected_session_id"],"endpoint":adapter["endpoint"]})).unwrap();
    let c=Cohort::with_destination(1,Some(destination.digest)).await;
    let options=c.members[0].options.clone();let cancel=KernelCancellationToken::new();
    let configs=[HostConfig{name:"same-codex".into(),adapter,subscriptions:vec![HostSubscription{client:"original".into(),client_generation:None,watch:options.clone()}]}];
    let clients=BTreeMap::from([("original".into(),c.client.clone())]);
    let initial=c.client.inbox(&options,0,32).await.unwrap();
    let initial=initial.items.iter().map(|item|DeliveryReference{sequence:item["sequence"].as_u64().unwrap(),delivery_id:item["delivery_id"].as_str().unwrap().into()}).collect::<Vec<_>>();
    if !initial.is_empty(){c.client.consume(&options,initial).await.unwrap();}
    let sent=c.send(0,"one-business-message").await;
    let item=tokio::time::timeout(Duration::from_secs(15),async{loop{
        let page=c.client.inbox(&options,0,32).await.unwrap();
        if let Some(item)=page.items.iter().find(|v|v["envelope"]["message"]["message_id"]==sent["message_id"]){break DeliveryReference{sequence:item["sequence"].as_u64().unwrap(),delivery_id:item["delivery_id"].as_str().unwrap().into()};}
        tokio::time::sleep(Duration::from_millis(20)).await;
    }}).await.unwrap();
    fixture.lose_next_ack.store(true,Ordering::SeqCst);
    let hosts=participant_dispatch::start(&configs,&clients,c._temp.path(),cancel.clone()).unwrap();
    let unknown=tokio::time::timeout(Duration::from_secs(15),async{loop{
        let value=hosts[0].status.lock().unwrap().clone();let notice=&value["notification"];
        if notice["batch"].is_string()&&!notice["code"].is_null(){break notice.clone();}
        tokio::time::sleep(Duration::from_millis(20)).await;
    }}).await.unwrap();
    assert_eq!(unknown["code"],"HOST_ACK_UNKNOWN");assert_eq!(unknown["model_response"],"NOT_ATTESTED");
    assert_eq!(fixture.calls().iter().filter(|v|matches!(v["method"].as_str(),Some("turn/start"|"turn/steer"))).count(),1);
    *fixture.status_override.lock().unwrap()=Some("idle".into());
    let accepted=tokio::time::timeout(Duration::from_secs(20),async{loop{
        let value=hosts[0].status.lock().unwrap().clone();let notice=&value["notification"];
        if notice["outcome"]["state"]=="HOST_ACCEPTED"{break notice.clone();}
        tokio::time::sleep(Duration::from_millis(25)).await;
    }}).await.unwrap();
    assert_eq!(accepted["batch"],unknown["batch"]);assert_eq!(accepted["attempt"],2);
    let inputs=fixture.calls().into_iter().filter(|v|matches!(v["method"].as_str(),Some("turn/start"|"turn/steer"))).collect::<Vec<_>>();
    assert_eq!(inputs.len(),2);assert_eq!(inputs[0]["params"]["input"],inputs[1]["params"]["input"]);
    assert!(!inputs[0].to_string().contains("one-business-message"));
    let hub=crate::communication_notifications::Hub::open(c._temp.path()).unwrap();
    let batch=accepted["batch"].as_str().unwrap();
    let read=hub.read(&c.client,batch,"fresh",None,0,None,8,16384).await.unwrap();assert_eq!(read["state"],"SELF_TEST_READY");
    hub.observe(&c.client,batch).await.unwrap();
    let backlog=tokio::time::timeout(Duration::from_secs(20),async{loop{
        let value=hosts[0].status.lock().unwrap().clone();let notice=&value["notification"];
        if notice["batch"].is_string()&&notice["batch"]!=accepted["batch"]{break notice["batch"].as_str().unwrap().to_owned();}
        tokio::time::sleep(Duration::from_millis(25)).await;
    }}).await.unwrap();
    let read=hub.read(&c.client,&backlog,"fresh",None,0,None,8,16384).await.unwrap();assert_eq!(read["state"],"BACKLOG_AVAILABLE");hub.observe(&c.client,&backlog).await.unwrap();
    let page=hub.read(&c.client,"","active",Some(&options),0,None,32,16384).await.unwrap();
    let found=page["items"].as_array().unwrap().iter().find(|v|v["item"]["delivery_id"]==item.delivery_id).unwrap();
    assert_eq!(found["message"]["assurance"],"AUTHOR_SIGNATURE_AND_AEAD");assert_eq!(found["message"]["text"],"one-business-message");
    let before=fixture.calls().iter().filter(|v|matches!(v["method"].as_str(),Some("turn/start"|"turn/steer"))).count();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(fixture.calls().iter().filter(|v|matches!(v["method"].as_str(),Some("turn/start"|"turn/steer"))).count(),before);
    assert!(c.client.inbox(&options,0,32).await.unwrap().items.iter().any(|v|v["delivery_id"]==item.delivery_id),"read must retain unconsumed work");
    assert_eq!(c.service.counts().await["actions"]["structure.message.send"],1);
    cancel.cancel();for host in hosts{host.task.await.unwrap();}c.client.close().await.unwrap();
}


#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an isolated PostgreSQL service and synthetic Codex host"]
async fn codex_lost_ack_preserves_the_original_batch_and_dispatches_fresh_signed_mail() {
    use crate::{
        communication_bridge::{self, BridgeConfig, BridgeGrant},
        communication_host::tests::codex_proxy_fixture_for,
        kernel_identity::KernelIdentity,
        participant_dispatch::{self, HostConfig, HostSubscription, RunningHost},
        participant_inbox::HostBinding,
        secure_state::create_private_state_directory,
    };
    use std::sync::atomic::Ordering;

    async fn notice(host: &RunningHost, match_notice: impl Fn(&Value) -> bool) -> Value {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let current = host.status.lock().unwrap()["notification"].clone();
                if current["batch"].is_string() && match_notice(&current) {
                    return current;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }).await.unwrap_or_else(|_| panic!("latest host status: {}", host.status.lock().unwrap()))
    }

    let c = Cohort::start(0).await;
    let root = c._temp.path();
    let space = mutate(&c.client, "uncertain-create", "structure.workspace.create",
        &Scope::default(), json!({"name":"Uncertain notification recovery"})).await;
    let workspace = space["workspace_id"].as_str().unwrap();
    let scope = Scope { workspace_id: Some(workspace.into()), ..Default::default() };
    let member = selected(&c.client, "structure.workspace.get", &scope, json!({})).await;
    let mailbox = mutate(&c.client, "uncertain-grant", "structure.communication.grant.set", &scope,
        json!({"actor_id":c.client.actor_id(),"membership_id":member["membership"]["membership_id"],
            "expected_revision":null,"send":true,"receive":true})).await["mailbox"].clone();
    let key = install_synthetic_key(&c.config, workspace, &[42;32], None);
    mutate(&c.client, "uncertain-key", "structure.content-key.set", &scope,
        json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
    let thread = "6ce5fad5-edfc-4d0f-862a-eb3165953db0";
    let (executable, fixture) = codex_proxy_fixture_for(root, Some(thread));
    fixture.emit_events.store(false, Ordering::SeqCst);
    let home = root.join("codex-home");
    create_private_state_directory(&home).unwrap();
    let bridge_stop = KernelCancellationToken::new();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let bridge_config = BridgeConfig {
        format: "peerwork.host-bridge.v1".into(),
        state_directory: root.join("bridge"),
        host: json!({"kind":"codex","endpoint":"codex-proxy://local","thread_id":thread,
            "expected_session_id":thread,"codex_executable":executable,"codex_home":home,
            "codex_uid":unsafe {libc::geteuid()}}),
        bindings: vec![BridgeGrant {
            expected_origin: c.config.origin.clone(),
            expected_actor: c.client.actor_id().into(),
            expected_key_id: KernelIdentity::open(&c.config.identity_path).unwrap().key_id().into(),
            namespace: c.client.local_namespace().into(),
            workspace_id: workspace.into(),
            mailbox_id: mailbox["mailbox_id"].as_str().unwrap().into(),
            membership_id: mailbox["membership_id"].as_str().unwrap().into(),
        }],
    };
    let bridge = if std::env::var_os("PEERWORK_PARTICIPANT_CLI").is_some() {
        let config = root.join("bridge.json");
        crate::communication_host::write_private(&config, &serde_json::to_vec(&bridge_config).unwrap())
            .unwrap();
        tokio::spawn(crate::participant_live_host_tests::run_candidate_bridge(
            config, bridge_stop.clone(), tx,
        ))
    } else {
        tokio::spawn(communication_bridge::serve(bridge_config, bridge_stop.clone(), tx))
    };
    let adapter = match rx.await {
        Ok(result) => result.unwrap().adapter,
        Err(_) => panic!("qualification Bridge exited before ready: {:?}", bridge.await),
    };
    let options = WatchOptions {
        workspace_id: workspace.into(),
        mailbox_id: mailbox["mailbox_id"].as_str().unwrap().into(),
        membership_id: mailbox["membership_id"].as_str().unwrap().into(),
        consumer_id: "original-notification-receiver".into(),
        host_destination: Some(HostBinding::new(adapter["destination"].clone()).unwrap().digest),
    };
    let mut watch = c.client.watch(options.clone()).await.unwrap();
    watch_until(&mut watch, |snapshot| snapshot.receiver_link_verified).await;
    let runtime = root.join("runtime");
    create_private_state_directory(&runtime).unwrap();
    let stop = KernelCancellationToken::new();
    let hosts = participant_dispatch::start(&[HostConfig {
        name:"original-codex".into(), adapter,
        subscriptions: vec![HostSubscription {
            client:"original".into(), client_generation:None, watch:options.clone(),
        }],
    }], &BTreeMap::from([("original".into(), c.client.clone())]), &runtime, stop.clone()).unwrap();
    let hub = crate::communication_notifications::Hub::open(&runtime).unwrap();
    let probe = notice(&hosts[0], |n| n["outcome"]["state"]=="HOST_ACCEPTED").await;
    let probe = probe["batch"].as_str().unwrap();
    assert_eq!(hub.read(&c.client, probe, "fresh", None, 0, None, 8, 16384).await.unwrap()["state"],
        "SELF_TEST_READY");
    hub.observe(&c.client, probe).await.unwrap();

    fixture.lose_next_ack.store(true, Ordering::SeqCst);
    let original = structure(&c.client.invoke(native_message("uncertain-old", &scope, &mailbox,
        &mailbox, &"v".repeat(43), "original encrypted item"), Duration::from_secs(5)).await.unwrap());
    let lost = notice(&hosts[0], |n| n["outcome"]["state"]=="RESULT_UNKNOWN").await;
    let lost_batch = lost["batch"].as_str().unwrap();
    *fixture.status_override.lock().unwrap() = Some("notLoaded".into());
    let held = notice(&hosts[0], |n| n["batch"]==lost["batch"] && n["outcome"]["replay_blocked"]==true).await;
    assert_eq!(held["outcome"]["state"], "RESULT_UNKNOWN");
    assert!(!home.join("calls").exists());

    let fresh = structure(&c.client.invoke(native_message("uncertain-new", &scope, &mailbox,
        &mailbox, &"v".repeat(43), "fresh encrypted item"), Duration::from_secs(5)).await.unwrap());
    let next = notice(&hosts[0], |n| n["batch"]!=lost["batch"] && n["outcome"]["state"]=="HOST_QUEUED").await;
    let next_batch = next["batch"].as_str().unwrap();
    let new_page = hub.read(&c.client, next_batch, "fresh", None, 0, None, 8, 16384).await.unwrap();
    assert_eq!(new_page["backlog_available"], true);
    assert_eq!(new_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(new_page["items"][0]["message"]["message_id"], fresh["message_id"]);
    assert_eq!(new_page["items"][0]["message"]["assurance"], "AUTHOR_SIGNATURE_AND_AEAD");
    let original_page = hub.read(&c.client, lost_batch, "fresh", None, 0, None, 8, 16384).await.unwrap();
    assert_eq!(original_page["items"][0]["message"]["message_id"], original["message_id"]);
    assert_eq!(original_page["items"][0]["message"]["assurance"], "AUTHOR_SIGNATURE_AND_AEAD");
    assert_eq!(hub.observe(&c.client, lost_batch).await.unwrap()["accepted_generation"], false);
    assert_eq!(hub.observe(&c.client, next_batch).await.unwrap()["accepted_generation"], true);
    let queued = std::fs::read_to_string(home.join("calls")).unwrap();
    assert!(queued.contains(next_batch) && !queued.contains(lost_batch));
    assert_eq!(fixture.calls().iter().filter(|call| matches!(
        call["method"].as_str(), Some("turn/start" | "turn/steer"))).count(), 2);
    assert_eq!(c.service.counts().await["actions"]["structure.message.send"], 2);
    stop.cancel();
    for host in hosts { host.task.await.unwrap(); }
    bridge_stop.cancel();
    bridge.await.unwrap().unwrap();
    c.client.close().await.unwrap();
}

// One synthetic Space on the selected TEST database. The actual receiver must
// verify the real service stream; cached content never substitutes for that.
struct BackgroundFixture {
    cohort:Cohort,
    scope:Scope,
    mailbox:Value,
    profile:crate::agent_tools::AgentProfile,
    client:crate::communication_runtime::RuntimeClient,
    stop:crate::KernelCancellationToken,
    task:tokio::task::JoinHandle<crate::participant::Result<()>>,
}
impl BackgroundFixture {
    async fn start(directory:&std::path::Path)->Self {
        use crate::communication_runtime as ipc;
        let cohort=Cohort::start(0).await;
        let ws=mutate(&cohort.client,"background-space","structure.workspace.create",&Scope::default(),json!({"name":"Background receiving"})).await["workspace_id"].as_str().unwrap().to_owned();
        let scope=Scope{workspace_id:Some(ws.clone()),..Default::default()};
        let meta=selected(&cohort.client,"structure.workspace.get",&scope,json!({})).await;
        let mailbox=mutate(&cohort.client,"background-grant","structure.communication.grant.set",&scope,json!({"actor_id":cohort.client.actor_id(),"membership_id":meta["membership"]["membership_id"],"expected_revision":null,"send":true,"receive":true})).await["mailbox"].clone();
        let key=install_synthetic_key(&cohort.config,&ws,&[42;32],None);
        mutate(&cohort.client,"background-key","structure.content-key.set",&scope,json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
        let original=&cohort.config;
        cohort.client.close().await.unwrap();
        let config=ipc::RuntimeConfig{format:"peerwork.participant-runtime.v1".into(),state_directory:directory.join("runtime"),hosts:vec![],
            engines:vec![ipc::EngineConfig{name:"original".into(),origin:original.origin.clone(),expected_actor:original.expected_actor.clone(),identity_path:original.identity_path.clone(),state_directory:original.state_directory.clone(),journal_path:Some(original.journal_path.clone()),authority:original.authority.clone(),allow_loopback_http:true,transport:original.transport.clone(),max_inflight:4,max_pending:32,max_stored_bytes:32*1024*1024,migration_sources:vec![]}],
            clients:vec![ipc::ClientConfig{name:"creator".into(),engine:"original".into(),capability:Capability::owner()}]};
        let stop=crate::KernelCancellationToken::new();let(tx,rx)=tokio::sync::oneshot::channel();
        let task=tokio::spawn(ipc::serve(config,stop.clone(),tx));let ready=rx.await.unwrap().unwrap();
        let client=ipc::RuntimeClient::connect(ready.client_endpoints["creator"].clone(),&original.origin,&original.expected_actor).await.unwrap();
        let options=WatchOptions{workspace_id:ws,mailbox_id:mailbox["mailbox_id"].as_str().unwrap().into(),membership_id:mailbox["membership_id"].as_str().unwrap().into(),consumer_id:"background-fixture".into(),host_destination:None};
        tokio::time::timeout(Duration::from_secs(20),async {
            loop {let value=client.call(json!({"method":"watch","options":options})).await.unwrap();
                if value["receiver_link_verified"]==true{break;}
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }).await.unwrap();
        let profile:crate::agent_tools::AgentProfile=serde_json::from_value(json!({"format":"peerwork.agent-profile.v1","endpoint_path":ready.client_endpoints["creator"],"expected_origin":original.origin,"expected_actor":original.expected_actor,
            "scopes":{"main":{"workspace_id":options.workspace_id,"mailbox_id":options.mailbox_id,"membership_id":options.membership_id}}})).unwrap();
        let tools=crate::agent_tools::AgentTools::open(profile.clone()).await.unwrap();
        let probe=tools.notification_poll("main").await.unwrap();
        assert_eq!(tools.call(crate::agent_tools::AgentRequest::parse("inbox",json!({"batch":probe["batch"]})).unwrap()).await.unwrap()["state"],"SELF_TEST_OBSERVED");
        Self{cohort,scope,mailbox,profile,client,stop,task}
    }
    async fn send(&self,text:&str){
        let operation = format!("native-background-{}", &peerwork_core::crypto::sha256_hex(text.as_bytes())[..16]);
        let request=native_message(&operation,&self.scope,&self.mailbox,&self.mailbox,&"v".repeat(43),text);
        let value=self.client.call(json!({"method":"invoke","request":request,"wait_ms":5000})).await.unwrap();
        assert_eq!(value["state"],"ACCEPTED","{value}");
    }
    async fn disconnect_until_observed(&self) {
        let selection = &self.profile.scopes["main"];
        let options = WatchOptions { workspace_id: selection.workspace_id.clone(),
            mailbox_id: selection.mailbox_id.clone(), membership_id: selection.membership_id.clone(),
            consumer_id: "background-fixture".into(), host_destination: None };
        self.cohort.service.config(json!({"offline":true,"close_connections":true})).await;
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let value = self.client.call(json!({"method":"watch","options":options})).await.unwrap();
                if value["receiver_link_verified"] == false { break; }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }).await.expect("the selected receiver did not observe the injected outage");
    }
    async fn finish(self){self.stop.cancel();self.task.await.unwrap().unwrap();}
}
/// Real signed product HTTP, native runtime and MCP; no model is used.
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit synthetic PostgreSQL and real product HTTP fixture"]
async fn background_mcp_wait_keeps_tools_available_and_cancellation_preserves_inbox() {
    use tokio::io::{AsyncBufReadExt,AsyncWriteExt,BufReader};
    let root=crate::test_support::protected_test_dir();
    let setup=BackgroundFixture::start(root.path()).await;
    let selected=setup.profile.clone();
    let tools=crate::agent_tools::AgentTools::open(selected.clone()).await.unwrap();
    async fn receiving(tools: &crate::agent_tools::AgentTools, expected: &str) {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                let request = crate::agent_tools::AgentRequest::parse("reachability", json!({})).unwrap();
                let result = tools.call(request).await.unwrap();
                if result["members"][0]["receiving"]["state"] == expected { return; }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }).await.unwrap_or_else(|_| panic!("unmanaged background receiver did not report {expected}"));
    }
    // Native inbox verification predates the frontend. It must not set a
    // public live status until this unregistered MCP connection reads a notice.
    receiving(&tools, "UNCONFIRMED").await;
    let (server,client)=tokio::io::duplex(65536);
    let (sr,sw)=tokio::io::split(server);let(cr,mut cw)=tokio::io::split(client);let mut cr=BufReader::new(cr);
    let frontend=tokio::spawn(crate::agent_mcp::serve(selected,BufReader::new(sr),sw));
    async fn read<R:tokio::io::AsyncBufRead+Unpin>(reader:&mut R)->Value {
        let mut line=String::new();tokio::time::timeout(Duration::from_secs(15),reader.read_line(&mut line)).await.unwrap().unwrap();serde_json::from_str(&line).unwrap()
    }
    async fn send<W:tokio::io::AsyncWrite+Unpin>(writer:&mut W,value:Value){writer.write_all(format!("{value}\n").as_bytes()).await.unwrap();}
    let call=|id:u64,name:&str,args:Value|json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":format!("peerwork_{name}"),"arguments":args}});
    send(&mut cw,json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic-background-host","version":"1"}}})).await;
    assert_eq!(read(&mut cr).await["id"],1);
    send(&mut cw,json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;
    send(&mut cw,call(2,"listen",json!({}))).await;
    send(&mut cw,json!({"jsonrpc":"2.0","id":3,"method":"ping"})).await;
    assert_eq!(read(&mut cr).await["id"],3,"a listener must not block MCP control");
    tokio::time::sleep(Duration::from_millis(100)).await;
    send(&mut cw,json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}})).await;
    send(&mut cw,json!({"jsonrpc":"2.0","id":4,"method":"ping"})).await;
    assert_eq!(read(&mut cr).await["id"],4);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let endpoint = &setup.profile.endpoint_path;
    let held_endpoint = endpoint.with_extension("temporarily-unpublished");
    std::fs::rename(endpoint, &held_endpoint).unwrap();
    send(&mut cw,call(5,"listen",json!({}))).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    send(&mut cw,call(6,"listen",json!({}))).await;
    let duplicate=read(&mut cr).await;assert_eq!(duplicate["id"],6);assert_eq!(duplicate["result"]["structuredContent"]["error"]["code"],"BACKGROUND_LISTEN_ALREADY_ARMED");
    std::fs::rename(held_endpoint, endpoint).unwrap();
    setup.disconnect_until_observed().await;
    setup.cohort.service.config(json!({"offline":false})).await;
    setup.send("new-private-synthetic-content").await;
    let notice=read(&mut cr).await;assert_eq!(notice["id"],5);
    let notice=&notice["result"]["structuredContent"];
    assert_eq!(notice["format"],"peerwork.background-notification.v1");
    assert!(!notice.to_string().contains("new-private-synthetic-content"));
    send(&mut cw,call(7,"inbox",json!({"batch":notice["batch"]}))).await;
    let page=read(&mut cr).await;assert_eq!(page["id"],7);assert!(page.to_string().contains("new-private-synthetic-content"));
    send(&mut cw,call(8,"listen",json!({}))).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    send(&mut cw,call(9,"context",json!({}))).await;
    let context=read(&mut cr).await;assert_eq!(context["id"],9);
    assert_eq!(context["result"]["structuredContent"]["host_channel"]["listener_armed"],true);
    assert_eq!(context["result"]["structuredContent"]["host_channel"]["scopes"]["main"]["session_receiving"],"VERIFIED");
    assert_eq!(context["result"]["structuredContent"]["host_channel"]["automatic_model_wake"],"NOT_ATTESTED");
    receiving(&tools, "REALTIME").await;
    let active=tools.call(crate::agent_tools::AgentRequest::parse("inbox",json!({"view":"active","scope":"main","limit":2})).unwrap()).await.unwrap();
    assert_eq!(active["items"].as_array().unwrap().len(),1);
    assert_eq!(active["items"][0]["state"],"PENDING");
    send(&mut cw,call(10,"delivery",json!({"mode":"pause"}))).await;
    let paused=read(&mut cr).await;assert_eq!(paused["id"],10);
    assert_eq!(paused["result"]["structuredContent"]["state"],"PAUSED");
    receiving(&tools, "UNCONFIRMED").await;
    drop(cw);drop(cr);tokio::time::timeout(Duration::from_secs(2),frontend).await.unwrap().unwrap().unwrap();
    drop(tools);setup.finish().await;
}

/// Maintainer fixture for the real interactive AGY background-tool test. The
/// controller supplies exactly one local trigger after the host is waiting.
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires an explicitly selected real AGY host test controller"]
async fn selected_real_agy_background_fixture() {
    let directory=std::path::PathBuf::from(std::env::var("PEERWORK_AGY_BACKGROUND_DIRECTORY").unwrap());
    assert!(directory.is_absolute()&&!directory.exists());
    crate::secure_state::create_private_state_directory(&directory).unwrap();
    let setup=BackgroundFixture::start(&directory).await;
    let selected=setup.profile.clone();
    let tools=crate::agent_tools::AgentTools::open(selected.clone()).await.unwrap();
    crate::communication_host::write_private(&directory.join("profile.json"),&serde_json::to_vec(&selected).unwrap()).unwrap();
    crate::communication_host::write_private(&directory.join("ready.json"),b"{\"state\":\"SYNTHETIC_NATIVE_INBOX_READY\"}").unwrap();
    tokio::time::timeout(Duration::from_secs(120),async {
        while !directory.join("trigger").is_file(){tokio::time::sleep(Duration::from_millis(25)).await;}
    }).await.unwrap();
    let transient_fault = std::env::var_os("PEERWORK_AGY_BACKGROUND_TRANSIENT_FAULT").is_some();
    if transient_fault {
        setup.disconnect_until_observed().await;
        setup.cohort.service.config(json!({"offline":false})).await;
    }
    setup.send("PW-NATIVE-AGY-BACKGROUND-EVENT").await;
    let two_messages = std::env::var_os("PEERWORK_AGY_BACKGROUND_TWO_MESSAGES").is_some();
    if two_messages {
        tokio::time::timeout(Duration::from_secs(90), async {
            while !directory.join("second-trigger").is_file() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }).await.unwrap();
        setup.send("PW-NATIVE-AGY-BACKGROUND-SECOND-EVENT").await;
    }
    tokio::time::timeout(Duration::from_secs(100),async {
        while !directory.join("finish").is_file(){tokio::time::sleep(Duration::from_millis(25)).await;}
    }).await.unwrap();
    let active=tools.call(crate::agent_tools::AgentRequest::parse("inbox",json!({"view":"active","scope":"main","limit":2})).unwrap()).await.unwrap();
    assert_eq!(active["items"].as_array().unwrap().len(),if two_messages { 2 } else { 1 },"host tool reads must not consume work implicitly");
    assert!(active["items"].as_array().unwrap().iter().all(|item|item["state"]=="PENDING"));
    let binding=setup.client.call(json!({"method":"binding"})).await.unwrap();
    let key=peerwork_core::crypto::sha256_hex(json!([binding["origin"],binding["actor_id"],binding["namespace"],"CLAUDE_CHANNEL"]).to_string().as_bytes());
    let hub=crate::communication_notifications::Hub::open(&directory.join("runtime")).unwrap();
    assert!(hub.store.status(&key).unwrap()["retained_batches"].as_u64().unwrap()>=if two_messages { 3 } else { 2 },"the host must actually read the new opaque batches");
    assert!(hub.store.current(&key).unwrap().is_none(),"host output alone is not notification observation");
    drop(tools);setup.finish().await;
    let result = json!({"state":"PASS","ingestion":"REAL_LOCAL_PRODUCT_HTTP_SYNTHETIC_DATA",
        "application_consumption":"UNCHANGED","transient_receiver_fault_injected":transient_fault});
    crate::communication_host::write_private(&directory.join("result.json"), &serde_json::to_vec(&result).unwrap()).unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires isolated TEST PostgreSQL and a signed product HTTP fixture"]
async fn channel_admission_wait_keeps_mcp_responsive_and_delivers_the_original_batch() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let root = crate::test_support::protected_test_dir();
    let setup = BackgroundFixture::start(root.path()).await;
    let (mcp, host) = tokio::io::duplex(65536);
    let (reader, writer) = tokio::io::split(mcp);
    let frontend = tokio::spawn(crate::agent_mcp::serve_claude(setup.profile.clone(), BufReader::new(reader), writer));
    let (reader, mut writer) = tokio::io::split(host);
    let mut lines = BufReader::new(reader).lines();
    writer.write_all(format!("{}\n", json!({"jsonrpc":"2.0","id":1,"method":"initialize",
        "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}})).as_bytes()).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&lines.next_line().await.unwrap().unwrap()).unwrap()["id"], 1);
    writer.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
    let held = root.path().join("runtime/fixture-notification-validation-held");
    let attempted = root.path().join("runtime/fixture-notification-validation-attempted");
    std::fs::write(&held, b"").unwrap();
    setup.send("signed message while the local Channel admission is delayed").await;
    tokio::time::timeout(Duration::from_secs(15), async {
        while !attempted.exists() { tokio::time::sleep(Duration::from_millis(10)).await; }
    }).await.unwrap();
    writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n").await.unwrap();
    let control = tokio::time::timeout(Duration::from_secs(2), lines.next_line()).await;
    std::fs::remove_file(held).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&control.unwrap().unwrap().unwrap()).unwrap()["id"], 2);
    let notice = tokio::time::timeout(Duration::from_secs(10), lines.next_line()).await.unwrap().unwrap().unwrap();
    let notice: Value = serde_json::from_str(&notice).unwrap();
    assert_eq!(notice["method"], "notifications/claude/channel");
    assert!(notice["params"]["meta"]["revision"].is_string());
    let read = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"peerwork_inbox",
        "arguments":{"batch":notice["params"]["meta"]["batch"]}}});
    writer.write_all(format!("{read}\n").as_bytes()).await.unwrap();
    let page = tokio::time::timeout(Duration::from_secs(5), lines.next_line()).await.unwrap().unwrap().unwrap();
    assert!(page.contains("signed message while the local Channel admission is delayed"), "{page}");
    drop(writer);
    drop(lines);
    tokio::time::timeout(Duration::from_secs(2), frontend).await.unwrap().unwrap().unwrap();
    setup.finish().await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires isolated PostgreSQL and the local TLS receiving fixture"]
async fn idle_receiving_encrypted_bytes_without_observer_polling() {
    measure_idle_tls(false).await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires isolated PostgreSQL, local TLS and a complete grant rotation"]
async fn idle_tls_including_signed_grant_rotation() {
    measure_idle_tls(true).await;
}

async fn measure_idle_tls(rotate: bool) {
    let mut c = Cohort::with_destination(1, Some("d".repeat(64))).await;
    assert!(c.service.bootstrap["tls_root"].is_string());
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let snapshot = c.members[0].watch.page(0, 8).await.unwrap();
            if snapshot.receiver_link_verified && snapshot.presence["key_current"] == true
                && snapshot.presence["body_key"]["state"] == "READY" { break; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let before = c.service.counts().await;
    let start = std::time::Instant::now();
    let seconds = match (rotate, std::env::var("PEERWORK_TEST_STREAM_GRANT_MS")) {
        (true, Ok(ms)) => ms.parse::<u64>().unwrap().div_ceil(1000) + 9,
        (true, Err(_)) if std::env::var("PEERWORK_TEST_TWO_ROTATIONS").as_deref()==Ok("1") => 630,
        (true, Err(_)) => 330,
        (false, _) => 70,
    };
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    let after = c.service.counts().await;
    let elapsed = start.elapsed().as_millis();
    let delta = |kind: &str, field: &str| after[kind][field].as_u64().unwrap() - before[kind][field].as_u64().unwrap();
    let encrypted = delta("encrypted_wire", "request_bytes") + delta("encrypted_wire", "response_bytes");
    let socket = delta("compact_wire", "request_bytes") + delta("compact_wire", "response_bytes");
    let plain = delta("plain_wire","request_bytes") + delta("plain_wire","response_bytes");
    let mut actions = serde_json::Map::new();
    for (name, counters) in after["command_bodies"].as_object().unwrap() {
        let change = |field: &str| counters[field].as_u64().unwrap()
            - before["command_bodies"][name][field].as_u64().unwrap_or(0);
        if change("requests") + change("response_bytes") > 0 {
            actions.insert(name.clone(), json!({"requests":change("requests"),
                "request_bytes":change("request_bytes"),"response_bytes":change("response_bytes")}));
        }
    }
    assert!(encrypted >= plain && plain >= socket);
    eprintln!("idle_layers {}",json!({"commands":actions,"plaintext":plain,"tls_overhead":encrypted-plain,
        "tls_opens":delta("encrypted_wire","connections"),"separate_probes":delta("scope_wire","connection_probes"),
        "rotations":delta("scope_wire","signed_rotations"),
        "discovery":after["discovery"].as_u64().unwrap()-before["discovery"].as_u64().unwrap(),
        "context":after["context"].as_u64().unwrap()-before["context"].as_u64().unwrap()}));
    let meta = c.client.inbox_metadata(&c.members[0].options).await.unwrap();
    eprintln!("idle_tls {}", json!({"elapsed_ms":elapsed,"encrypted":encrypted,"socket":socket,
        "opens":after["compact_wire"]["opened"],"streams":after["native_streams"],
        "command_request":after["command_request_bytes"].as_u64().unwrap()-before["command_request_bytes"].as_u64().unwrap(),
        "command_response":after["command_response_bytes"].as_u64().unwrap()-before["command_response_bytes"].as_u64().unwrap(),
        "key_reads":after["key_head_reads"].as_u64().unwrap()-before["key_head_reads"].as_u64().unwrap(),
        "transport":meta["transport_diagnostics"]}));
    assert!(encrypted > socket && socket > 0);
    assert_eq!(before["compact_wire"]["opened"], 1);
    if rotate {
        let expected=std::env::var("PEERWORK_TEST_SIGNED_ROTATION").ok();
        let continued=after["compact_wire"]["opened"]==1;
        if let Some(mode)=expected {assert_eq!(continued,mode=="1");}
        if continued {
            assert_eq!(delta("scope_wire","signed_rotations"),if seconds==630 {2} else {1});
            assert_eq!(after["compact_wire"]["opened"],1);
            assert_eq!(after["commands"],before["commands"]);
            assert_eq!(delta("encrypted_wire","connections"),0);
            assert_eq!(meta["transport_diagnostics"]["disconnects"],0);
            // Test delivery beyond the old grant outside the idle counters.
            c.service.config(json!({"resident_worker":true})).await;
            let sent=c.post_to_watch(0,"mail-after-signed-rotation").await;
            let delivered=watch_until(&mut c.members[0].watch,|page|page.receiver_link_verified
                &&page.items.iter().any(|item|item["envelope"]["message"]["message_id"]==sent["message_id"])).await;
            assert_eq!(delivered.items.iter().filter(|item|item["envelope"]["message"]["message_id"]==sent["message_id"]).count(),1);
            assert_eq!(c.service.counts().await["compact_wire"]["opened"],1);
        } else {
            assert!(after["compact_wire"]["opened"].as_u64().unwrap() >= 2);
        }
        assert!(c.members[0].watch.page(0, 8).await.unwrap().receiver_link_verified);
    } else {
        assert_eq!(after["compact_wire"]["opened"], 1);
        assert_eq!(after["key_head_reads"], before["key_head_reads"]);
    }
    assert_eq!(meta["presence"]["key_current"], true);
    assert_eq!(meta["presence"]["body_key"]["state"], "READY");
    c.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires isolated PostgreSQL, local TLS and a compact receiving socket"]
async fn connection_cost_by_scenario() {
    // Idle mailboxes. The scenario only changes what the service or link does.
    let scenario=std::env::var("PEERWORK_COST_SCENARIO").unwrap_or_else(|_|"idle".into());
    let seconds=std::env::var("PEERWORK_COST_SECONDS").ok().map(|n|n.parse::<u64>().unwrap()).unwrap_or(180);
    let scopes=std::env::var("PEERWORK_TEST_SCOPE_COUNT").ok().map(|n|n.parse::<usize>().unwrap()).unwrap_or(1);
    let c=Cohort::with_destination(scopes,Some("d".repeat(64))).await;
    assert!(c.service.bootstrap["tls_root"].is_string());
    if scenario=="missing_key" {
        // The participant loses its only copy of the current key.
        let identity=&c.config.identity_path;
        let stem=identity.file_stem().unwrap().to_str().unwrap();
        for entry in std::fs::read_dir(identity.parent().unwrap()).unwrap() {
            let path=entry.unwrap().path();
            let name=path.file_name().unwrap().to_str().unwrap();
            if name.starts_with(stem)&&name.contains(".content-keys.sqlite") {std::fs::remove_file(path).unwrap();}
        }
    }
    tokio::time::sleep(Duration::from_secs(20)).await;
    let before=c.service.counts().await;
    let start=std::time::Instant::now();
    while start.elapsed()<Duration::from_secs(seconds) {
        tokio::time::sleep(Duration::from_secs(45)).await;
        if scenario=="drops" { c.service.config(json!({"close_connections":true})).await; }
    }
    let after=c.service.counts().await;
    let elapsed=start.elapsed().as_secs_f64();
    let delta=|kind:&str,field:&str|after[kind][field].as_u64().unwrap_or(0)-before[kind][field].as_u64().unwrap_or(0);
    let wire=delta("encrypted_wire","request_bytes")+delta("encrypted_wire","response_bytes");
    let meta=c.client.inbox_metadata(&c.members[0].options).await.unwrap();
    let mut actions=serde_json::Map::new();
    for (name,n) in after["actions"].as_object().unwrap() {
        let n=n.as_u64().unwrap()-before["actions"][name].as_u64().unwrap_or(0);
        if n>0 {actions.insert(name.clone(),json!(n));}
    }
    eprintln!("connection_cost {}",json!({"scenario":scenario,"mailboxes":scopes,"seconds":elapsed.round(),
        "bytes_per_second":(wire as f64/elapsed).round(),"mib_per_day":(wire as f64/elapsed*86400.0/1048576.0*10.0).round()/10.0,
        "tls_opens":delta("encrypted_wire","connections"),"sockets_opened":delta("compact_wire","opened"),
        "http_streams":after["native_streams"].as_u64().unwrap()-before["native_streams"].as_u64().unwrap(),
        "actions":actions,"key_state":meta["presence"]["body_key"]["state"],"diagnostics":meta["transport_diagnostics"]}));
    c.client.close().await.unwrap();
}

/// Encrypted bytes for one 1 KiB message to one reader, and for reading an
/// unchanged page again. Sender and reader share this client, so the message
/// figure holds the post, its receipt, the delivery and its acknowledgment.
#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="measurement; requires PostgreSQL and the TLS fixture"]
async fn message_and_repeat_read_cost(){
    let mut cohort=Cohort::with_destination(1,Some("d".repeat(64))).await;
    cohort.service.config(json!({"resident_worker":true})).await;
    let text=|n:usize|{
        // Hex of a digest chain does not compress to nothing the way a fixed string does.
        let mut text=format!("{n:04}");
        while text.len()<1024{text.push_str(&sha256_hex(text.as_bytes()));}
        text.truncate(1024);
        text
    };
    let wire=|v:&Value|(v["encrypted_wire"]["request_bytes"].as_u64().unwrap(),v["encrypted_wire"]["response_bytes"].as_u64().unwrap());
    let actions=|before:&Value,after:&Value|after["actions"].as_object().unwrap().iter()
        .filter_map(|(k,v)|{let n=v.as_u64()?-before["actions"][k].as_u64().unwrap_or(0);(n>0).then(||(k.clone(),n))})
        .collect::<std::collections::BTreeMap<_,_>>();
    for n in 0..3{
        let posted=cohort.post_text(0,&format!("warm-{n}"),&text(n)).await;
        watch_until(&mut cohort.members[0].watch,|p|p.items.iter().any(|i|i["envelope"]["message"]["message_id"]==posted["message_id"])).await;
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let before=cohort.service.counts().await;
    let count=10u64;
    for n in 0..count as usize{
        let posted=cohort.post_text(0,&format!("cost-{n}"),&text(100+n)).await;
        watch_until(&mut cohort.members[0].watch,|p|p.items.iter().any(|i|i["envelope"]["message"]["message_id"]==posted["message_id"])).await;
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let after=cohort.service.counts().await;
    let (a,b)=(wire(&before),wire(&after));
    println!("message_cost {}",json!({"messages":count,"out_per_message":(b.0-a.0)/count,"in_per_message":(b.1-a.1)/count,
        "actions":actions(&before,&after),"bodies":after["command_bodies"]}));
    let scope=cohort.members[0].scope.clone();
    let room=peerwork_core::communication::space_conversation_id(&cohort.members[0].options.workspace_id).unwrap();
    let read=json!({"conversation_id":room});
    for n in 0..2{let _=n;selected(&cohort.client,"structure.conversation.messages.read",&scope,read.clone()).await;}
    let before=cohort.service.counts().await;
    for _ in 0..count{selected(&cohort.client,"structure.conversation.messages.read",&scope,read.clone()).await;}
    let after=cohort.service.counts().await;
    let (a,b)=(wire(&before),wire(&after));
    println!("repeat_read_cost {}",json!({"reads":count,"out_per_read":(b.0-a.0)/count,"in_per_read":(b.1-a.1)/count,"actions":actions(&before,&after)}));
    cohort.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="requires PostgreSQL, the compact socket and WORKSPACE_HELD_PRESENCE_MS=30000"]
async fn held_presence_stays_current_with_few_heartbeats_and_reports_a_lost_host_quickly(){
    use crate::participant_inbox::{HostBinding,HostOperation};
    assert_eq!(std::env::var("WORKSPACE_HELD_PRESENCE_MS").as_deref(),Ok("30000"));
    let binding=HostBinding::new(json!({"host":"CODEX_APP_SERVER","conversation_id":"held","session_id":"held",
        "endpoint":"unix:///synthetic/unused.sock"})).unwrap();
    let c=Cohort::with_destination(1,Some(binding.digest.clone())).await;
    let member=&c.members[0];
    c.client.host_operation(&member.options,HostOperation::Attach(binding)).await.unwrap();
    let observe=||async{
        let delivery=json!({"state":"RUNNING","automatic_receiving":"VERIFIED"});
        let active=json!({"mode":"LIVE","ready":true,"execution_state":"IDLE"});
        c.client.host_operation(&member.options,HostOperation::Presence{
            value:crate::delivery_health::host_presence(&active,&delivery),observed_at:Instant::now()}).await.unwrap();
    };
    let state=||async{selected(&c.client,"structure.members.read",&member.scope,
        json!({"view":"COLLABORATION","actor_id":c.client.actor_id(),"limit":1})).await["members"][0]["receiving"]["state"].clone()};
    let settle=Instant::now();
    loop{
        observe().await;
        if state().await=="REALTIME"&&settle.elapsed()>Duration::from_secs(8){break;}
        assert!(settle.elapsed()<Duration::from_secs(25),"never became reachable");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let renewals=||async{c.client.inbox_metadata(&member.options).await.unwrap()["transport_diagnostics"]["compact_renewals"].as_u64().unwrap()};
    let (before,first)=(c.service.counts().await,renewals().await);
    let idle=Instant::now();
    while idle.elapsed()<Duration::from_secs(60){
        observe().await;
        assert_eq!(state().await,"REALTIME","after {:?}",idle.elapsed());
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let (after,last)=(c.service.counts().await,renewals().await);
    println!("held_minute renewals {} actions {}",last-first,after["actions"]);
    assert!((3..=6).contains(&(last-first)),"{} renewals in a minute",last-first);
    for action in ["structure.mailbox.pulse","structure.mailbox.get","structure.communication.stream.get"]{
        assert_eq!(after["actions"][action],before["actions"][action],"{action}");
    }
    let lost=Instant::now();
    while state().await!="UNCONFIRMED"{
        assert!(lost.elapsed()<Duration::from_secs(16),"a lost host stayed reachable");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    println!("held_lost_host {:?}",lost.elapsed());
    let back=Instant::now();
    loop{
        observe().await;
        if state().await=="REALTIME"{break;}
        assert!(back.elapsed()<Duration::from_secs(12),"a returning host was not reported");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    c.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="requires PostgreSQL, the compact socket and WORKSPACE_SOCKET_COMMANDS=1"]
async fn socket_command_write_drop_reconciles_without_duplicating_message() {
    assert_eq!(std::env::var("PEERWORK_TEST_COMPACT_RECEIVING").as_deref(), Ok("1"));
    assert_eq!(std::env::var("WORKSPACE_SOCKET_COMMANDS").as_deref(), Ok("1"));
    let mut cohort = Cohort::start(1).await;
    cohort.service.config(json!({"resident_worker":true})).await;
    let member = &cohort.members[0];
    let room = peerwork_core::communication::space_conversation_id(&member.options.workspace_id).unwrap();
    // Confirm commands are actively traveling over the compact socket.
    let _ = selected(&cohort.client, "structure.conversation.messages.read", &member.scope, json!({"conversation_id":room})).await;
    let before = cohort.service.counts().await;
    assert!(before["scope_wire"]["command_requests"].as_u64().unwrap_or(0) >= 1, "expected command on socket: {before}");
    assert!(before["socket_commands"].as_u64().unwrap_or(0) >= 1, "fixture should count socket commands: {before}");
    // Drop the receiving socket right after the write commits, before the reply frame leaves.
    cohort.service.config(json!({"drop_socket_action":"structure.conversation.post"})).await;
    let mut post = Invoke::new("socket-drop-write-1", "structure.conversation.post", member.scope.clone(), json!({
        "conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,
        "context":null,"mentions":[cohort.client.actor_id()],"delivery_mode":"MENTIONS",
        "content":{"mode":"WORKSPACE_E2EE"}
    }));
    post.plaintext_message = Some("committed before socket drop".into());
    let op = cohort.client.invoke(post.clone(), Duration::ZERO).await.unwrap();
    // Wait for the write to hit the socket, commit in Postgres, and drop the socket before reply.
    tokio::time::timeout(Duration::from_secs(10), async {
        while cohort.service.counts().await["socket_command_drops"] != 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.unwrap();
    let mid = cohort.service.counts().await;
    assert_eq!(mid["socket_command_drops"], 1, "write should have dropped the socket after commit: {mid}");
    assert_eq!(mid["socket_actions"]["structure.conversation.post"], 1, "write should have arrived on the socket: {mid}");
    // Reconciliation resolves the uncertain write to its committed receipt without duplicating the message.
    let recovered = super::wait_terminal(&cohort.client, &op.operation_id).await;
    assert_eq!(recovered.effect_certainty, "COMMITTED");
    let message_id = structure(&recovered)["message_id"].clone();
    assert!(message_id.is_string());
    // The watcher reconnects and receives the message exactly once.
    let delivered = watch_until(&mut cohort.members[0].watch, |p| p.items.iter()
        .any(|item| item["envelope"]["message"]["message_id"] == message_id)).await;
    let matching = delivered.items.iter().filter(|item| item["envelope"]["message"]["message_id"] == message_id).count();
    assert_eq!(matching, 1, "message must not be duplicated");
    // Replaying the exact same operation returns the same committed message without new events.
    let events_before_replay = cohort.service.counts().await["events"].as_u64().unwrap();
    let replay = cohort.client.invoke(post, Duration::from_secs(10)).await.unwrap();
    assert_eq!(replay.command_id, recovered.command_id);
    assert_eq!(structure(&replay)["message_id"], message_id);
    assert_eq!(cohort.service.counts().await["events"].as_u64().unwrap(), events_before_replay);
    // Subsequent commands work again after the socket reconnects.
    let after_post = cohort.post_text(0, "socket-after-drop-2", "second message after reconnect").await;
    let delivered2 = watch_until(&mut cohort.members[0].watch, |p| p.items.iter()
        .any(|item| item["envelope"]["message"]["message_id"] == after_post["message_id"])).await;
    assert!(delivered2.receiver_link_verified && delivered2.verification_failure.is_none());
    cohort.client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=4)]
#[ignore="requires PostgreSQL, the compact socket, WORKSPACE_HELD_PRESENCE_MS=30000 and WORKSPACE_SOCKET_COMMANDS=1"]
async fn socket_carries_signed_pulse_and_presenting_host_ignores_ephemeral_listeners() {
    use crate::participant_inbox::HostOperation;
    assert_eq!(std::env::var("PEERWORK_TEST_COMPACT_RECEIVING").as_deref(), Ok("1"));
    assert_eq!(std::env::var("WORKSPACE_HELD_PRESENCE_MS").as_deref(), Ok("30000"));
    assert_eq!(std::env::var("WORKSPACE_SOCKET_COMMANDS").as_deref(), Ok("1"));
    let mut cohort = Cohort::start(1).await;
    let options = cohort.members[0].options.clone();
    let scope = cohort.members[0].scope.clone();
    let observe = || async {
        cohort.client.host_operation(&options, HostOperation::PresentationPresence {
            ready: true,
            observed_at: Instant::now(),
        }).await.unwrap();
    };
    let state = || async {
        selected(&cohort.client, "structure.members.read", &scope,
            json!({"view":"COLLABORATION","actor_id":cohort.client.actor_id(),"limit":1})).await["members"][0]["receiving"]["state"].clone()
    };
    let before_host = cohort.service.counts().await;
    let socket_pulses_before = before_host["socket_actions"]["structure.mailbox.pulse"].as_u64().unwrap_or(0);
    let settle = Instant::now();
    loop {
        observe().await;
        let counts = cohort.service.counts().await;
        if state().await == "REALTIME"
            && counts["socket_actions"]["structure.mailbox.pulse"].as_u64().unwrap_or(0) > socket_pulses_before
        {
            break;
        }
        assert!(settle.elapsed() < Duration::from_secs(15), "presenting host never reached REALTIME over socket pulse");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // Drop the initial ProgramWatch so signals starts empty while presenting is true,
    // matching a resident runtime whose short-lived MCP/CLI tools attach and detach.
    let initial = cohort.members.pop().unwrap();
    drop(initial.watch);
    tokio::time::sleep(Duration::from_millis(600)).await;
    observe().await;
    assert_eq!(state().await, "REALTIME");
    let baseline = cohort.service.counts().await;
    for _ in 0..5 {
        observe().await;
        let ephemeral = cohort.client.watch(options.clone()).await.unwrap();
        let snap = ephemeral.page(0, 8).await.unwrap();
        assert!(snap.receiver_link_verified);
        drop(ephemeral);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let after = cohort.service.counts().await;
    assert_eq!(
        after["actions"]["structure.mailbox.pulse"],
        baseline["actions"]["structure.mailbox.pulse"],
        "ephemeral listener attaches/drops must not emit signed pulses while presenting: before={baseline} after={after}"
    );
    assert_eq!(state().await, "REALTIME");
    cohort.client.close().await.unwrap();
}
