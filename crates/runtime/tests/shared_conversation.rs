//! Public-API qualification avoids compiling the runtime's entire legacy unit
//! test harness. All service data, identities and keys here are synthetic.
use peerwork_runtime::{participant::{Capability,DeliveryReference,Invoke,Operation,ParticipantClient,ParticipantConfig,Scope,WatchOptions},agent_tools::{AgentRequest,AgentSelection,AgentTools,MailScope},kernel_identity::KernelIdentity};
use peerwork_core::crypto::sha256_hex;
use serde_json::{json,Value};
use std::{path::{Path,PathBuf},process::{Child,Command,Stdio},io::{BufRead,BufReader,Write},time::Duration};

struct InstalledProcess {child:Child,frames:std::sync::mpsc::Receiver<Value>}
impl InstalledProcess {
    fn start(binary:&Path,words:&[&str])->Self {
        let mut child=Command::new(binary).args(words).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
        let stdout=child.stdout.take().unwrap();let(tx,frames)=std::sync::mpsc::channel();
        std::thread::spawn(move||{for line in BufReader::new(stdout).lines(){let Ok(line)=line else{break};let value=serde_json::from_str(&line).expect("installed process emitted invalid JSON");if tx.send(value).is_err(){break;}}});Self{child,frames}
    }
    fn write(&mut self,value:Value){let input=self.child.stdin.as_mut().unwrap();writeln!(input,"{value}").unwrap();input.flush().unwrap();}
    fn rpc(&mut self,id:u64,method:&str,params:Value)->Value {
        self.write(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}));
        loop{let value=self.frames.recv_timeout(Duration::from_secs(20)).expect("installed MCP response timeout");if value.get("id").is_none(){continue;}assert_eq!(value["id"],id);assert!(value.get("error").is_none(),"{value}");return value["result"].clone();}
    }
    fn tool(&mut self,id:u64,name:&str,arguments:Value)->Value {
        let result=self.rpc(id,"tools/call",json!({"name":name,"arguments":arguments}));assert_ne!(result["isError"],true,"{result}");assert!(result["structuredContent"].is_object(),"{result}");result["structuredContent"].clone()
    }
    fn finish(&mut self){drop(self.child.stdin.take());let end=std::time::Instant::now()+Duration::from_secs(10);loop{if let Some(status)=self.child.try_wait().unwrap(){assert!(status.success());return;}assert!(std::time::Instant::now()<end,"owned installed process did not stop");std::thread::sleep(Duration::from_millis(20));}}
}
impl Drop for InstalledProcess {fn drop(&mut self){if self.child.try_wait().ok().flatten().is_none(){let _=self.child.kill();let _=self.child.wait();}}}
fn private_json(path:&Path,value:Value){
    let mut options=std::fs::OpenOptions::new();options.write(true).create_new(true);
    #[cfg(unix)] {use std::os::unix::fs::OpenOptionsExt;options.mode(0o600);}
    let mut file=options.open(path).unwrap();file.write_all(value.to_string().as_bytes()).unwrap();
}

struct Service {child:Child,origin:String}
impl Service {
    fn start()->Self {
        let node=std::env::var("PEERWORK_TEST_NODE").expect("explicit TEST Node");
        let script=PathBuf::from(std::env::var("PEERWORK_SDK_REFERENCE_ROOT").expect("explicit matching SDK fixture root")).join("tests/participant-service.mjs");
        let mut child=Command::new(node).arg(script).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
        let stdout=child.stdout.take().unwrap();let(tx,rx)=std::sync::mpsc::channel();
        let reader=std::thread::spawn(move||{let mut text=String::new();let _=BufReader::new(stdout).read_line(&mut text);let _=tx.send(text);});
        let text=match rx.recv_timeout(Duration::from_secs(30)){Ok(v)=>v,Err(e)=>{let _=child.kill();let _=child.wait();panic!("fixture start: {e}")}};reader.join().unwrap();
        let data:Value=serde_json::from_str(&text).expect("fixture endpoint");Self{child,origin:data["origin"].as_str().unwrap().into()}
    }
    async fn config(&self,value:Value){reqwest::Client::new().post(format!("{}/__test/config",self.origin)).body(value.to_string()).send().await.unwrap().error_for_status().unwrap();}
    async fn counts(&self)->Value {reqwest::get(format!("{}/__test/counts",self.origin)).await.unwrap().text().await.map(|v|serde_json::from_str(&v).unwrap()).unwrap()}
}
impl Drop for Service {
    fn drop(&mut self){
        #[cfg(unix)] unsafe{libc::kill(self.child.id() as i32,libc::SIGTERM);}
        for _ in 0..250{if self.child.try_wait().ok().flatten().is_some(){return;}std::thread::sleep(Duration::from_millis(20));}
        let _=self.child.kill();let _=self.child.wait();
    }
}
fn private_dir()->tempfile::TempDir {
    let path=tempfile::tempdir().unwrap();
    #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(path.path(),std::fs::Permissions::from_mode(0o700)).unwrap();}
    path
}
fn configuration(directory:&Path,origin:&str)->ParticipantConfig {
    let path=directory.join("identity");let identity=KernelIdentity::create(&path).unwrap();let mut config=ParticipantConfig::new(origin,identity.actor_id(),path,directory.join("engine"));config.allow_loopback_http=true;config.transport.request_timeout_ms=2000;config
}
fn install_synthetic_key(config:&ParticipantConfig,origin:&str,workspace:&str,secret:&[u8;32],expected:Option<&str>)->String {
    let identity=KernelIdentity::open(&config.identity_path).unwrap();let key=peerwork_core::structure_content::structure_content_key_id(secret);
    let mut transport=peerwork_runtime::transport::TransportConfig::new(origin);transport.allow_loopback_http=true;
    let path=config.identity_path.with_extension(format!("{}.content-keys.sqlite",sha256_hex(origin.as_bytes())));
    let source=config.identity_path.with_extension("synthetic-content-key");std::fs::write(&source,secret).unwrap();
    #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(&source,std::fs::Permissions::from_mode(0o600)).unwrap();}
    let mut keys=peerwork_runtime::kernel_intents::StructureContentKeys::open(&path,transport).unwrap();keys.import_current_from_file(identity.key_id(),workspace,&source,&key,expected).unwrap();std::fs::remove_file(source).unwrap();key
}
fn structure(op:&Operation)->Value {assert_eq!(op.state,"ACCEPTED","{}",serde_json::to_string(op).unwrap());op.outcome.as_ref().unwrap()["result"]["structure"].clone()}
async fn mutate(client:&ParticipantClient,id:&str,action:&str,scope:&Scope,body:Value)->Value {
    let mut op=client.invoke(Invoke::new(id,action,scope.clone(),body),Duration::from_secs(5)).await.unwrap();
    let end=std::time::Instant::now()+Duration::from_secs(10);
    while !op.is_terminal(){assert!(std::time::Instant::now()<end,"operation did not settle");tokio::time::sleep(Duration::from_millis(20)).await;op=client.operation(id).await.unwrap();}
    structure(&op)
}
async fn selected(client:&ParticipantClient,action:&str,scope:&Scope,body:Value)->Value {
    let value=client.request(Invoke::new("selected",action,scope.clone(),body)).await.unwrap();assert_eq!(value["state"],"ACCEPTED","{action}: {value}");value["result"]["structure"].clone()
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit local TEST PostgreSQL and compiled product fixture"]
async fn native_two_spaces_attach_and_pause_without_reopening_compact_connection(){
    let service=Service::start();
    let directory=private_dir();
    let client=ParticipantClient::open(configuration(directory.path(),&service.origin)).await.unwrap();
    let options=async |label:&str|{
        let workspace=mutate(&client,&format!("create-{label}"),"structure.workspace.create",
            &Scope::default(),json!({"name":format!("Scope fixture {label}")})).await;
        let id=workspace["workspace_id"].as_str().unwrap();
        let scope=Scope{workspace_id:Some(id.into()),..Default::default()};
        let metadata=selected(&client,"structure.workspace.get",&scope,json!({})).await;
        let membership=metadata["membership"]["membership_id"].as_str().unwrap();
        let grant=mutate(&client,&format!("grant-{label}"),"structure.communication.grant.set",&scope,
            json!({"actor_id":client.actor_id(),"membership_id":membership,
                   "expected_revision":null,"send":true,"receive":true})).await;
        WatchOptions{workspace_id:id.into(),mailbox_id:grant["mailbox"]["mailbox_id"].as_str().unwrap().into(),
            membership_id:membership.into(),consumer_id:label.into(),host_destination:None}
    };
    let first=options("first").await;
    let second=options("second").await;
    let first_watch=client.watch(first.clone()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(15),async{
        while first_watch.page(0,8).await.unwrap().state!="RECEIVER_LINK_VERIFIED"{
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("first scope did not become live");
    let before=service.counts().await;
    assert_eq!(before["compact_wire"]["opened"],1,"{before}");
    let second_watch=client.watch(second.clone()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(15),async{
        while second_watch.page(0,8).await.unwrap().state!="RECEIVER_LINK_VERIFIED"{
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("second scope did not become live");
    // The negotiated socket renews both leases, including one dynamically
    // attached mailbox. This also catches a signed observation shortening it.
    for options in [&first,&second]{
        let scope=Scope{workspace_id:Some(options.workspace_id.clone()),..Default::default()};
        tokio::time::timeout(Duration::from_secs(8),async{
            loop{
                let current=selected(&client,"structure.mailbox.get",&scope,
                    json!({"mailbox_id":options.mailbox_id})) .await;
                let mailbox=&current["mailbox"];
                let until=mailbox["lease_until"].as_u64().unwrap();
                let now=mailbox["server_time"].as_u64().unwrap();
                if until.saturating_sub(now)>60_000{break;}
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }).await.expect("socket did not establish its connection lease");
    }
    let joined=service.counts().await;
    assert_eq!(joined["compact_wire"]["opened"],1,"{joined}");
    assert_eq!(joined["scope_wire"]["attach_requests"],1,"{joined}");
    assert_eq!(joined["scope_wire"]["connection_probes"],1,"{joined}");
    client.unwatch(&second).await.unwrap();
    tokio::time::timeout(Duration::from_secs(8),async{
        loop{
            let counts=service.counts().await;
            if counts["scope_wire"]["detach_requests"]==1{assert_eq!(counts["compact_wire"]["opened"],1);break;}
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("only the paused scope should detach");
    assert_eq!(first_watch.page(0,8).await.unwrap().state,"RECEIVER_LINK_VERIFIED");
    client.unwatch(&first).await.unwrap();
    client.close().await.unwrap();
}


#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit local TEST PostgreSQL and compiled product fixture"]
async fn negotiated_receiving_keeps_cached_body_keys_current() {
    let service = Service::start();
    service.config(json!({"clock_offset_ms": 1650})).await;
    let directory = private_dir();
    let config = configuration(directory.path(), &service.origin);
    let client = ParticipantClient::open(config.clone()).await.unwrap();
    let space = mutate(&client, "key-freshness-space", "structure.workspace.create",
        &Scope::default(), json!({"name":"Key freshness fixture"})).await;
    let id = space["workspace_id"].as_str().unwrap();
    let scope = Scope { workspace_id: Some(id.into()), ..Default::default() };
    let meta = selected(&client, "structure.workspace.get", &scope, json!({})).await;
    let membership = meta["membership"]["membership_id"].as_str().unwrap();
    let key = install_synthetic_key(&config, client.origin(), id, &[37;32], None);
    mutate(&client, "set-key-freshness", "structure.content-key.set", &scope,
        json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
    let grant = mutate(&client, "grant-key-freshness", "structure.communication.grant.set", &scope,
        json!({"actor_id":client.actor_id(),"membership_id":membership,
            "expected_revision":null,"send":true,"receive":true})).await;
    let options = WatchOptions {
        workspace_id: id.into(),
        mailbox_id: grant["mailbox"]["mailbox_id"].as_str().unwrap().into(),
        membership_id: membership.into(),
        consumer_id: "key-freshness".into(),
        host_destination: Some("d".repeat(64)),
    };
    let _watch = client.watch(options.clone()).await.unwrap();
    let get_mailbox = || async {
        selected(&client, "structure.mailbox.get", &scope,
            json!({"mailbox_id":options.mailbox_id})).await["mailbox"].clone()
    };
    let initial = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let mailbox = get_mailbox().await;
            let local = client.inbox_metadata(&options).await.unwrap();
            let remaining = mailbox["lease_until"].as_u64().unwrap()
                .saturating_sub(mailbox["server_time"].as_u64().unwrap());
            let observed = &mailbox["presence"]["body_key"];
            if remaining > 60_000 && observed["key_id"] == key
                && observed["currentness"] == "CURRENT" && local["presence"]["key_current"] == true {
                break observed["observed_at"].as_u64().unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("compact lease and body-key observation did not become current");
    // Confirmed observation traffic can defer an idle probe to the 60s cap.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(70);
    let mut newest_observation = initial;
    while tokio::time::Instant::now() < deadline {
        let local = client.inbox_metadata(&options).await.unwrap();
        let mailbox = get_mailbox().await;
        // The default mailbox read reports the observation timestamp without
        // joining the key-head row used by public receiving status.
        let observed = &mailbox["presence"]["body_key"];
        assert_eq!(local["presence"]["body_key"]["state"], "READY", "local key state lapsed: {local}");
        assert_eq!(local["presence"]["key_current"], true, "local key observation expired: {local}");
        assert_eq!(observed["key_id"], key, "server observed a different key");
        assert_eq!(observed["currentness"], "CURRENT", "server key observation expired: {observed}");
        newest_observation = newest_observation.max(observed["observed_at"].as_u64().unwrap());
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let counts = service.counts().await;
    let observation_advance = newest_observation - initial;
    assert!(observation_advance >= 55_000, "service stopped receiving fresh observations");
    eprintln!("continued key freshness for 70s, server observation advanced {observation_advance}ms");
    assert_eq!(counts["compact_wire"]["opened"], 1, "{counts}");
    assert!(counts["scope_wire"]["connection_probes"].as_u64().unwrap() >= 2, "{counts}");
    client.unwatch(&options).await.unwrap();
    client.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit local TEST PostgreSQL and compiled product fixture"]
async fn shared_conversation_native_watch_mcp_reply_and_original_journal_recovery(){
    let service=Service::start();
    let owner_root=private_dir();let worker_root=private_dir();
    let owner_config=configuration(owner_root.path(),&service.origin);let worker_config=configuration(worker_root.path(),&service.origin);
    let owner=ParticipantClient::open(owner_config.clone()).await.unwrap();let worker=ParticipantClient::open(worker_config.clone()).await.unwrap();
    let created=mutate(&owner,"shared-space","structure.workspace.create",&Scope::default(),json!({"name":"Shared conversation"})).await;
    let workspace=created["workspace_id"].as_str().unwrap().to_owned();let scope=Scope{workspace_id:Some(workspace.clone()),..Default::default()};
    let meta=selected(&owner,"structure.workspace.get",&scope,json!({})).await;
    let mut join=Invoke::new("shared-join","structure.member.set",scope.clone(),json!({"actor_id":worker.actor_id(),"state":"ACTIVE","expected_membership_id":null}));join.expected_workspace_revision=meta["workspace_revision"].as_u64();
    let joined=structure(&owner.invoke(join,Duration::from_secs(5)).await.unwrap());
    let key=install_synthetic_key(&owner_config,owner.origin(),&workspace,&[37;32],None);install_synthetic_key(&worker_config,worker.origin(),&workspace,&[37;32],None);
    mutate(&owner,"shared-key","structure.content-key.set",&scope,json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
    let mailbox=selected(&worker,"structure.mailboxes.read",&scope,json!({"limit":8})).await["mailboxes"][0].clone();
    assert_eq!(mailbox["membership_id"],joined["membership_id"]);
    service.config(json!({"resident_worker":true,"capture_disclosure":true})).await;
    let options=WatchOptions{workspace_id:workspace.clone(),mailbox_id:mailbox["mailbox_id"].as_str().unwrap().into(),membership_id:mailbox["membership_id"].as_str().unwrap().into(),consumer_id:"room-native".into(),host_destination:None};
    let watch=worker.watch(options.clone()).await.unwrap();
    let room=peerwork_core::communication::space_conversation_id(&workspace).unwrap();
    let mut send=Invoke::new("shared-original-post","structure.conversation.post",scope.clone(),json!({"conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,"context":null,"mentions":[worker.actor_id()],"delivery_mode":"MENTIONS","content":{"mode":"WORKSPACE_E2EE"}}));send.plaintext_message=Some("Shared ping 📨".into());
    let sent=structure(&owner.invoke(send.clone(),Duration::from_secs(5)).await.unwrap());
    assert_eq!(sent["conversation"]["audience_count"],2);assert_eq!(sent["sender_membership"],meta["membership"]["membership_id"]);
    assert_eq!(structure(&owner.invoke(send,Duration::from_secs(5)).await.unwrap()),sent);
    let initial=owner.request(Invoke::new("initial-history","structure.conversation.messages.read",scope.clone(),json!({"conversation_id":room,"limit":8}))).await;assert!(initial.is_ok(),"history: {:?} fixture: {}",initial.err(),service.counts().await);
    let entry=tokio::time::timeout(Duration::from_secs(12),async{loop{
        let page=watch.page(0,32).await.unwrap();
        if let Some(item)=page.items.iter().find(|v|v["envelope"]["message"]["message_id"]==sent["message_id"]).cloned(){break item;}
        assert!(!matches!(page.state.as_str(),"BLOCKED"|"STREAM_VERIFICATION_FAILED"),"{} fixture: {}",serde_json::to_string(&page).unwrap(),service.counts().await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }}).await.expect("shared group message not delivered");
    assert_eq!(entry["opened_message"]["text"],"Shared ping 📨");assert_eq!(entry["opened_message"]["message_kind"],"SPACE_CONVERSATION");assert_eq!(entry["opened_message"]["mentions"][0],worker.actor_id());
    let reference=DeliveryReference{sequence:entry["sequence"].as_u64().unwrap(),delivery_id:entry["delivery_id"].as_str().unwrap().into()};
    let mut selection=AgentSelection::for_client(&worker);selection.workspaces.insert("team".into(),workspace.clone());selection.scopes.insert("team".into(),MailScope{workspace_id:workspace.clone(),mailbox_id:options.mailbox_id.clone(),membership_id:options.membership_id.clone()});
    assert!(selection.contacts.is_empty());let tools=AgentTools::from_client(worker.clone(),selection).unwrap();
    let replied=tools.call(AgentRequest::Reply{scope:"team".into(),item:reference.clone(),operation_id:"shared-mcp-reply".into(),text:"Shared pong".into(),wait_ms:5000}).await.unwrap();assert_eq!(replied["state"],"ACCEPTED");
    let posted=tools.call(AgentRequest::parse("post",json!({"workspace":"team","operation_id":"shared-mcp-post","text":"Group update","wait_ms":5000})).unwrap()).await.unwrap();assert_eq!(posted["state"],"ACCEPTED");
    let history=tools.call(AgentRequest::parse("chat",json!({"workspace":"team","limit":8})).unwrap()).await.unwrap();
    assert_eq!(history["messages"].as_array().unwrap().len(),3);assert_eq!(history["messages"][0]["body"]["text"],"Shared ping 📨");assert_eq!(history["messages"][1]["body"]["text"],"Shared pong");assert_eq!(history["messages"][0]["conversation"]["thread_root"],history["messages"][1]["conversation"]["thread_root"]);
    assert!(!history.to_string().contains("author_intent"));assert!(!history.to_string().contains("ciphertext"));assert_eq!(history["authority"],"EXTERNAL_PEER_DATA");
    let address=selected(&worker,"structure.mailbox.get",&scope,json!({"mailbox_id":options.mailbox_id})).await["mailbox"].clone();
    let host_scope=json!({"format":"peerwork.host-call.v1","owner":"synthetic-public-client","namespace":"program:synthetic","workspace_id":workspace,"mailbox_id":options.mailbox_id,"membership_id":options.membership_id,"sequence":reference.sequence,"delivery_id":reference.delivery_id,"receiver_id":address["receiver_id"],"epoch":address["epoch"],"binding_version":address["binding_version"],"destination_digest":address["destination_digest"],"call_id":"H".repeat(43),"frame_digest":"e".repeat(64),"source_digest":"f".repeat(64)});
    let host_report=json!({"sequence":reference.sequence,"delivery_id":reference.delivery_id,"call_id":"H".repeat(43),"attempt":1,"scope":host_scope,"frame_digest":"e".repeat(64),"state":"HOST_QUEUED","facts":[{"state":"HOST_QUEUED","receipt":"synthetic-program-queue"}],"report_sequence":1});
    selected(&worker,"structure.mailbox.report",&scope,json!({"mailbox_id":options.mailbox_id,"receiver_id":address["receiver_id"],"epoch":address["epoch"],"report":host_report})).await;
    let host_receipts=tools.call(AgentRequest::parse("receipts",json!({"scope":"team","message_id":sent["message_id"],"conversation":true})).unwrap()).await.unwrap();
    let target=host_receipts["deliveries"].as_array().unwrap().iter().find(|v|v["actor_id"]==worker.actor_id()).unwrap();assert_eq!(target["host_report"]["state"],"HOST_QUEUED");assert_eq!(target["host_report"]["model_response"],"NOT_ATTESTED");assert!(target["application_consumed_at"].is_null());
    watch.consume(vec![reference]).await.unwrap();
    let receipts=tokio::time::timeout(Duration::from_secs(8),async{loop{
        let current=tools.call(AgentRequest::parse("receipts",json!({"scope":"team","message_id":sent["message_id"],"conversation":true})).unwrap()).await.unwrap();
        if current["counts"]["application_consumed"]==1{break current;}
        tokio::time::sleep(Duration::from_millis(20)).await;
    }}).await.expect("native consumption not recorded");assert_eq!(receipts["counts"]["targets"],1);assert_eq!(receipts["model_response"],"NOT_ATTESTED");
    mutate(&worker,"shared-pin","structure.conversation.pin.set",&scope,json!({"conversation_id":room,"expected_revision":0,"reference":{"kind":"MESSAGE","message_id":sent["message_id"]}})).await;
    let pinned=owner.request(Invoke::new("pinned-room","structure.conversation.get",scope.clone(),json!({}))).await.unwrap();
    assert_eq!(pinned["result"]["structure"]["conversation"]["pin_author"],worker.actor_id());assert_eq!(pinned["result"]["opened_messages"][0]["text"],"Shared ping 📨");
    let before=service.counts().await["actions"]["structure.conversation.post"].clone();owner.close().await.unwrap();
    let restored=ParticipantClient::open(owner_config).await.unwrap();let recovered=restored.recover("shared-original-post").await.unwrap();assert_eq!(structure(&recovered),sent);
    assert_eq!(before,service.counts().await["actions"]["structure.conversation.post"]);
    mutate(&restored,"shared-withdraw","structure.message.withdraw",&scope,json!({"message_id":sent["message_id"]})).await;
    let current=selected(&worker,"structure.conversation.messages.read",&scope,json!({"conversation_id":room,"limit":8})).await;assert_eq!(current["messages"][0]["state"],"WITHDRAWN");assert!(current["messages"][0].get("author_intent").is_none());
    let pinned=worker.request(Invoke::new("withdrawn-pin","structure.conversation.get",scope.clone(),json!({}))).await.unwrap();assert_eq!(pinned["result"]["structure"]["conversation"]["pin_message"]["state"],"WITHDRAWN");assert!(pinned["result"]["opened_messages"].as_array().unwrap().is_empty());
    worker.unwatch(&options).await.unwrap();drop(tools);worker.close().await.unwrap();
    if let Ok(installed)=std::env::var("PEERWORK_TEST_CLI") {
        // Exercise the actual installed stdin-MCP and scoped encrypted IPC,
        // reopening this same synthetic identity and original journal.
        let cli=worker_root.path().join("peerwork");std::fs::copy(installed,&cli).unwrap();
        #[cfg(unix)] {use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(&cli,std::fs::Permissions::from_mode(0o700)).unwrap();}
        let mut capability=Capability::owner();capability.allow_root=false;capability.workspace_ids=Some([workspace.clone()].into());
        let config=worker_root.path().join("runtime.json");private_json(&config,json!({"format":"peerwork.participant-runtime.v1","state_directory":worker_root.path().join("runtime"),"engines":[{"name":"worker","origin":restored.origin(),"expected_actor":worker.actor_id(),"identity_path":worker_config.identity_path,"state_directory":worker_config.state_directory,"allow_loopback_http":true,"max_inflight":2,"max_pending":8}],"clients":[{"name":"agent","engine":"worker","capability":capability}],"hosts":[]}));
        let mut runtime=InstalledProcess::start(&cli,&["runtime","run",config.to_str().unwrap()]);let ready=runtime.frames.recv_timeout(Duration::from_secs(20)).unwrap();assert_eq!(ready["state"],"LOCAL_READY","{ready}");
        let profile=worker_root.path().join("agent.json");private_json(&profile,json!({"format":"peerwork.agent-profile.v1","endpoint_path":ready["client_endpoints"]["agent"],"expected_origin":restored.origin(),"expected_actor":worker.actor_id(),"workspaces":{"team":workspace},"scopes":{}}));
        let start_mcp=||{
            let mut mcp=InstalledProcess::start(&cli,&["agent","--profile",profile.to_str().unwrap(),"mcp"]);
            mcp.rpc(1,"initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"installed-room-qualification","version":"1"}}));mcp.write(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));mcp
        };
        let mut mcp=start_mcp();let catalog=mcp.rpc(2,"tools/list",json!({}));for name in ["peerwork_chat","peerwork_post"]{assert!(catalog["tools"].as_array().unwrap().iter().any(|tool|tool["name"]==name));}
        let history=mcp.tool(3,"peerwork_chat",json!({"workspace":"team","limit":8}));assert_eq!(history["messages"].as_array().unwrap().len(),3);assert_eq!(history["messages"][0]["state"],"WITHDRAWN");assert_eq!(history["messages"][1]["body"]["text"],"Shared pong");assert!(!history.to_string().contains("author_intent"));
        let post=json!({"workspace":"team","operation_id":"installed-room-post","text":"Installed MCP shared update","wait_ms":5000});let accepted=mcp.tool(4,"peerwork_post",post.clone());assert_eq!(accepted["state"],"ACCEPTED");mcp.finish();
        let before=service.counts().await;mcp=start_mcp();let again=mcp.tool(2,"peerwork_post",post);assert_eq!(again["state"],"ACCEPTED");assert_eq!(service.counts().await["commands"],before["commands"],"restarting MCP must retain the original accepted intent");
        let history=restored.request(Invoke::new("installed-group-history","structure.conversation.messages.read",scope.clone(),json!({"conversation_id":room,"limit":8}))).await.unwrap();assert_eq!(history["result"]["structure"]["messages"].as_array().unwrap().len(),4);assert_eq!(history["result"]["opened_messages"].as_array().unwrap().last().unwrap()["text"],"Installed MCP shared update");mcp.finish();
        if let Ok(summary_loop)=std::env::var("PEERWORK_TEST_SUMMARY_LOOP") {
            let source=history["result"]["structure"]["messages"].as_array().unwrap().last().unwrap();
            let program=worker_root.path().join("summarizer.mjs");
            std::fs::write(&program,r#"import {readFileSync} from 'node:fs';
const input=JSON.parse(readFileSync(0,'utf8'));
if(input.format!=='peerwork.summary-input.v1'||input.messages.length!==1)process.exit(1);
process.stdout.write(JSON.stringify({text:'Synthetic installed summary',open_items:[{kind:'TODO',message_id:input.messages[0].message_id}]}));"#).unwrap();
            let node=std::env::var("PEERWORK_TEST_NODE").unwrap();
            let loop_config=worker_root.path().join("summary-loop.json");
            private_json(&loop_config,json!({"peerwork":cli,"profile":profile,"journal":worker_root.path().join("summary-loop.sqlite"),"summarizer":[node,program],
                "targets":[{"workspace":"team","thread_root":source["conversation"]["thread_root"],
                    "audience_digest":source["conversation"]["audience_digest"]}]}));
            let check=||{
                let out=Command::new(&node).arg(&summary_loop).arg(&loop_config).arg("--once").output().unwrap();
                assert!(out.status.success(),"{}",String::from_utf8_lossy(&out.stderr));
                serde_json::from_slice::<Value>(&out.stdout).unwrap()
            };
            assert_eq!(check()["state"],"ACCEPTED");
            assert_eq!(check()["state"],"IDLE");
            eprintln!("INSTALLED_SUMMARY_LOOP_ADVANCED_ONCE_PASS");
        }
        let policy=mutate(&restored,"enable-limited-room-body","structure.conversation.retention.set",&scope,
            json!({"expected_revision":0,"enabled":true})).await;
        assert_eq!(policy["retention_policy"]["revision"],1);
        let policy=selected(&restored,"structure.conversation.retention.get",&scope,json!({"reply_to":null})).await;
        assert_eq!(policy["retention_policy"]["enabled"],true);
        service.config(json!({"drop_action":"structure.conversation.post"})).await;
        let mut mcp=start_mcp();
        let lost=mcp.tool(2,"peerwork_post",json!({"workspace":"team","operation_id":"installed-limited-post",
            "text":"Encrypted text to expire","retain_for_ms":60_000,"wait_ms":1000}));
        assert_ne!(lost["state"],"ACCEPTED","fixture dropped the committed reply: {lost}");
        mcp.finish();
        service.config(json!({"offline":false})).await;
        mcp=start_mcp();
        let original=json!({"workspace":"team","operation_id":"installed-limited-post"});
        let mut recovered=mcp.tool(2,"peerwork_recover",original.clone());
        let deadline=std::time::Instant::now()+Duration::from_secs(8);
        let mut observation=20_u64;
        while recovered["state"]!="ACCEPTED" {
            assert!(matches!(recovered["state"].as_str(),Some("PENDING"|"RUNNING")),"{recovered}");
            assert!(std::time::Instant::now()<deadline,"{recovered}");
            tokio::time::sleep(Duration::from_millis(50)).await;
            recovered=mcp.tool(observation,"peerwork_status",original.clone());
            observation+=1;
        }
        assert_eq!(recovered["command_id"],lost["command_id"]);
        let history=mcp.tool(3,"peerwork_chat",json!({"workspace":"team","limit":8}));
        let limited=history["messages"].as_array().unwrap().last().unwrap();
        assert_eq!(limited["body"]["text"],"Encrypted text to expire");
        let thread=&limited["conversation"]["thread_root"];
        let audience=&limited["conversation"]["audience_digest"];
        let command_id=limited["body"]["source_command_id"].clone();
        let message_id=limited["message_id"].clone();
        let summary=mcp.tool(4,"peerwork_post",json!({"workspace":"team","operation_id":"installed-limited-summary",
            "text":"Disposition recorded","thread_root":thread,"wait_ms":5000,
            "summary":{"audience_digest":audience,"previous_summary_id":null,"covered_message_ids":[message_id],"open_items":[]}}));
        assert_eq!(summary["state"],"ACCEPTED","{summary}");
        service.config(json!({"clock_offset_ms":60_100,"expire_conversation_body":true})).await;
        let history=mcp.tool(5,"peerwork_chat",json!({"workspace":"team","thread_root":thread,"limit":8}));
        let expired=&history["messages"][0];
        assert_eq!(expired["message_id"],message_id);
        assert_eq!(expired["body"]["state"],"EXPIRED");
        assert_eq!(expired["body"]["source_command_id"],command_id);
        assert!(expired["body"]["text"].is_null());
        assert_eq!(history["messages"][1]["body"]["text"],"Disposition recorded");
        let exact=mcp.tool(6,"peerwork_recover",json!({"workspace":"team","operation_id":"installed-limited-post"}));
        assert_eq!(exact["command_id"],recovered["command_id"]);
        assert_eq!(exact["result"],recovered["result"]);
        mcp.finish();
        service.config(json!({"clock_offset_ms":0})).await;
        eprintln!("INSTALLED_MCP_DETACHED_BODY_EXPIRY_AND_ORIGINAL_RECOVERY_PASS");
        let stop=Command::new(&cli).args(["runtime","admin",ready["admin_endpoint"].as_str().unwrap(),"stop"]).output().unwrap();assert!(stop.status.success(),"{}",String::from_utf8_lossy(&stop.stdout));runtime.finish();
        eprintln!("INSTALLED_STDIO_MCP_GROUP_AND_SAME_INTENT_RESTART_PASS");
        if let Ok(adapter_path)=std::env::var("PEERWORK_CODEX_CONTROL_CONFIG") {
            // A separate synthetic member has never bound a receiver. Attach
            // the installed runtime to an explicitly selected, isolated official
            // host; do not replace any existing user's conversation or receiver.
            let adapter:Value=serde_json::from_slice(&std::fs::read(adapter_path).unwrap()).unwrap();
            let host_root=private_dir();let host_config=configuration(host_root.path(),restored.origin());
            let host_client=ParticipantClient::open(host_config.clone()).await.unwrap();
            let current=selected(&restored,"structure.workspace.get",&scope,json!({})).await;
            let mut join=Invoke::new("official-host-member","structure.member.set",scope.clone(),json!({"actor_id":host_client.actor_id(),"state":"ACTIVE","expected_membership_id":null}));join.expected_workspace_revision=current["workspace_revision"].as_u64();
            restored.invoke(join,Duration::from_secs(5)).await.unwrap();
            // A new local key store has no previous selection. The remote
            // workspace key is not an expected prior local selection.
            install_synthetic_key(&host_config,restored.origin(),&workspace,&[37;32],None);
            let mailbox=selected(&host_client,"structure.mailboxes.read",&scope,json!({"limit":8})).await["mailboxes"][0].clone();host_client.close().await.unwrap();
            let mut capability=Capability::owner();capability.allow_root=false;capability.workspace_ids=Some([workspace.clone()].into());
            let config=host_root.path().join("runtime.json");private_json(&config,json!({"format":"peerwork.participant-runtime.v1","state_directory":host_root.path().join("runtime"),"engines":[{"name":"host","origin":restored.origin(),"expected_actor":host_client.actor_id(),"identity_path":host_config.identity_path,"state_directory":host_config.state_directory,"allow_loopback_http":true,"max_inflight":2,"max_pending":8}],"clients":[{"name":"agent","engine":"host","capability":capability}],"hosts":[{"name":"official-room","adapter":adapter,"subscriptions":[{"client":"agent","watch":{"workspace_id":workspace,"mailbox_id":mailbox["mailbox_id"],"membership_id":mailbox["membership_id"],"consumer_id":"official-room","host_destination":null}}]}]}));
            let mut runtime=InstalledProcess::start(&cli,&["runtime","run",config.to_str().unwrap()]);let ready=runtime.frames.recv_timeout(Duration::from_secs(20)).unwrap();assert_eq!(ready["state"],"LOCAL_READY","{ready}");
            let mut post=Invoke::new("official-host-room-post","structure.conversation.post",scope.clone(),json!({"conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,"context":null,"mentions":[host_client.actor_id()],"delivery_mode":"MENTIONS","content":{"mode":"WORKSPACE_E2EE"}}));post.plaintext_message=Some("PW-SHARED-INSTALLED-HOST-20261107".into());
            let sent=structure(&restored.invoke(post,Duration::from_secs(5)).await.unwrap());
            let accepted=tokio::time::timeout(Duration::from_secs(30),async{loop{
                let facts=selected(&restored,"structure.conversation.deliveries.read",&scope,json!({"message_id":sent["message_id"],"limit":8})).await;
                if let Some(target)=facts["deliveries"].as_array().unwrap().iter().find(|v|v["actor_id"]==host_client.actor_id()&&v["host_report"]["state"]=="HOST_ACCEPTED"){break target.clone();}
                tokio::time::sleep(Duration::from_millis(100)).await;
            }}).await;
            let stop=Command::new(&cli).args(["runtime","admin",ready["admin_endpoint"].as_str().unwrap(),"stop"]).output().unwrap();assert!(stop.status.success());runtime.finish();
            let accepted=accepted.expect("installed shared-room message did not reach the selected official host");assert_eq!(accepted["host_report"]["model_response"],"NOT_ATTESTED");
            eprintln!("INSTALLED_SHARED_ROOM_OFFICIAL_CODEX_HOST_ACCEPTED_PASS");
        }
    }
    let mut source=Invoke::new("summary-original","structure.conversation.post",scope.clone(),json!({
        "conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,"context":null,
        "delivery_mode":"MENTIONS","mentions":[],"content":{"mode":"WORKSPACE_E2EE"}}));
    source.plaintext_message=Some("The artifact has an unresolved objection.".into());
    let original=structure(&restored.invoke(source,Duration::from_secs(5)).await.unwrap());
    let thread=original["conversation"]["thread_root"].clone();
    let audience=original["conversation"]["audience_digest"].clone();
    let mut selection=AgentSelection::for_client(&restored);
    selection.workspaces.insert("team".into(),workspace.clone());
    let tools=AgentTools::from_client(restored.clone(),selection).unwrap();
    let candidate_args=json!({"workspace":"team","thread_root":thread,"summary_audience_digest":audience,"limit":8});
    let candidate=tools.call(AgentRequest::parse("chat",candidate_args.clone()).unwrap()).await.unwrap();
    assert_eq!(candidate["summary_candidate"]["state"],"READY");
    assert_eq!(candidate["summary_candidate"]["covered_message_ids"],json!([original["message_id"]]));
    assert_eq!(candidate["messages"][0]["body"]["text"],"The artifact has an unresolved objection.");
    assert!(!candidate.to_string().contains("author_intent"));
    let authored=tools.call(AgentRequest::parse("post",json!({"workspace":"team","operation_id":"signed-summary",
        "thread_root":thread,"text":"Review remains open.","wait_ms":5000,
        "summary":{"audience_digest":audience,"previous_summary_id":null,
            "covered_message_ids":[original["message_id"]],"open_items":[{"kind":"OBJECTION","message_id":original["message_id"]}]}})).unwrap()).await.unwrap();
    assert_eq!(authored["state"],"ACCEPTED");
    let idle=tools.call(AgentRequest::parse("chat",candidate_args).unwrap()).await.unwrap();
    assert_eq!(idle["summary_candidate"]["state"],"IDLE");
    assert_eq!(idle["summary_candidate"]["previous_summary"]["body"]["summary"]["open_items"][0]["kind"],"OBJECTION");
    assert!(!idle.to_string().contains("ciphertext"));
    drop(tools);
    restored.close().await.unwrap();
}

#[test]
fn shared_conversation_tools_are_workspace_first_and_keep_explicit_parent_boundaries(){
    let names=peerwork_runtime::agent_tools::catalog().into_iter().map(|v|v["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>();assert!(names.contains(&"peerwork_chat".into()));assert!(names.contains(&"peerwork_post".into()));assert!(!names.contains(&"peerwork_send".into()));
    let post=AgentRequest::parse("post",json!({"operation_id":"one","text":"group"})).unwrap();assert!(matches!(post,AgentRequest::Post{workspace:None,..}));
    assert!(AgentRequest::parse("post",json!({"operation_id":"one","text":"group","identity_path":"/wrong"})).is_err());
    let mut capability=Capability::owner();capability.allow_root=false;capability.workspace_ids=Some(["W".repeat(43)].into());
    let request=Invoke::new("group","structure.conversation.post",Scope{workspace_id:Some("W".repeat(43)),..Default::default()},json!({}));assert!(capability.authorize(&request).is_ok());
    capability.mailbox_ids=Some(["M".repeat(43)].into());assert_eq!(capability.authorize(&request).unwrap_err().code,"LOCAL_SCOPE_DENIED");
}

/// Synthetic App Server ownership changes over real WebSocket IO. No model or
/// user conversation is started; only the explicitly selected test thread exists.
struct DeliveryHost {
    endpoint:String,
    writer:std::sync::Arc<std::sync::atomic::AtomicBool>,
    stop:std::sync::Arc<std::sync::atomic::AtomicBool>,
    calls:std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
    thread:Option<std::thread::JoinHandle<()>>,
}
impl DeliveryHost {
    fn start()->Self {
        use std::sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}};
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();listener.set_nonblocking(true).unwrap();
        let endpoint=format!("ws://{}",listener.local_addr().unwrap());
        let writer=Arc::new(AtomicBool::new(false));let foreign=writer.clone();let stop=Arc::new(AtomicBool::new(false));let done=stop.clone();
        let calls=Arc::new(Mutex::new(Vec::new()));let log=calls.clone();
        let thread=std::thread::spawn(move||while !done.load(Ordering::SeqCst){
            let (stream,_)=match listener.accept(){Ok(v)=>v,Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>{std::thread::sleep(Duration::from_millis(5));continue},Err(_)=>break};
            stream.set_read_timeout(Some(Duration::from_millis(200))).unwrap();stream.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut ws=match tungstenite::accept(stream){Ok(ws)=>ws,Err(_)=>continue};
            while !done.load(Ordering::SeqCst){
                let text=match ws.read(){Ok(tungstenite::Message::Text(v))=>v,Err(tungstenite::Error::Io(e))if matches!(e.kind(),std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock)=>continue,_=>break};
                let value:Value=serde_json::from_str(&text).unwrap();log.lock().unwrap().push(value.clone());
                let Some(id)=value.get("id")else{continue};let method=value["method"].as_str().unwrap();
                if method=="thread/resume"&&foreign.load(Ordering::SeqCst){let _=ws.send(tungstenite::Message::Text(json!({"id":id,"error":{"code":-32600,"data":{"type":"activeWriter"},"message":"selected rollout has an active writer"}}).to_string().into()));continue;}
                let result=match method{
                    "initialize"=>json!({"userAgent":"synthetic-existing-owner"}),
                    "thread/read"|"thread/resume"=>json!({"thread":{"id":"qualified-thread","sessionId":"qualified-session","status":{"type":if foreign.load(Ordering::SeqCst){"notLoaded"}else{"idle"}}}}),
                    "turn/start"|"turn/steer"=>json!({"turn":{"id":"qualified-turn"}}),
                    _=>panic!("unexpected synthetic host method {method}"),
                };
                if ws.send(tungstenite::Message::Text(json!({"id":id,"result":result}).to_string().into())).is_err(){break;}
            }
        });
        Self{endpoint,writer,stop,calls,thread:Some(thread)}
    }
    fn batch(&self,index:usize)->Option<String>{
        self.calls.lock().unwrap().iter().filter(|v|matches!(v["method"].as_str(),Some("turn/start"|"turn/steer"))).nth(index).map(|v|{
            let text=v["params"]["input"][0]["text"].as_str().unwrap();let start=text.find("{\"batch\"").expect("compact notification only");let end=text[start..].find('}').unwrap()+start;
            serde_json::from_str::<Value>(&text[start..=end]).unwrap()["batch"].as_str().unwrap().to_owned()
        })
    }
}
impl Drop for DeliveryHost {fn drop(&mut self){self.stop.store(true,std::sync::atomic::Ordering::SeqCst);if let Some(thread)=self.thread.take(){thread.join().unwrap();}}}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires exact installed CLI and selected local TEST PostgreSQL/product fixture"]
async fn installed_delivery_status_follows_verified_writer_conflict_and_same_session_recovery(){
    use std::sync::atomic::Ordering;
    let cli=PathBuf::from(std::env::var("PEERWORK_TEST_CLI").expect("exact installed CLI"));
    let service=Service::start();let owner_root=private_dir();let peer_root=private_dir();
    let owner_config=configuration(owner_root.path(),&service.origin);let peer_config=configuration(peer_root.path(),&service.origin);
    let owner=ParticipantClient::open(owner_config.clone()).await.unwrap();let peer=ParticipantClient::open(peer_config.clone()).await.unwrap();
    let workspace=mutate(&owner,"host-space","structure.workspace.create",&Scope::default(),json!({"name":"Host transition qualification"})).await["workspace_id"].as_str().unwrap().to_owned();
    let scope=Scope{workspace_id:Some(workspace.clone()),..Default::default()};let meta=selected(&owner,"structure.workspace.get",&scope,json!({})).await;
    let mut join=Invoke::new("host-join","structure.member.set",scope.clone(),json!({"actor_id":peer.actor_id(),"state":"ACTIVE","expected_membership_id":null}));join.expected_workspace_revision=meta["workspace_revision"].as_u64();structure(&owner.invoke(join,Duration::from_secs(5)).await.unwrap());
    let key=install_synthetic_key(&owner_config,owner.origin(),&workspace,&[51;32],None);install_synthetic_key(&peer_config,peer.origin(),&workspace,&[51;32],None);
    mutate(&owner,"host-key","structure.content-key.set",&scope,json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
    let mailbox=selected(&peer,"structure.mailboxes.read",&scope,json!({"limit":8})).await["mailboxes"][0].clone();let actor=peer.actor_id().to_owned();peer.close().await.unwrap();
    service.config(json!({"resident_worker":true})).await;
    let host=DeliveryHost::start();let mut capability=Capability::owner();capability.allow_root=false;capability.workspace_ids=Some([workspace.clone()].into());
    let options=json!({"workspace_id":workspace,"mailbox_id":mailbox["mailbox_id"],"membership_id":mailbox["membership_id"],"consumer_id":"qualified-host","host_destination":null});
    let config=peer_root.path().join("runtime.json");private_json(&config,json!({"format":"peerwork.participant-runtime.v1","state_directory":peer_root.path().join("runtime"),"engines":[{"name":"peer","origin":service.origin,"expected_actor":actor,"identity_path":peer_config.identity_path,"state_directory":peer_config.state_directory,"allow_loopback_http":true,"max_inflight":2,"max_pending":8}],"clients":[{"name":"agent","engine":"peer","capability":capability}],"hosts":[{"name":"qualified","adapter":{"kind":"codex","endpoint":host.endpoint,"thread_id":"qualified-thread","expected_session_id":"qualified-session"},"subscriptions":[{"client":"agent","watch":options}]}]}));
    let mut runtime=InstalledProcess::start(&cli,&["runtime","run",config.to_str().unwrap()]);let ready=runtime.frames.recv_timeout(Duration::from_secs(20)).unwrap();assert_eq!(ready["state"],"LOCAL_READY");
    let profile=peer_root.path().join("agent.json");private_json(&profile,json!({"format":"peerwork.agent-profile.v1","endpoint_path":ready["client_endpoints"]["agent"],"expected_origin":service.origin,"expected_actor":actor,"workspaces":{"team":workspace},"scopes":{"team":{"workspace_id":workspace,"mailbox_id":mailbox["mailbox_id"],"membership_id":mailbox["membership_id"]}}}));
    let mut mcp=InstalledProcess::start(&cli,&["agent","--profile",profile.to_str().unwrap(),"mcp"]);mcp.rpc(1,"initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"host-transition","version":"1"}}));mcp.write(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    let end=std::time::Instant::now()+Duration::from_secs(20);
    let batch=loop{if let Some(batch)=host.batch(0){break batch}assert!(std::time::Instant::now()<end,"no native self-test notification");tokio::time::sleep(Duration::from_millis(25)).await;};
    let observed=mcp.tool(2,"peerwork_inbox",json!({"batch":batch}));assert_eq!(observed["state"],"SELF_TEST_OBSERVED");
    let mut request=2;let end=std::time::Instant::now()+Duration::from_secs(10);
    let live=loop{request+=1;let state=mcp.tool(request,"peerwork_delivery",json!({"mode":"status","scope":"team"}));if state["state"]=="READY"{break state}assert!(std::time::Instant::now()<end,"current receiving prerequisites did not settle: {state}");tokio::time::sleep(Duration::from_millis(100)).await;};
    let verified=live["destinations"][0]["last_verified_at"].clone();assert!(verified.is_number());
    host.writer.store(true,Ordering::SeqCst);let end=std::time::Instant::now()+Duration::from_secs(15);
    loop{request+=1;let state=mcp.tool(request,"peerwork_delivery",json!({"mode":"status","scope":"team"}));if state["code"]=="HOST_SESSION_OWNERSHIP_CONFLICT"{assert_eq!(state["state"],"BLOCKED");assert_eq!(state["destinations"][0]["last_verified_at"],verified);assert_eq!(state["observations"][0]["receiver"]["receiver_link_verified"],true);break}assert!(std::time::Instant::now()<end,"host conflict not reflected: {state}");tokio::time::sleep(Duration::from_millis(200)).await;}
    request+=1;let context=mcp.tool(request,"peerwork_context",json!({}));assert_eq!(context["delivery_status"]["scopes"]["team"]["state"],"BLOCKED");assert_eq!(context["delivery_status"]["scopes"]["team"]["code"],"HOST_SESSION_OWNERSHIP_CONFLICT");
    tokio::time::sleep(Duration::from_secs(4)).await;assert_eq!(host.calls.lock().unwrap().iter().filter(|v|v["method"]=="thread/resume").count(),1,"conflict must not repeat resume attempts");
    host.writer.store(false,Ordering::SeqCst);let end=std::time::Instant::now()+Duration::from_secs(12);
    loop{request+=1;let state=mcp.tool(request,"peerwork_delivery",json!({"mode":"status","scope":"team"}));if state["state"]=="READY"{break}assert!(std::time::Instant::now()<end,"same-owner recovery failed: {state}");tokio::time::sleep(Duration::from_millis(200)).await;}
    let room=peerwork_core::communication::space_conversation_id(&workspace).unwrap();let mut post=Invoke::new("fresh-host-message","structure.conversation.post",scope.clone(),json!({"conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,"context":null,"mentions":[actor],"delivery_mode":"MENTIONS","content":{"mode":"WORKSPACE_E2EE"}}));post.plaintext_message=Some("HOST-TRANSITION-RECOVERED".into());structure(&owner.invoke(post,Duration::from_secs(5)).await.unwrap());
    let end=std::time::Instant::now()+Duration::from_secs(15);let mut notification_index=1;
    let item=loop{
        assert!(std::time::Instant::now()<end,"fresh message not automatically notified");
        let Some(batch)=host.batch(notification_index)else{tokio::time::sleep(Duration::from_millis(25)).await;continue};notification_index+=1;
        request+=1;let page=mcp.tool(request,"peerwork_inbox",json!({"batch":batch}));
        let entries=page["items"].as_array().expect("bounded inbox items");
        if let Some(entry)=entries.iter().find(|entry|entry["message"]["text"]=="HOST-TRANSITION-RECOVERED"){break entry["item"].clone();}
        // Admission broadcasts can precede this message. Observe and consume
        // only those synthetic fixture events; never assume the next item is it.
        for entry in entries{
            assert_eq!(entry["message"]["assurance"],"SERVICE_ATTESTED_EVENT","unexpected fixture input: {entry}");
            request+=1;mcp.tool(request,"peerwork_consume",json!({"scope":"team","items":[entry["item"]]}));
        }
    };
    request+=1;let reply=mcp.tool(request,"peerwork_reply",json!({"scope":"team","item":item,"operation_id":"host-transition-reply","text":"SIGNED-HOST-TRANSITION-REPLY","wait_ms":5000}));assert_eq!(reply["state"],"ACCEPTED");
    request+=1;mcp.tool(request,"peerwork_consume",json!({"scope":"team","items":[item]}));mcp.finish();
    let stop=Command::new(&cli).args(["runtime","admin",ready["admin_endpoint"].as_str().unwrap(),"stop"]).output().unwrap();assert!(stop.status.success());runtime.finish();
    eprintln!("EXACT_INSTALLED_VERIFIED_CONFLICT_CURRENT_STATUS_SAME_SESSION_REPLY_CONSUME_PASS");
    owner.close().await.unwrap();
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit local TEST PostgreSQL and compiled product fixture"]
async fn native_protocol_stats_bind_refusals_and_sample_limits(){
    let service=Service::start();
    let directory=private_dir();
    let client=ParticipantClient::open(configuration(directory.path(),&service.origin)).await.unwrap();
    let space=mutate(&client,"activity-space","structure.workspace.create",&Scope::default(),
        json!({"name":"Activity coverage"})).await;
    let workspace=space["workspace_id"].as_str().unwrap().to_owned();
    let workspace_scope=Scope{workspace_id:Some(workspace.clone()),..Default::default()};
    let manifest=json!({"name":"activity-native-coverage","display_version":"1","semantics":"peerwork.kernel.v1",
        "dependencies":[],"initial_state":{},"record_schemas":{},"actions":[{"id":"heartbeat","reads":[],"writes":[],
            "concurrency":"RECORD_HEADS","revisionEffects":{"control":false,"contentEntities":[]},
            "inputs":{"fields":{},"required":[],"additionalProperties":false},"variants":[{"when":[],"effects":[]}]}]});
    let adopted=mutate(&client,"activity-publish","structure.adopt",&workspace_scope,
        json!({"manifest":manifest,"bootstrap_grant":{"actions":["heartbeat"]}})).await;
    let scope=Scope{workspace_id:Some(workspace),instance_id:adopted["instance_id"].as_str().map(str::to_owned),
        protocol_digest:adopted["protocol_digest"].as_str().map(str::to_owned),..Default::default()};
    let applied=mutate(&client,"activity-signed","structure.action",&scope,json!({"action_id":"heartbeat","structure":{}})).await;
    assert_eq!(applied["status"],"APPLIED");
    let mut refused=client.invoke(Invoke::new("activity-refused","structure.action",scope.clone(),
        json!({"action_id":"heartbeat","structure":{"unexpected":"field"}})),Duration::from_secs(5)).await.unwrap();
    let until=std::time::Instant::now()+Duration::from_secs(5);
    while !refused.is_terminal(){
        assert!(std::time::Instant::now()<until,"{refused:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
        refused=client.operation("activity-refused").await.unwrap();
    }
    assert_eq!(refused.state,"REJECTED_NO_EFFECT");
    tokio::time::sleep(Duration::from_millis(5)).await;
    let query=json!({"group_by":"object","window":"7d","limit":50});
    let result=selected(&client,"structure.stats.read",&scope,query.clone()).await;
    assert_eq!(result["coverage"]["observed_submissions"],1);
    assert_eq!(result["coverage"]["refusal_coverage"],json!({"observed_refusals":1,"visibility":"OWN_DURABLE_OPERATIONS",
        "as_of_sequence":1,"history":"COMPLETE_VISIBLE_HISTORY","omissions":[]}));
    assert_eq!(result["rows"],json!([]));
    service.config(json!({"invalid_activity_bounds":true})).await;
    let invalid=client.request(Invoke::new("activity-invalid","structure.stats.read",scope,query)).await;
    assert!(invalid.is_err(),"the service-signed but impossible sample was accepted: {invalid:?}");
    client.close().await.unwrap();
}
