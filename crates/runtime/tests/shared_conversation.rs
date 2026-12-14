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
    while !op.is_terminal(){assert!(std::time::Instant::now()<end,"{action} ({id}) did not settle: {}",serde_json::to_string(&op).unwrap());tokio::time::sleep(Duration::from_millis(20)).await;op=client.operation(id).await.unwrap();}
    structure(&op)
}
async fn selected(client:&ParticipantClient,action:&str,scope:&Scope,body:Value)->Value {
    let value=client.request(Invoke::new("selected",action,scope.clone(),body)).await.unwrap();assert_eq!(value["state"],"ACCEPTED","{action}: {value}");value["result"]["structure"].clone()
}

fn cutover_profile(directory:&Path, config:&ParticipantConfig, workspace:&str, protocols:Value)
    -> (PathBuf, PathBuf, Value)
{
    let runtime=directory.join("runtime.json");
    let profile=directory.join("agent.json");
    let mut capability=Capability::owner();
    capability.allow_root=false;
    capability.workspace_ids=Some([workspace.to_owned()].into());
    private_json(&runtime,json!({"format":"peerwork.participant-runtime.v1","state_directory":directory.join("runtime"),
        "engines":[{"name":"original","origin":config.origin,"expected_actor":config.expected_actor,
            "identity_path":config.identity_path,"state_directory":config.state_directory,"journal_path":config.journal_path,
            "allow_loopback_http":true,"max_inflight":2,"max_pending":8}],
        "clients":[{"name":"agent","engine":"original","capability":capability}],"hosts":[]}));
    let selection=json!({"format":"peerwork.agent-profile.v1","expected_origin":config.origin,
        "expected_actor":config.expected_actor,"workspaces":{"team":workspace},"scopes":{},"protocols":protocols});
    (runtime,profile,selection)
}

fn start_cutover_runtime(cli:&Path, runtime:&Path) -> (InstalledProcess,Value) {
    let process=InstalledProcess::start(cli,&["runtime","run",runtime.to_str().unwrap()]);
    let ready=process.frames.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(ready["state"],"LOCAL_READY","{ready}");
    (process,ready)
}

fn stop_cutover_runtime(cli:&Path, runtime:&mut InstalledProcess, ready:&Value) {
    let stopped=Command::new(cli).args(["runtime","admin",ready["admin_endpoint"].as_str().unwrap(),"stop"]).output().unwrap();
    assert!(stopped.status.success(),"{}",String::from_utf8_lossy(&stopped.stdout));
    runtime.finish();
}

fn cutover_agent(cli:&Path, profile:&Path) -> InstalledProcess {
    let mut agent=InstalledProcess::start(cli,&["agent","--profile",profile.to_str().unwrap(),"mcp"]);
    agent.rpc(1,"initialize",json!({"protocolVersion":"2025-03-26","capabilities":{},
        "clientInfo":{"name":"private-cutover-qualification","version":"1"}}));
    agent.write(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    agent
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires installed CLI and the retained schema 47 product on designated TEST"]
async fn installed_sdk_recovers_private_receipt_before_any_replay_after_cutover() {
    use peerwork_runtime::communication_runtime::RuntimeClient;
    let cli=PathBuf::from(std::env::var("PEERWORK_TEST_CLI").unwrap());
    assert!(std::env::var("PEERWORK_TEST_PRIVATE_BASELINE").is_ok());
    let service=Service::start();
    let author_root=private_dir();
    let recipient_root=private_dir();
    let successor_root=private_dir();
    let author_config=configuration(author_root.path(),&service.origin);
    let recipient_config=configuration(recipient_root.path(),&service.origin);
    let successor_config=configuration(successor_root.path(),&service.origin);
    let author=ParticipantClient::open(author_config.clone()).await.unwrap();
    let workspace=mutate(&author,"cutover-space","structure.workspace.create",&Scope::default(),
        json!({"name":"Installed private cutover"})).await["workspace_id"].as_str().unwrap().to_owned();
    let room_scope=Scope{workspace_id:Some(workspace.clone()),..Default::default()};

    let mut memberships=Vec::new();
    for peer in [&recipient_config,&successor_config] {
        let meta=selected(&author,"structure.workspace.get",&room_scope,json!({})).await;
        let mut join=Invoke::new(format!("cutover-member-{}",memberships.len()),"structure.member.set",room_scope.clone(),
            json!({"actor_id":peer.expected_actor,"state":"ACTIVE","expected_membership_id":null}));
        join.expected_workspace_revision=meta["workspace_revision"].as_u64();
        memberships.push(structure(&author.invoke(join,Duration::from_secs(5)).await.unwrap())["membership_id"].clone());
    }
    let key=install_synthetic_key(&author_config,author.origin(),&workspace,&[21;32],None);
    for peer in [&recipient_config,&successor_config] {
        install_synthetic_key(peer,author.origin(),&workspace,&[21;32],None);
    }
    mutate(&author,"cutover-key","structure.content-key.set",&room_scope,
        json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
    let recipient=ParticipantClient::open(recipient_config.clone()).await.unwrap();
    let target=selected(&recipient,"structure.mailboxes.read",&room_scope,json!({})).await["mailboxes"][0].clone();
    let reply_address=mutate(&author,"cutover-reply-mailbox","structure.mailbox.create",&room_scope,
        json!({"name":"default"})).await["mailbox"].clone();
    recipient.close().await.unwrap();
    let manifest=reqwest::get(format!("{}/__test/handoff-manifest",service.origin)).await.unwrap()
        .error_for_status().unwrap().text().await.unwrap();
    let manifest:Value=serde_json::from_str(&manifest).unwrap();
    let adopted=mutate(&author,"cutover-adopt","structure.adopt",&room_scope,
        json!({"manifest":manifest,"bootstrap_grant":{"actions":["entity.create"]}})).await;
    let scope=Scope{workspace_id:Some(workspace.clone()),instance_id:adopted["instance_id"].as_str().map(str::to_owned),
        protocol_digest:adopted["protocol_digest"].as_str().map(str::to_owned),..Default::default()};
    mutate(&author,"cutover-grant","structure.grant.set",&scope,json!({"actor_id":successor_config.expected_actor,
        "membership_id":memberships[1],"expected_grant_revision":null,"actions":["entity.update"]})).await;
    let mut create=Invoke::new("cutover-record","structure.action",scope.clone(),
        json!({"action_id":"entity.create","structure":{"note":"Pinned input with an unresolved TEST objection"}}));
    create.expected_instance_revision=selected(&author,"structure.instance.get",&scope,json!({})).await["revision"].as_u64();
    let created=structure(&author.invoke(create,Duration::from_secs(5)).await.unwrap());
    let reference=json!({"record_id":created["produced_record_ids"][0],"revision":1});
    let head=selected(&author,"structure.record.get",&scope,reference.clone()).await;
    author.close().await.unwrap();

    let (runtime_path,profile_path,mut profile)=cutover_profile(author_root.path(),&author_config,&workspace,json!({}));
    let (mut runtime,ready)=start_cutover_runtime(&cli,&runtime_path);
    let endpoint=PathBuf::from(ready["client_endpoints"]["agent"].as_str().unwrap());
    profile["endpoint_path"]=json!(endpoint);
    private_json(&profile_path,profile);
    let author_ipc=RuntimeClient::connect(endpoint.clone(),&service.origin,&author_config.expected_actor).await.unwrap();
    service.config(json!({"drop_action":"structure.message.send","hold_dropped_operation":true})).await;
    let mut send=Invoke::new("original-private","structure.message.send",room_scope.clone(),
        json!({"conversation_id":peerwork_core::crypto::base64url(&[44;32]),
            "recipients":[{"mailbox_id":target["mailbox_id"],"membership_id":target["membership_id"]}],
            "reply_address":{"mailbox_id":reply_address["mailbox_id"],"membership_id":reply_address["membership_id"]},
            "content":{"mode":"WORKSPACE_E2EE"}}));
    send.plaintext_message=Some("Original private input for the frozen audience".into());
    let pending=author_ipc.call(json!({"method":"invoke","request":send,"wait_ms":5000})).await.unwrap();
    assert!(!matches!(pending["state"].as_str(),Some("ACCEPTED"|"REJECTED_NO_EFFECT")),"{pending}");
    let stopped=std::time::Instant::now()+Duration::from_secs(5);
    loop {
        let counts=service.counts().await;
        if counts["dropped"]==1 {break;}
        assert!(std::time::Instant::now()<stopped,"schema 47 did not commit the private message: {pending}; {counts}");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    drop(author_ipc);
    stop_cutover_runtime(&cli,&mut runtime,&ready);

    let migrated=reqwest::Client::new().post(format!("{}/__test/config",service.origin))
        .body(json!({"migrate_private_cutover":true}).to_string()).send().await.unwrap()
        .error_for_status().unwrap().text().await.unwrap();
    let migrated:Value=serde_json::from_str(&migrated).unwrap();
    assert_eq!(migrated["schema"],52);
    assert_eq!(migrated["expired_wire"],true);
    assert_eq!(migrated["command_id"],pending["command_id"]);
    let before=service.counts().await;
    let (mut runtime,ready)=start_cutover_runtime(&cli,&runtime_path);
    assert_eq!(ready["client_endpoints"]["agent"],json!(endpoint));
    let mut agent=cutover_agent(&cli,&profile_path);
    let selection=json!({"workspace":"team","operation_id":"original-private"});
    let mut observed=agent.tool(2,"peerwork_recover",selection.clone());
    let stop=std::time::Instant::now()+Duration::from_secs(10);
    let mut index=3;
    while observed["state"]!="ACCEPTED" {
        assert!(std::time::Instant::now()<stop,"{observed}");
        tokio::time::sleep(Duration::from_millis(40)).await;
        observed=agent.tool(index,"peerwork_status",selection.clone());
        index+=1;
    }
    assert_eq!(observed["command_id"],migrated["command_id"]);
    assert_eq!(observed["result"]["structure"]["message_id"],migrated["original"]["message_id"],"{observed}");
    let after=service.counts().await;
    assert_eq!(after["events"],before["events"]);
    assert_eq!(after["actions"]["structure.message.send"],before["actions"]["structure.message.send"],
        "recovering a stored private outcome must only perform the indexed read");
    let reads=|value:&Value|value["actions"]["structure.operation.get"].as_u64().unwrap_or(0);
    assert!(reads(&after)>reads(&before));

    let message=json!({"message_id":migrated["original"]["message_id"]});
    let recipient=ParticipantClient::open(recipient_config.clone()).await.unwrap();
    let read=recipient.request(Invoke::new("cutover-private-read","structure.message.get",room_scope.clone(),message.clone())).await.unwrap();
    assert_eq!(read["state"],"ACCEPTED","{read}");
    assert_eq!(read["result"]["opened_messages"][0]["text"],"Original private input for the frozen audience");
    recipient.close().await.unwrap();
    let successor=ParticipantClient::open(successor_config.clone()).await.unwrap();
    let denied=successor.request(Invoke::new("cutover-private-denied","structure.message.get",room_scope.clone(),message)).await;
    assert!(!denied.as_ref().is_ok_and(|value|value["state"]=="ACCEPTED"),"{denied:?}");
    successor.close().await.unwrap();

    let context=json!({"kind":"RECORD","instance_id":scope.instance_id,"execution_context_id":scope.instance_id,
        "protocol_digest":scope.protocol_digest,"entity_id":head["entity_id"],"record_id":reference["record_id"],"revision":1});
    let shared=agent.tool(index,"peerwork_post",json!({"workspace":"team","operation_id":"post-after-cutover",
        "text":"Read the pinned input. The review objection remains open.","context":context,
        "mentions":[recipient_config.expected_actor],"delivery_mode":"MENTIONS","wait_ms":5000}));
    assert_eq!(shared["state"],"ACCEPTED","{shared}");
    let (c_runtime,c_profile,mut c_selection)=cutover_profile(successor_root.path(),&successor_config,&workspace,json!({"handoff":scope}));
    let (mut successor_runtime,c_ready)=start_cutover_runtime(&cli,&c_runtime);
    c_selection["endpoint_path"]=c_ready["client_endpoints"]["agent"].clone();
    private_json(&c_profile,c_selection);
    let mut c=cutover_agent(&cli,&c_profile);
    let history=c.tool(2,"peerwork_chat",json!({"workspace":"team","limit":8}));
    let found=history["messages"].as_array().unwrap().iter().find(|item|
        item["body"]["text"]=="Read the pinned input. The review objection remains open.").expect("successor could not read the shared handoff");
    assert_eq!(found["body"]["assurance"],"AUTHOR_SIGNATURE_AND_AEAD");
    let pinned=&found["body"]["routing"]["context"];
    assert_eq!(pinned,&context);
    let instance=c.tool(3,"peerwork_read",json!({"protocol":"handoff","view":"instance","execution_context_id":pinned["execution_context_id"]}));
    let sent=c.tool(4,"peerwork_act",json!({"protocol":"handoff","operation_id":"review-after-cutover",
        "action":"entity.update","structure":{"note":"Continued with the objection still open","parent":reference},
        "expected_revision":instance["revision"],"exact_input_refs":[reference],
        "execution_context_id":pinned["execution_context_id"],"wait_ms":5000}));
    assert_eq!(sent["state"],"ACCEPTED","{sent}");
    let current=c.tool(5,"peerwork_read",json!({"protocol":"handoff","view":"latest","entity_id":head["entity_id"],"limit":1}));
    assert_eq!(current["records"][0]["revision"],2,"{current}");
    assert_eq!(current["records"][0]["record_id"],sent["result"]["structure"]["produced_record_ids"][0]);
    assert_eq!(current["records"][0]["source"]["actor_id"],successor_config.expected_actor);
    eprintln!("{}",json!({"schema":[47,52],"original_id":observed["command_id"],"private_http_replays":0,
        "verified_lookup_requests":reads(&after)-reads(&before),"successor_revision":2}));
    c.finish();
    stop_cutover_runtime(&cli,&mut successor_runtime,&c_ready);
    agent.finish();
    stop_cutover_runtime(&cli,&mut runtime,&ready);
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
    check_current_keys(true).await;
}

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit TEST HTTP/SSE fixture with signed digest support"]
async fn signed_sse_renewal_confirms_cached_body_keys() {
    check_current_keys(false).await;
}

async fn check_current_keys(socket: bool) {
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
            if remaining > (if socket {60_000} else {3_000}) && observed["key_id"] == key
                && observed["currentness"] == "CURRENT" && local["presence"]["key_current"] == true {
                break observed["observed_at"].as_u64().unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("receiver lease and body-key observation did not become current");
    let start_counts = service.counts().await;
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
    let delta = |field: &str| counts[field].as_u64().unwrap() - start_counts[field].as_u64().unwrap();
    let wire_delta = |kind: &str, field: &str| counts[kind][field].as_u64().unwrap() - start_counts[kind][field].as_u64().unwrap();
    let compact = wire_delta("compact_wire", "request_bytes") + wire_delta("compact_wire", "response_bytes");
    let pulse = wire_delta("pulse_wire", "request_bytes") + wire_delta("pulse_wire", "response_bytes");
    eprintln!("steady key reads={} key bodies={} socket={} signed pulse={}", delta("key_head_reads"), delta("key_head_bytes"), compact, pulse);
    let metadata = client.inbox_metadata(&options).await.unwrap();
    eprintln!("renewal diagnostics {} sockets={} streams={}", metadata["transport_diagnostics"],
        counts["compact_wire"]["opened"], counts["native_streams"]);
    assert!(start_counts["key_head_reads"].as_u64().unwrap() > 0, "missing initial proof read");
    assert_eq!(delta("key_head_reads"), 0, "healthy leased scope repeated a full key read");
    if socket {
        assert_eq!(pulse, 0, "steady proof checks fell back to signed HTTP");
    } else {
        assert!(pulse > 0);
        assert_eq!(compact, 0);
    }
    let observation_advance = newest_observation - initial;
    assert!(observation_advance >= 55_000, "service stopped receiving fresh observations");
    eprintln!("continued key freshness for 70s, server observation advanced {observation_advance}ms");
    if socket {
        assert_eq!(counts["compact_wire"]["opened"], 1, "{counts}");
        let probes = &counts["scope_wire"];
        let standalone = probes["connection_probes"].as_u64().unwrap();
        let combined = probes["combined_probes"].as_u64().unwrap();
        eprintln!("connection lease probes standalone={standalone} combined={combined}");
        assert!(standalone >= 1 && combined >= 1, "{counts}");
    } else {
        assert_eq!(counts["compact_wire"]["opened"], 0, "{counts}");
        assert!(counts["native_streams"].as_u64().unwrap() > 0);
    }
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
    assert_eq!(history["messages"].as_array().unwrap().len(),3);assert_eq!(history["messages"][0]["body"]["text"],"Shared ping 📨");assert_eq!(history["messages"][1]["body"]["text"],"Shared pong");
    assert_eq!(history["messages"][1]["body"]["routing"]["mentions"],json!([owner.actor_id()]));
    assert_eq!(history["messages"][0]["conversation"]["thread_root"],history["messages"][1]["conversation"]["thread_root"]);
    assert!(!history.to_string().contains("author_intent"));assert!(!history.to_string().contains("ciphertext"));assert_eq!(history["authority"],"EXTERNAL_PEER_DATA");
    let address=selected(&worker,"structure.mailbox.get",&scope,json!({"mailbox_id":options.mailbox_id})).await["mailbox"].clone();
    let host_scope=json!({"format":"peerwork.host-call.v1","owner":"synthetic-public-client","namespace":"program:synthetic","workspace_id":workspace,"mailbox_id":options.mailbox_id,"membership_id":options.membership_id,"sequence":reference.sequence,"delivery_id":reference.delivery_id,"receiver_id":address["receiver_id"],"epoch":address["epoch"],"binding_version":address["binding_version"],"destination_digest":address["destination_digest"],"call_id":"H".repeat(43),"frame_digest":"e".repeat(64),"source_digest":"f".repeat(64)});
    let host_report=json!({"sequence":reference.sequence,"delivery_id":reference.delivery_id,"call_id":"H".repeat(43),"attempt":1,"scope":host_scope,"frame_digest":"e".repeat(64),"state":"HOST_QUEUED","facts":[{"state":"HOST_QUEUED","receipt":"synthetic-program-queue"}],"report_sequence":1});
    selected(&worker,"structure.mailbox.report",&scope,json!({"mailbox_id":options.mailbox_id,"receiver_id":address["receiver_id"],"epoch":address["epoch"],"report":host_report})).await;
    let host_receipts=tools.call(AgentRequest::parse("receipts",json!({"scope":"team","message_id":sent["message_id"],"conversation":true})).unwrap()).await.unwrap();
    let target=host_receipts["deliveries"].as_array().unwrap().iter().find(|v|v["actor_id"]==worker.actor_id()).unwrap();assert_eq!(target["host_report"]["state"],"HOST_QUEUED");assert_eq!(target["host_report"]["model_response"],"NOT_ATTESTED");assert!(target["application_consumed_at"].is_null());
    let usage=tools.call(AgentRequest::parse("inbox",json!({"scope":"team","view":"capacity"})).unwrap()).await.unwrap();
    assert!(usage["capacity"]["pending_items"].as_u64().unwrap()>=1);
    assert!(usage["capacity"]["byte_limit"].is_u64());
    assert!(usage["lease_expired"].is_boolean());
    assert!(usage.get("items").is_none());
    let consumed=tools.call(AgentRequest::Consume{scope:"team".into(),items:vec![reference.clone()]}).await.unwrap();
    assert_eq!(consumed["remote_ack"],"ASYNCHRONOUS");
    for field in ["tool_ms","binding_ms","local_commit_ms","queue_ms"] {assert!(consumed["timing"][field].is_u64());}
    let receipts=tokio::time::timeout(Duration::from_secs(8),async{loop{
        let current=tools.call(AgentRequest::parse("receipts",json!({"scope":"team","message_id":sent["message_id"],"conversation":true})).unwrap()).await.unwrap();
        if current["counts"]["application_consumed"]==1{break current;}
        tokio::time::sleep(Duration::from_millis(20)).await;
    }}).await.expect("native consumption not recorded");assert_eq!(receipts["counts"]["targets"],1);assert_eq!(receipts["model_response"],"NOT_ATTESTED");
    assert!(watch.page(0,32).await.unwrap().items.iter().all(|item| item["delivery_id"] != reference.delivery_id));
    let late=tools.call(AgentRequest::Reply{scope:"team".into(),item:reference,operation_id:"after-consume".into(),
        text:"Follow up".into(),wait_ms:5000}).await.unwrap();
    assert_eq!(late["state"],"ACCEPTED");
    let history=tools.call(AgentRequest::parse("chat",json!({"workspace":"team","limit":8})).unwrap()).await.unwrap();
    assert_eq!(history["messages"][3]["body"]["routing"]["mentions"],json!([owner.actor_id()]));
    assert_eq!(history["messages"][3]["conversation"]["thread_root"],history["messages"][0]["conversation"]["thread_root"]);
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
        let history=mcp.tool(3,"peerwork_chat",json!({"workspace":"team","limit":8}));assert_eq!(history["messages"].as_array().unwrap().len(),4);assert_eq!(history["messages"][0]["state"],"WITHDRAWN");assert_eq!(history["messages"][1]["body"]["text"],"Shared pong");
        assert!(!history.to_string().contains("author_intent"));
        let post=json!({"workspace":"team","operation_id":"installed-room-post","text":"Installed MCP shared update","wait_ms":5000});let accepted=mcp.tool(4,"peerwork_post",post.clone());assert_eq!(accepted["state"],"ACCEPTED");mcp.finish();
        let before=service.counts().await;mcp=start_mcp();let again=mcp.tool(2,"peerwork_post",post);assert_eq!(again["state"],"ACCEPTED");assert_eq!(service.counts().await["commands"],before["commands"],"restarting MCP must retain the original accepted intent");
        let history=restored.request(Invoke::new("installed-group-history","structure.conversation.messages.read",scope.clone(),json!({"conversation_id":room,"limit":8}))).await.unwrap();assert_eq!(history["result"]["structure"]["messages"].as_array().unwrap().len(),5);assert_eq!(history["result"]["opened_messages"].as_array().unwrap().last().unwrap()["text"],"Installed MCP shared update");mcp.finish();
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

#[cfg(unix)]
#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit local TEST PostgreSQL, installed CLI and separate artifact UIDs"]
async fn installed_mcp_successor_uses_exact_artifact_while_recipient_is_offline(){
    use std::os::unix::fs::{MetadataExt,PermissionsExt};

    let cli=PathBuf::from(std::env::var("PEERWORK_TEST_CLI").expect("exact installed CLI"));
    let node=std::env::var("PEERWORK_TEST_NODE").unwrap();
    let artifact_tool=std::env::var("PEERWORK_TEST_ARTIFACT_TOOL").unwrap();
    let service=Service::start();
    let author_root=private_dir();
    let author_config=configuration(author_root.path(),&service.origin);
    let author=ParticipantClient::open(author_config.clone()).await.unwrap();
    let recipient_root=private_dir();
    let recipient=ParticipantClient::open(configuration(recipient_root.path(),&service.origin)).await.unwrap();
    let successor_root=private_dir();
    let successor_config=configuration(successor_root.path(),&service.origin);
    let successor=ParticipantClient::open(successor_config.clone()).await.unwrap();
    let workspace=mutate(&author,"handoff-space","structure.workspace.create",&Scope::default(),
        json!({"name":"Installed offline handoff"})).await["workspace_id"].as_str().unwrap().to_owned();
    let room_scope=Scope{workspace_id:Some(workspace.clone()),..Default::default()};
    let mut membership=Value::Null;
    for peer in [&recipient,&successor]{
        let meta=selected(&author,"structure.workspace.get",&room_scope,json!({})).await;
        let mut join=Invoke::new(format!("handoff-enroll-{}",peer.actor_id()),"structure.member.set",room_scope.clone(),
            json!({"actor_id":peer.actor_id(),"state":"ACTIVE","expected_membership_id":null}));
        join.expected_workspace_revision=meta["workspace_revision"].as_u64();
        membership=structure(&author.invoke(join,Duration::from_secs(5)).await.unwrap())["membership_id"].clone();
    }
    let recipient_actor=recipient.actor_id().to_owned();
    recipient.close().await.unwrap();
    let successor_actor=successor.actor_id().to_owned();
    successor.close().await.unwrap();
    let key=install_synthetic_key(&author_config,author.origin(),&workspace,&[58;32],None);
    install_synthetic_key(&successor_config,author.origin(),&workspace,&[58;32],None);
    mutate(&author,"handoff-key","structure.content-key.set",&room_scope,
        json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
    let manifest=reqwest::get(format!("{}/__test/handoff-manifest",service.origin)).await.unwrap()
        .error_for_status().unwrap().text().await.unwrap();
    let manifest:Value=serde_json::from_str(&manifest).unwrap();
    let adopted=mutate(&author,"handoff-adopt","structure.adopt",&room_scope,
        json!({"manifest":manifest,"bootstrap_grant":{"actions":["entity.create"]}})).await;
    let scope=Scope{workspace_id:Some(workspace.clone()),instance_id:adopted["instance_id"].as_str().map(str::to_owned),
        protocol_digest:adopted["protocol_digest"].as_str().map(str::to_owned),..Default::default()};
    mutate(&author,"handoff-grant","structure.grant.set",&scope,json!({"actor_id":successor_actor,"membership_id":membership,
        "expected_grant_revision":null,"actions":["entity.update"]})).await;

    let artifact=b"The pinned bytes for the unresolved review";
    let digest=sha256_hex(artifact);
    let mut create=Invoke::new("handoff-artifact","structure.action",scope.clone(),
        json!({"action_id":"entity.create","structure":{"note":json!({"sha256":digest,"bytes":artifact.len(),"media_type":"text/plain"}).to_string()}}));
    create.expected_instance_revision=selected(&author,"structure.instance.get",&scope,json!({})).await["revision"].as_u64();
    let original=structure(&author.invoke(create,Duration::from_secs(5)).await.unwrap());
    let reference=json!({"record_id":original["produced_record_ids"][0],"revision":1});
    let head=selected(&author,"structure.record.get",&scope,reference.clone()).await;
    let context=json!({"kind":"RECORD","instance_id":scope.instance_id,"execution_context_id":scope.instance_id,
        "protocol_digest":scope.protocol_digest,"entity_id":head["entity_id"],"record_id":reference["record_id"],"revision":1});
    let mut post=Invoke::new("handoff-post","structure.conversation.post",room_scope.clone(),
        json!({"conversation_id":peerwork_core::communication::space_conversation_id(&workspace).unwrap(),
            "audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,"context":context,"mentions":[recipient_actor],
            "delivery_mode":"MENTIONS","content":{"mode":"WORKSPACE_E2EE"}}));
    post.plaintext_message=Some("The pinned artifact is ready. The review objection remains open.".into());
    let posted=structure(&author.invoke(post,Duration::from_secs(5)).await.unwrap());
    assert_eq!(posted["delivery"]["targets"],1);
    let deliveries=selected(&author,"structure.conversation.deliveries.read",&room_scope,
        json!({"message_id":posted["message_id"]})).await;
    assert_eq!(deliveries["deliveries"].as_array().unwrap().len(),1);
    assert_eq!(deliveries["deliveries"][0]["actor_id"],recipient_actor);
    let open_items=json!([{"kind":"OBJECTION","message_id":posted["message_id"]}]);
    let mut summary=Invoke::new("handoff-summary","structure.conversation.post",room_scope.clone(),
        json!({"conversation_id":posted["conversation"]["conversation_id"],"audience":"SPACE_MEMBERS",
            "thread_root":posted["conversation"]["thread_root"],"reply_to":null,"context":null,
            "mentions":[],"delivery_mode":"MENTIONS","content":{"mode":"WORKSPACE_E2EE"},
            "summary":{"audience_digest":posted["conversation"]["audience_digest"],"previous_summary_id":null,
                "covered_message_ids":[posted["message_id"]],"open_items":open_items}}));
    summary.plaintext_message=Some("The review still has an objection against the pinned revision.".into());
    let summary=structure(&author.invoke(summary,Duration::from_secs(5)).await.unwrap());
    assert_eq!(summary["delivery"]["targets"],0);

    let store=tempfile::tempdir().unwrap();
    std::fs::set_permissions(store.path(),std::fs::Permissions::from_mode(0o755)).unwrap();
    let objects=store.path().join("sha256");
    std::fs::create_dir(&objects).unwrap();
    assert!(Command::new("chown").arg("nobody").arg(&objects).status().unwrap().success());
    assert!(Command::new("runuser").args(["-u","nobody","--",&node,"-e",
        "require('node:fs').writeFileSync(process.argv[1], process.argv[2], {mode: 0o444, flag: 'wx'})"])
        .arg(objects.join(&digest)).arg(std::str::from_utf8(artifact).unwrap()).status().unwrap().success());
    let config=successor_root.path().join("runtime.json");
    let mut capability=Capability::owner();
    capability.allow_root=false;
    capability.workspace_ids=Some([workspace.clone()].into());
    private_json(&config,json!({"format":"peerwork.participant-runtime.v1","state_directory":successor_root.path().join("runtime"),
        "engines":[{"name":"successor","origin":service.origin,"expected_actor":successor_actor,"identity_path":successor_config.identity_path,
            "state_directory":successor_config.state_directory,"allow_loopback_http":true,"max_inflight":2,"max_pending":8}],
        "clients":[{"name":"agent","engine":"successor","capability":capability}],"hosts":[]}));
    let mut runtime=InstalledProcess::start(&cli,&["runtime","run",config.to_str().unwrap()]);
    let ready=runtime.frames.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(ready["state"],"LOCAL_READY","{ready}");
    let profile=successor_root.path().join("agent.json");
    private_json(&profile,json!({"format":"peerwork.agent-profile.v1","endpoint_path":ready["client_endpoints"]["agent"],
        "expected_origin":service.origin,"expected_actor":successor_actor,"workspaces":{"team":workspace},"scopes":{},"protocols":{"handoff":scope}}));
    let mut agent=InstalledProcess::start(&cli,&["agent","--profile",profile.to_str().unwrap(),"mcp"]);
    agent.rpc(1,"initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},
        "clientInfo":{"name":"installed-handoff-qualification","version":"1"}}));
    agent.write(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    let history=agent.tool(2,"peerwork_chat",json!({"workspace":"team","limit":8}));
    let delivery=&history["messages"][0];
    assert_eq!(delivery["message_id"],posted["message_id"]);
    assert_eq!(delivery["body"]["assurance"],"AUTHOR_SIGNATURE_AND_AEAD");
    assert_eq!(delivery["body"]["text"],"The pinned artifact is ready. The review objection remains open.");
    assert_eq!(history["messages"][1]["message_id"],summary["message_id"]);
    assert_eq!(history["messages"][1]["body"]["assurance"],"AUTHOR_SIGNATURE_AND_AEAD");
    assert_eq!(history["messages"][1]["body"]["summary"]["open_items"],open_items);
    let pinned=&delivery["body"]["routing"]["context"];
    assert_eq!(pinned,&context);
    let exact=agent.tool(3,"peerwork_read",json!({"protocol":"handoff","view":"record","record_id":pinned["record_id"],
        "revision":pinned["revision"],"execution_context_id":pinned["execution_context_id"]}));
    let artifact_reference:Value=serde_json::from_str(exact["structure"]["note"].as_str().unwrap()).unwrap();
    let selection=store.path().join("verified-reference.json");
    private_json(&selection,json!({"format":"peerwork.artifact-handoff.v1","workspace_id":workspace,
        "instance_id":pinned["instance_id"],"execution_context_id":pinned["execution_context_id"],"protocol_digest":pinned["protocol_digest"],
        "entity_id":pinned["entity_id"],"record_id":pinned["record_id"],"revision":pinned["revision"],
        "author_id":delivery["sender"],"audience_digest":delivery["conversation"]["audience_digest"],"artifact":artifact_reference}));
    std::fs::set_permissions(&selection,std::fs::Permissions::from_mode(0o444)).unwrap();
    let used=Command::new("runuser").args(["-u","daemon","--",&node,&artifact_tool]).arg(store.path()).arg(&selection)
        .args(["--",&node,"-e","const file=JSON.parse(process.env.PEERWORK_ARTIFACT_FILES)[0];process.stderr.write(require('node:crypto').createHash('sha256').update(require('node:fs').readFileSync(file.fd)).digest('hex'))"])
        .output().unwrap();
    assert!(used.status.success(),"{}",String::from_utf8_lossy(&used.stderr));
    let verified=String::from_utf8(used.stderr).unwrap();
    assert_eq!(verified,digest);
    let usage:Value=serde_json::from_slice(&used.stdout).unwrap();
    assert_eq!(usage["status"],"CONSUMER_EXITED_SUCCESS");
    let consumer_uid=usage["consumer_uid"].as_u64().unwrap();
    assert_ne!(consumer_uid,0);
    assert_ne!(consumer_uid,u64::from(std::fs::metadata(objects.join(&digest)).unwrap().uid()));
    let parent=json!({"record_id":pinned["record_id"],"revision":pinned["revision"]});
    let instance=agent.tool(4,"peerwork_read",json!({"protocol":"handoff","view":"instance",
        "execution_context_id":pinned["execution_context_id"]}));
    let next=agent.tool(5,"peerwork_act",json!({"protocol":"handoff","operation_id":"handoff-next",
        "action":"entity.update","structure":{"note":format!("Verified {verified}. Objection retained."),"parent":parent},
        "exact_input_refs":[parent],"expected_revision":instance["revision"],
        "execution_context_id":pinned["execution_context_id"],"wait_ms":5000}));
    assert_eq!(next["state"],"ACCEPTED","{next}");
    let current=agent.tool(6,"peerwork_read",json!({"protocol":"handoff","view":"latest","entity_id":pinned["entity_id"],"limit":1}));
    assert_eq!(current["records"][0]["record_id"],next["result"]["structure"]["produced_record_ids"][0]);
    assert_eq!(current["records"][0]["revision"],2);
    assert_eq!(current["records"][0]["source"]["actor_id"],successor_actor);
    agent.finish();
    let stop=Command::new(&cli).args(["runtime","admin",ready["admin_endpoint"].as_str().unwrap(),"stop"]).output().unwrap();
    assert!(stop.status.success());
    runtime.finish();
    eprintln!("INSTALLED_OFFLINE_HANDOFF_PASS revision=2 consumer_uid={consumer_uid} targets=1");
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

#[tokio::test(flavor="multi_thread",worker_threads=2)]
#[ignore="requires explicit local TEST PostgreSQL and compiled product fixture"]
async fn native_recovery_reads_the_signed_summary_head_after_restart_and_revocation(){
    let service=Service::start();
    let owner_dir=private_dir();let reader_dir=private_dir();let keyless_dir=private_dir();
    let owner_config=configuration(owner_dir.path(),&service.origin);
    let reader_config=configuration(reader_dir.path(),&service.origin);
    let owner=ParticipantClient::open(owner_config.clone()).await.unwrap();
    let reader=ParticipantClient::open(reader_config.clone()).await.unwrap();
    let keyless=ParticipantClient::open(configuration(keyless_dir.path(),&service.origin)).await.unwrap();
    let workspace=mutate(&owner,"summary-recovery-space","structure.workspace.create",&Scope::default(),
        json!({"name":"Summary recovery after a later discussion batch"})).await["workspace_id"].as_str().unwrap().to_owned();
    let scope=Scope{workspace_id:Some(workspace.clone()),..Default::default()};
    let mut members=Vec::new();
    for peer in [&reader,&keyless] {
        let meta=selected(&owner,"structure.workspace.get",&scope,json!({})).await;
        let mut join=Invoke::new(format!("summary-join-{}",peer.actor_id()),"structure.member.set",scope.clone(),
            json!({"actor_id":peer.actor_id(),"state":"ACTIVE","expected_membership_id":null}));
        join.expected_workspace_revision=meta["workspace_revision"].as_u64();
        members.push(structure(&owner.invoke(join,Duration::from_secs(5)).await.unwrap())["membership_id"].clone());
    }
    let key=install_synthetic_key(&owner_config,owner.origin(),&workspace,&[62;32],None);
    install_synthetic_key(&reader_config,reader.origin(),&workspace,&[62;32],None);
    mutate(&owner,"summary-recovery-key","structure.content-key.set",&scope,json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;
    let mailbox_options=async |peer:&ParticipantClient,name:&str|{
        let mailbox=selected(peer,"structure.mailboxes.read",&scope,json!({"limit":8})).await["mailboxes"][0].clone();
        WatchOptions{workspace_id:workspace.clone(),mailbox_id:mailbox["mailbox_id"].as_str().unwrap().into(),
            membership_id:mailbox["membership_id"].as_str().unwrap().into(),consumer_id:name.into(),host_destination:None}
    };
    let reader_options=mailbox_options(&reader,"summary-reader").await;
    let keyless_options=mailbox_options(&keyless,"summary-keyless").await;
    reader.watch(reader_options.clone()).await.unwrap();
    keyless.watch(keyless_options.clone()).await.unwrap();
    let live_binding=async |peer:&ParticipantClient,options:&WatchOptions,after_lease:u64|{
        let deadline=tokio::time::Instant::now()+Duration::from_secs(10);
        loop {
            let view=selected(peer,"structure.mailbox.get",&scope,json!({"mailbox_id":options.mailbox_id})).await;
            let mailbox=&view["mailbox"];
            if mailbox["receiver_id"].is_string()
                && mailbox["lease_until"].as_u64().is_some_and(|end|end>after_lease&&Some(end)>mailbox["server_time"].as_u64()) {
                break mailbox.clone();
            }
            assert!(tokio::time::Instant::now()<deadline,"receiver lease unavailable: {mailbox}");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    };
    let original_binding=live_binding(&reader,&reader_options,0).await;
    live_binding(&keyless,&keyless_options,0).await;
    let room=peerwork_core::communication::space_conversation_id(&workspace).unwrap();
    let post=async |id:&str,thread:Value,summary:Option<Value>,text:&str|{
        let mut body=json!({"conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":thread,
            "delivery_mode":"MENTIONS","reply_to":null,"context":null,"mentions":[],"content":{"mode":"WORKSPACE_E2EE"}});
        if let Some(summary)=summary {body["summary"]=summary;}
        let mut action=Invoke::new(id,"structure.conversation.post",scope.clone(),body);
        action.plaintext_message=Some(text.into());
        structure(&owner.invoke(action,Duration::from_secs(5)).await.unwrap())
    };
    let original=post("summary-recovery-original",Value::Null,None,"An unresolved signed objection").await;
    let thread=original["conversation"]["thread_root"].clone();
    let audience=original["conversation"]["audience_digest"].clone();
    let summary=post("summary-recovery-head",thread.clone(),Some(json!({"audience_digest":audience,"previous_summary_id":null,
        "covered_message_ids":[original["message_id"]],"open_items":[{"kind":"OBJECTION","message_id":original["message_id"]}]})),
        "The objection is still open.").await;
    for index in 0..33{
        post(&format!("summary-followup-{index}"),thread.clone(),None,"Later ordinary discussion").await;
    }
    reader.close().await.unwrap();
    let reader=ParticipantClient::open(reader_config).await.unwrap();
    reader.watch(reader_options.clone()).await.unwrap();
    let resumed=live_binding(&reader,&reader_options,original_binding["lease_until"].as_u64().unwrap()).await;
    for field in ["mailbox_id","membership_id","receiver_id","epoch","binding_version"]{
        assert_eq!(resumed[field],original_binding[field],"{field}");
    }
    let agent=|client:&ParticipantClient,options:&WatchOptions|{
        let mut selection=AgentSelection::for_client(client);
        selection.scopes.insert("original".into(),MailScope{workspace_id:workspace.clone(),
            mailbox_id:options.mailbox_id.clone(),membership_id:options.membership_id.clone()});
        AgentTools::from_client(client.clone(),selection).unwrap()
    };
    let tools=agent(&reader,&reader_options);
    let base=json!({"scope":"original","view":"recovery","thread_root":thread,"limit":1});
    let ordinary=tools.call(AgentRequest::parse("inbox",base.clone()).unwrap()).await.unwrap();
    assert_eq!(ordinary["thread_observations"]["coverage"],"NO_OPENED_SUMMARY_IN_PAGE");
    let mut exact=base;exact["summary_audience_digest"]=audience;
    let recovered=tools.call(AgentRequest::parse("inbox",exact.clone()).unwrap()).await.unwrap();
    let thread=&recovered["thread_observations"];
    assert_eq!(thread["coverage"],"EXACT_AUDIENCE_SUMMARY_HEAD");
    assert_eq!(thread["head_state"],"OPENED");
    assert_eq!(thread["head_summary_id"],summary["message_id"]);
    assert_eq!(thread["signed_summaries"][0]["open_items"],json!([{"kind":"OBJECTION","message_id":original["message_id"]}]));
    assert!(!recovered.to_string().contains("Later ordinary discussion"));

    let keyless_tools=agent(&keyless,&keyless_options);
    let unavailable=keyless_tools.call(AgentRequest::parse("inbox",exact.clone()).unwrap()).await.unwrap();
    assert_eq!(unavailable["thread_observations"]["head_state"],"SOURCE_UNAVAILABLE");
    assert_eq!(unavailable["thread_observations"]["signed_summaries"],json!([]));
    mutate(&owner,"summary-withdraw-head","structure.message.withdraw",&scope,json!({"message_id":summary["message_id"]})).await;
    let withdrawn=tools.call(AgentRequest::parse("inbox",exact.clone()).unwrap()).await.unwrap();
    assert_eq!(withdrawn["thread_observations"]["head_state"],"SUMMARY_WITHDRAWN");
    assert_eq!(withdrawn["thread_observations"]["signed_summaries"],json!([]));

    let meta=selected(&owner,"structure.workspace.get",&scope,json!({})).await;
    let mut revoke=Invoke::new("revoke-original-summary-reader","structure.member.set",scope.clone(),
        json!({"actor_id":reader.actor_id(),"state":"REVOKED","expected_membership_id":members[0]}));
    revoke.expected_workspace_revision=meta["workspace_revision"].as_u64();
    structure(&owner.invoke(revoke,Duration::from_secs(5)).await.unwrap());
    let denied=tools.call(AgentRequest::parse("inbox",exact).unwrap()).await;
    assert!(denied.is_err(),"revoked membership must not recover cached observations: {denied:?}");
    drop(tools);drop(keyless_tools);
    reader.close().await.unwrap();keyless.close().await.unwrap();owner.close().await.unwrap();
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
async fn installed_delivery_waits_for_the_selected_host_owner_and_recovers_the_same_session(){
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
    loop{request+=1;let state=mcp.tool(request,"peerwork_delivery",json!({"mode":"status","scope":"team"}));if state["code"]=="HOST_SESSION_NOT_LOADED"{assert_eq!(state["state"],"BLOCKED");assert_eq!(state["destinations"][0]["last_verified_at"],verified);assert_eq!(state["observations"][0]["receiver"]["receiver_link_verified"],true);break}assert!(std::time::Instant::now()<end,"unloaded host not reflected: {state}");tokio::time::sleep(Duration::from_millis(200)).await;}
    request+=1;let context=mcp.tool(request,"peerwork_context",json!({}));assert_eq!(context["delivery_status"]["scopes"]["team"]["state"],"BLOCKED");assert_eq!(context["delivery_status"]["scopes"]["team"]["code"],"HOST_SESSION_NOT_LOADED");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(host.calls.lock().unwrap().iter().all(|call|call["method"]!="thread/resume"),
        "an attached runtime must observe the original owner without trying to load its thread");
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
    eprintln!("EXACT_INSTALLED_OWNER_OBSERVATION_SAME_SESSION_REPLY_CONSUME_PASS");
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

async fn wait_for_recovery<T, F, Fut>(label: &str, time: Duration, mut sample: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    tokio::time::timeout(time, async {
        loop {
            if let Some(value) = sample().await {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.unwrap_or_else(|_| panic!("{label}"))
}

async fn gate_action(client: &ParticipantClient, scope: &Scope, operation: &str,
    action: &str, structure: Value, references: Vec<Value>) -> Value
{
    let mut request = Invoke::new(operation, "structure.action", scope.clone(),
        json!({"action_id":action,"structure":structure}));
    request.exact_input_refs = serde_json::from_value(json!(references)).unwrap();
    let initial = client.invoke(request, Duration::from_secs(5)).await.unwrap();
    if initial.is_terminal() {
        return self::structure(&initial);
    }
    let label=format!("{action} ({operation}) did not settle");
    let accepted = wait_for_recovery(&label, Duration::from_secs(20), || async {
        let observed = client.operation(operation).await.unwrap();
        observed.is_terminal().then_some(observed)
    }).await;
    self::structure(&accepted)
}

async fn recovery_notice(client: &ParticipantClient, scope: &Scope, operation: &str,
    receiver: &str, text: String) -> String
{
    let workspace = scope.workspace_id.as_ref().unwrap();
    let room = peerwork_core::communication::space_conversation_id(workspace).unwrap();
    let mut request = Invoke::new(operation, "structure.conversation.post", scope.clone(),
        json!({"conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,
            "context":null,"mentions":[receiver],"delivery_mode":"MENTIONS","content":{"mode":"WORKSPACE_E2EE"}}));
    request.plaintext_message = Some(text);
    structure(&client.invoke(request, Duration::from_secs(5)).await.unwrap())["message_id"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires exact installed CLI and selected local TEST PostgreSQL/product fixture"]
async fn installed_host_recovers_original_verdict_and_handles_signed_correction_with_full_mailbox() {
    let installed = PathBuf::from(std::env::var("PEERWORK_TEST_CLI").expect("exact installed CLI"));
    let service = Service::start();
    let owner_root = private_dir();
    let owner_config = configuration(owner_root.path(), &service.origin);
    let owner = ParticipantClient::open(owner_config.clone()).await.unwrap();
    let reviewer_root = private_dir();
    let reviewer = ParticipantClient::open(configuration(reviewer_root.path(), &service.origin)).await.unwrap();
    let validator_root = private_dir();
    let validator = ParticipantClient::open(configuration(validator_root.path(), &service.origin)).await.unwrap();
    let arbiter_root = private_dir();
    let arbiter_config = configuration(arbiter_root.path(), &service.origin);
    let arbiter = ParticipantClient::open(arbiter_config.clone()).await.unwrap();
    let actor = arbiter.actor_id().to_owned();
    let workspace = mutate(&owner,"restart-space","structure.workspace.create",&Scope::default(),
        json!({"name":"Resident restart and late signed correction"})).await["workspace_id"].as_str().unwrap().to_owned();
    let workspace_scope = Scope{workspace_id:Some(workspace.clone()),..Default::default()};
    let meta = async || selected(&owner, "structure.workspace.get", &workspace_scope, json!({})).await;
    let mut memberships = Vec::new();
    for peer in [&reviewer,&validator,&arbiter] {
        let mut join=Invoke::new(format!("enroll-{}",peer.actor_id()),"structure.member.set",workspace_scope.clone(),
            json!({"actor_id":peer.actor_id(),"state":"ACTIVE","expected_membership_id":null}));
        join.expected_workspace_revision=meta().await["workspace_revision"].as_u64();
        memberships.push(structure(&owner.invoke(join,Duration::from_secs(5)).await.unwrap())["membership_id"].clone());
    }
    let collaboration_revision=meta().await["collaboration"]["revision"].clone();
    mutate(&owner,"restart-presence","structure.workspace.collaboration.set",&workspace_scope,
        json!({"expected_revision":collaboration_revision,"show_presence":true})).await;
    let key=install_synthetic_key(&owner_config,owner.origin(),&workspace,&[54;32],None);
    install_synthetic_key(&arbiter_config,arbiter.origin(),&workspace,&[54;32],None);
    mutate(&owner,"restart-key","structure.content-key.set",&workspace_scope,
        json!({"key_id":key,"expected_epoch":0,"expected_head_revision":null})).await;

    let bundle:Value=serde_json::from_str(&reqwest::get(format!("{}/__test/gate-bundle",service.origin)).await.unwrap()
        .error_for_status().unwrap().text().await.unwrap()).unwrap();
    let expected = peerwork_core::protocol_bundle::inspect(&bundle).unwrap();
    let adopted = mutate(&owner, "restart-adopt-gate", "structure.adopt", &workspace_scope, json!({
        "bundle": bundle,
        "bootstrap_grant": {
            "actions": ["gate.bind_source", "gate.seal", "gate.intake", "gate.seal_and_intake"],
            "protocol_roles": ["AUTHOR"]
        }
    })).await;
    assert_eq!(adopted["package_digest"], expected["package_digest"]);
    assert_eq!(adopted["protocol_digest"], expected["protocol_digest"]);
    let scope=Scope{workspace_id:Some(workspace.clone()),instance_id:adopted["instance_id"].as_str().map(str::to_owned),
        protocol_digest:adopted["protocol_digest"].as_str().map(str::to_owned),..Default::default()};
    for (index,(peer,role,actions)) in [
        (&reviewer,"REVIEWER",json!(["gate.review","gate.challenge"])),
        (&validator,"VALIDATOR",json!(["gate.validate"])),
        (&arbiter,"ARBITER",json!(["gate.verdict","gate.reassign"])),
    ].into_iter().enumerate() {
        mutate(&owner,&format!("restart-role-{role}"),"structure.grant.set",&scope,
            json!({"actor_id":peer.actor_id(),"membership_id":memberships[index],"expected_grant_revision":null,
                "protocol_roles":[role],"actions":actions})).await;
    }
    let mailbox=selected(&arbiter,"structure.mailboxes.read",&workspace_scope,json!({})).await["mailboxes"][0].clone();
    let mailbox_id=mailbox["mailbox_id"].as_str().unwrap().to_owned();
    let binding=json!({"workspace_id":workspace,"mailbox_id":mailbox_id,"membership_id":mailbox["membership_id"]});
    let options=json!({"workspace_id":workspace,"mailbox_id":mailbox_id,"membership_id":mailbox["membership_id"],
        "consumer_id":"original-review-host","host_destination":null});
    mutate(&arbiter,"restart-subscribe","structure.communication.subscription.set",&workspace_scope,
        json!({"subscription_id":"S".repeat(43),"mailbox_id":mailbox_id,"instance_id":scope.instance_id,
            "protocol_digest":scope.protocol_digest,"expected_revision":null,"state":"ACTIVE","actions":["gate.challenge"],
            "kinds":["action.accepted"],"include_self":false})).await;
    arbiter.close().await.unwrap();

    let produced=|effect:Value,revision:u64|json!({"record_id":effect["produced_record_ids"][0],"revision":revision});
    let evidence=sha256_hex(b"Test review evidence");
    let artifact_digest=sha256_hex(b"Restart artifact");
    let source=produced(gate_action(&owner,&scope,"restart-bind-source","gate.bind_source",
        json!({"artifact_digest":artifact_digest,"authors":[owner.actor_id()],"evidence_digest":evidence}),vec![]).await,1);
    let original=produced(gate_action(&owner,&scope,"restart-intake","gate.seal_and_intake",
        json!({"source":source,"artifact_digest":artifact_digest,"reviewer":reviewer.actor_id(),
            "arbiter":actor,"review_ms":45_000}),vec![source.clone()]).await,1);
    let case=selected(&owner,"structure.record.get",&scope,original.clone()).await;
    assert_eq!(case["structure"]["source_ref"],source);
    let entity=case["entity_id"].clone();
    let checked=produced(gate_action(&validator,&scope,"restart-verify","gate.validate",
        json!({"case":original,"artifact_digest":case["structure"]["artifact_digest"],"finding":"NOTE","code":"RECHECK","path":"artifact/manifest","detail":"Validate selected roles",
            "evidence_digest":evidence}),vec![original.clone()]).await,1);
    let prior=produced(gate_action(&reviewer,&scope,"restart-review","gate.review",
        json!({"case":original,"verification":checked}),vec![original,checked]).await,2);

    // Expire the signed review window before timing or starting the resident receiver.
    let review_deadline=case["structure"]["review_deadline"].as_u64().unwrap();
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let remaining=Duration::from_millis(review_deadline).saturating_sub(now);
    tokio::time::sleep(remaining+Duration::from_millis(1)).await;

    service.config(json!({"resident_worker":true})).await;
    let host=DeliveryHost::start();
    let mut capability=Capability::owner();capability.allow_root=false;capability.workspace_ids=Some([workspace.clone()].into());
    let config=arbiter_root.path().join("runtime.json");
    private_json(&config,json!({"format":"peerwork.participant-runtime.v1","state_directory":arbiter_root.path().join("runtime"),
        "engines":[{"name":"arbiter","origin":service.origin,"expected_actor":actor,"identity_path":arbiter_config.identity_path,
            "state_directory":arbiter_config.state_directory,"allow_loopback_http":true,"max_inflight":2,"max_pending":8}],
        "clients":[{"name":"agent","engine":"arbiter","capability":capability}],
        "hosts":[{"name":"review","adapter":{"kind":"codex","endpoint":host.endpoint,"thread_id":"qualified-thread",
            "expected_session_id":"qualified-session"},"subscriptions":[{"client":"agent","watch":options}]}]}));
    let start_runtime=||{
        let runtime=InstalledProcess::start(&installed,&["runtime","run",config.to_str().unwrap()]);
        let ready=runtime.frames.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(ready["state"],"LOCAL_READY","{ready}");
        (runtime,ready)
    };
    let open_agent=|ready:&Value,generation:u8|{
        let profile=arbiter_root.path().join(format!("agent-{generation}.json"));
        private_json(&profile,json!({"format":"peerwork.agent-profile.v1","endpoint_path":ready["client_endpoints"]["agent"],
            "expected_origin":service.origin,"expected_actor":actor,"workspaces":{"team":workspace},
            "scopes":{"team":binding},"protocols":{"review":scope}}));
        let mut mcp=InstalledProcess::start(&installed,&["agent","--profile",profile.to_str().unwrap(),"mcp"]);
        mcp.rpc(1,"initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},
            "clientInfo":{"name":"resident-restart-qualification","version":"1"}}));
        mcp.write(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        mcp
    };
    let (mut runtime,ready)=start_runtime();
    let mut agent=open_agent(&ready,1);
    let initial_test=wait_for_recovery("original host did not receive its self-test",Duration::from_secs(20),||async{
        host.batch(0)
    }).await;
    assert_eq!(agent.tool(2,"peerwork_inbox",json!({"batch":initial_test}))["state"],"SELF_TEST_OBSERVED");
    let directory=async || {
        selected(&owner,"structure.mailboxes.read",&workspace_scope,json!({"actor_id":actor})).await["mailboxes"][0].clone()
    };
    let bound=wait_for_recovery("sender did not see the ready original mailbox",Duration::from_secs(15),||async{
        let read=directory().await;
        (read["state"]=="RECEIVER_READY").then_some(read)
    }).await;
    let mut rpc_id=10;
    let gap_id=recovery_notice(&owner,&workspace_scope,"restart-gap",&actor,"Keep this original gap".into()).await;
    let large_text="B".repeat(60_000);
    let release_id=recovery_notice(&owner,&workspace_scope,"restart-release",&actor,large_text.clone()).await;
    let later_id=recovery_notice(&owner,&workspace_scope,"restart-later",&actor,"Consume this later item first".into()).await;
    let end=std::time::Instant::now()+Duration::from_secs(15);
    let (gap,release,later)=loop {
        rpc_id+=1;
        let page=agent.tool(rpc_id,"peerwork_inbox",json!({"scope":"team","view":"pending","after":0,"limit":16,"max_bytes":524288}));
        let lookup=|id:&str|page["items"].as_array().and_then(|entries|entries.iter().find(|entry|entry["message"]["message_id"]==id))
            .map(|entry|entry["item"].clone());
        if let (Some(gap),Some(release),Some(later))=(lookup(&gap_id),lookup(&release_id),lookup(&later_id)){break (gap,release,later);}
        assert!(std::time::Instant::now()<end,"original gap, release and later notification did not arrive: {}",page["state"]);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(gap["sequence"].as_u64().unwrap()<later["sequence"].as_u64().unwrap());
    let receipts=async |message_id:&str| {
        selected(&owner,"structure.conversation.deliveries.read",&workspace_scope,json!({"message_id":message_id})).await["deliveries"][0].clone()
    };
    rpc_id+=1;
    agent.tool(rpc_id,"peerwork_consume",json!({"scope":"team","items":[later]}));
    wait_for_recovery("the initial out-of-order consumption did not reach the service",Duration::from_secs(10),||async{
        receipts(&later_id).await["application_consumed_at"].is_number().then_some(())
    }).await;
    assert!(receipts(&gap_id).await["application_consumed_at"].is_null());

    service.config(json!({"drop_action":"structure.action","hold_dropped_operation":true})).await;
    rpc_id+=1;
    let lost=agent.tool(rpc_id,"peerwork_act",json!({"protocol":"review","operation_id":"original-verdict",
        "action":"gate.verdict","structure":{"case":prior,"evidence_digest":evidence},"exact_input_refs":[prior],"wait_ms":1500}));
    assert_ne!(lost["state"],"ACCEPTED","{lost}");
    wait_for_recovery("the test did not lose a committed mutation reply",Duration::from_secs(5),||async{
        (service.counts().await["dropped"]==1).then_some(())
    }).await;
    agent.finish();
    let interrupted=std::time::Instant::now();
    runtime.child.kill().unwrap();
    let exit=runtime.child.wait().unwrap();
    assert!(!exit.success());
    let original_commit=selected(&owner,"structure.records.read",&scope,json!({"entity_id":entity})).await["records"][0].clone();
    assert_eq!(original_commit["structure"]["phase"],"ACCEPTED_WITH_NOTES");
    let original_command=original_commit["source"]["command_id"].clone();
    assert_eq!(lost["command_id"],original_command);
    let verdict=json!({"record_id":original_commit["record_id"],"revision":original_commit["revision"]});
    let verdict_receipt=selected(&owner,"structure.record.get",&scope,verdict.clone()).await["author_intent"].clone();
    assert!(verdict_receipt.is_string());
    let before_correction=directory().await["next_sequence"].as_u64().unwrap();
    let signed_correction=gate_action(&reviewer,&scope,"signed-offline-correction","gate.challenge",
        json!({"case":verdict,"detail":"The signed reviewer found a stale artifact mapping","evidence_digest":evidence}),
        vec![verdict.clone()]).await;
    let event_sequence=signed_correction["event_sequence"].clone();
    assert!(event_sequence.is_number());
    let correction=produced(signed_correction,4);
    let revised=selected(&owner,"structure.record.get",&scope,correction.clone()).await;
    let room=peerwork_core::communication::space_conversation_id(&workspace).unwrap();
    let mut objection=Invoke::new("restart-thread-objection","structure.conversation.post",workspace_scope.clone(),
        json!({"conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":null,"reply_to":null,"mentions":[],
            "context":{"kind":"RECORD","instance_id":scope.instance_id,"execution_context_id":revised["execution_context_id"],
                "protocol_digest":scope.protocol_digest,"entity_id":revised["entity_id"],
                "record_id":correction["record_id"],"revision":correction["revision"]},
            "delivery_mode":"MENTIONS","content":{"mode":"WORKSPACE_E2EE"}}));
    objection.plaintext_message=Some("The signed correction requires a fresh decision.".into());
    let objection=structure(&owner.invoke(objection,Duration::from_secs(5)).await.unwrap());
    let thread_root=objection["conversation"]["thread_root"].clone();
    let audience_digest=objection["conversation"]["audience_digest"].clone();
    let open_items=json!([{"kind":"OBJECTION","message_id":objection["message_id"]}]);
    let mut handoff=Invoke::new("restart-thread-handoff","structure.conversation.post",workspace_scope.clone(),
        json!({"conversation_id":room,"audience":"SPACE_MEMBERS","thread_root":thread_root,"reply_to":null,"mentions":[],
            "delivery_mode":"MENTIONS","context":null,"content":{"mode":"WORKSPACE_E2EE"},
            "summary":{"audience_digest":audience_digest,"previous_summary_id":null,
                "covered_message_ids":[objection["message_id"]],"open_items":open_items}}));
    handoff.plaintext_message=Some("The exact correction still needs review.".into());
    let handoff=structure(&owner.invoke(handoff,Duration::from_secs(5)).await.unwrap());
    let event_delivery=async || {
        selected(&owner,"structure.communication.event.get",&workspace_scope,json!({"event_sequence":event_sequence})).await
    };
    let dispatched=wait_for_recovery("the Worker did not queue the correction while the host was stopped",Duration::from_secs(12),||async{
        let event=event_delivery().await;
        event["recipients"][0]["delivery_id"].is_string().then_some(event)
    }).await;
    let correction_delivery=dispatched["recipients"][0]["delivery_id"].clone();
    let correction_frontier=directory().await["next_sequence"].as_u64().unwrap();
    eprintln!("RESTART_CORRECTION_SIGNED_OFFLINE at mailbox frontier {correction_frontier}");

    let before_fill=directory().await["capacity"].clone();
    let before_items=before_fill["pending_items"].as_u64().unwrap();
    recovery_notice(&owner,&workspace_scope,"restart-load-first",&actor,large_text.clone()).await;
    let one=wait_for_recovery("the worker did not deliver the calibration notification",Duration::from_secs(10),||async{
        let capacity=directory().await["capacity"].clone();
        (capacity["pending_items"].as_u64().unwrap()>before_items &&
            capacity["pending_bytes"].as_u64().unwrap()>before_fill["pending_bytes"].as_u64().unwrap()+50_000).then_some(capacity)
    }).await;
    // Use the production limit and an observed delivery charge to select a
    // bounded workload that can fill the remaining mailbox capacity.
    let one_bytes=one["pending_bytes"].as_u64().unwrap();
    recovery_notice(&owner,&workspace_scope,"restart-load-second",&actor,large_text.clone()).await;
    let two=wait_for_recovery("the mailbox did not receive the second calibration notification",Duration::from_secs(10),||async{
        let at=directory().await["capacity"].clone();
        (at["pending_bytes"].as_u64().unwrap()>one_bytes+50_000).then_some(at)
    }).await;
    let used=two["pending_bytes"].as_u64().unwrap();
    let per_message=used-one_bytes;
    let maximum=two["byte_limit"].as_u64().unwrap();
    assert_eq!(maximum,8*1024*1024);
    assert!(per_message>60_000);
    let remaining=(maximum-used)/per_message;
    let mut deferred=String::new();
    for number in 0..=remaining+4 {
        deferred=recovery_notice(&owner,&workspace_scope,&format!("restart-load-{number}"),&actor,large_text.clone()).await;
    }
    let full=wait_for_recovery("sender did not see a full and offline mailbox",Duration::from_secs(24),||async{
        let read=directory().await;
        let capacity=&read["capacity"];
        (read["state"]=="OFFLINE" && capacity["warning"]=="CRITICAL" &&
            maximum-capacity["pending_bytes"].as_u64().unwrap()<per_message).then_some(read)
    }).await;
    let pending=selected(&owner,"structure.conversation.deliveries.read",&workspace_scope,json!({"message_id":deferred})).await;
    assert_eq!(pending["counts"]["pending"],1);
    assert!(pending["deliveries"][0]["delivery_id"].is_null());
    let waiting_event=event_delivery().await;
    let waiting_peer=&waiting_event["recipients"][0];
    assert_eq!(waiting_peer["actor_id"],actor);
    assert_eq!(waiting_peer["blocker"],"RECEIVER_OFFLINE");
    eprintln!("RESTART_CORRECTION_FULL_OFFLINE {}",full["capacity"]);
    service.config(json!({"resident_worker":false})).await;

    let mut wake_index=host.calls.lock().unwrap().iter()
        .filter(|request|matches!(request["method"].as_str(),Some("turn/start"|"turn/steer"))).count();
    let restarted_at=std::time::Instant::now();
    let (mut runtime,restarted)=start_runtime();
    let mut agent=open_agent(&restarted,2);
    rpc_id+=1;
    let restart_view=agent.tool(rpc_id,"peerwork_inbox",json!({"scope":"team","view":"recovery","protocol":"review",
        "after":gap["sequence"].as_u64().unwrap()-1,"limit":8,"max_bytes":524288,
        "thread_root":thread_root,"summary_audience_digest":audience_digest}));
    let pending_ops=restart_view["operations"]["items"].as_array().unwrap();
    assert!(pending_ops.iter().any(|operation|operation["operation_id"]=="original-verdict"&&operation["command_id"]==original_command),
        "{:?}",restart_view["operations"]);
    assert_eq!(restart_view["mailbox"]["capacity"],full["capacity"]);
    assert!(restart_view["inbox"]["items"].as_array().unwrap().iter().any(|entry|entry["item"]==gap));
    let recovered_head=&restart_view["thread_observations"];
    assert_eq!(recovered_head["head_summary_id"],handoff["message_id"]);
    assert_eq!(recovered_head["head_state"],"OPENED");
    assert_eq!(recovered_head["signed_summaries"][0]["open_items"],open_items);
    rpc_id+=1;
    let consumed_page=agent.tool(rpc_id,"peerwork_inbox",json!({"scope":"team","view":"pending",
        "after":later["sequence"].as_u64().unwrap()-1,"limit":1,"max_bytes":524288}));
    assert_ne!(consumed_page["items"][0]["item"],later);
    let restored=wait_for_recovery("same receiver fence did not resume after process death",Duration::from_secs(22),||async{
        let read=directory().await;
        (read["receiver_id"]==bound["receiver_id"]&&read["lease_until"]!=bound["lease_until"]&&read["state"]=="RECEIVER_READY").then_some(read)
    }).await;
    assert_eq!(restored["binding_version"],bound["binding_version"]);
    assert_eq!(restored["membership_id"],bound["membership_id"]);

    service.config(json!({"release_held_operation":true})).await;
    rpc_id+=1;
    let mut receipt=agent.tool(rpc_id,"peerwork_recover",json!({"protocol":"review","operation_id":"original-verdict"}));
    let settle=std::time::Instant::now()+Duration::from_secs(10);
    while receipt["state"]!="ACCEPTED" {
        assert!(std::time::Instant::now()<settle,"{receipt}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        rpc_id+=1;
        receipt=agent.tool(rpc_id,"peerwork_status",json!({"protocol":"review","operation_id":"original-verdict"}));
    }
    assert_eq!(receipt["command_id"],original_command);
    assert_eq!(receipt["result"]["structure"]["produced_record_ids"][0],verdict["record_id"]);

    let deadline=std::time::Instant::now()+Duration::from_secs(14);
    let correction_item=loop {
        rpc_id+=1;
        let page=agent.tool(rpc_id,"peerwork_inbox",json!({"scope":"team","view":"pending",
            "after":before_correction,"limit":8,"max_bytes":524288}));
        let items=page["items"].as_array().unwrap();
        if let Some(item)=items.iter().find(|entry|entry["item"]["delivery_id"]==correction_delivery) {
            assert_eq!(item["message"]["assurance"],"SERVICE_ATTESTED_EVENT");
            assert_eq!(item["message"]["event"]["record_refs"],json!([correction]),"{}",item["message"]);
            assert_eq!(item["message"]["event"]["action_id"],"gate.challenge");
            let found=item["item"].clone();
            rpc_id+=1;
            let repeat=agent.tool(rpc_id,"peerwork_inbox",json!({"scope":"team","view":"pending",
                "after":before_correction,"limit":8,"max_bytes":524288}));
            assert_eq!(repeat["items"],page["items"]);
            break found;
        }
        if std::time::Instant::now()>=deadline {
            let visible:Vec<_>=items.iter().map(|entry|json!({"sequence":entry["item"]["sequence"],
                "state":entry["state"],"event":entry["message"]["event"]["action_id"],
                "partial":entry["message"]["partial"]})).collect();
            panic!("offline correction was absent from the restarted page at frontier {correction_frontier}. Items: {visible:?}. Service: {}",event_delivery().await);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    rpc_id+=1;
    let actionable=agent.tool(rpc_id,"peerwork_inbox",json!({"scope":"team","view":"recovery","protocol":"review",
        "after":before_correction,"limit":8,"max_bytes":524288}));
    assert!(actionable["business_obligations"]["pending_record_updates"].as_array().unwrap().contains(&correction_item));
    let at_receiver=event_delivery().await;
    assert_eq!(at_receiver["recipients"][0]["delivery_id"],correction_item["delivery_id"]);
    assert!(at_receiver["recipients"][0]["receiver_stored_at"].is_number());
    assert!(at_receiver["recipients"][0]["application_consumed_at"].is_null());
    assert_eq!(at_receiver["model_response"],"NOT_ATTESTED");

    rpc_id+=1;
    agent.tool(rpc_id,"peerwork_delivery",json!({"scope":"team","mode":"self_test"}));
    let wake_deadline=std::time::Instant::now()+Duration::from_secs(20);
    loop {
        assert!(std::time::Instant::now()<wake_deadline,"the original selected host did not observe a fresh wake");
        let Some(batch)=host.batch(wake_index) else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        wake_index+=1;
        rpc_id+=1;
        let observed=agent.rpc(rpc_id,"tools/call",json!({"name":"peerwork_inbox","arguments":{"batch":batch}}));
        if observed["isError"]==true {
            assert!(observed.to_string().contains("BATCH_EXPIRED_OR_BINDING_CHANGED"),"{observed}");
        } else if observed["structuredContent"]["state"]=="SELF_TEST_OBSERVED" {
            break;
        }
    }
    rpc_id+=1;
    let disputed=agent.tool(rpc_id,"peerwork_read",json!({"protocol":"review","view":"record",
        "record_id":correction["record_id"],"revision":4}));
    assert_eq!(disputed["structure"]["phase"],"DISPUTED");
    assert_eq!(disputed["structure"]["source_ref"],source);
    rpc_id+=1;
    let reassign=agent.tool(rpc_id,"peerwork_act",json!({"protocol":"review","operation_id":"continue-after-correction",
        "action":"gate.reassign","structure":{"case":correction,"reviewer":reviewer.actor_id(),"review_ms":5000,
            "evidence_digest":evidence},"exact_input_refs":[correction],"wait_ms":5000}));
    assert_eq!(reassign["state"],"ACCEPTED","{reassign}");
    let first_effect=restarted_at.elapsed().as_millis();
    rpc_id+=1;
    agent.tool(rpc_id,"peerwork_consume",json!({"scope":"team","items":[release,correction_item]}));
    let full_bytes=full["capacity"]["pending_bytes"].as_u64().unwrap();
    let full_items=full["capacity"]["pending_items"].as_u64().unwrap();
    let released=wait_for_recovery("application consumption did not free the charged mailbox bytes",Duration::from_secs(10),||async{
        let candidate=directory().await["capacity"].clone();
        (candidate["pending_items"].as_u64()==Some(full_items-2)).then_some(candidate)
    }).await;
    let released_bytes=full_bytes-released["pending_bytes"].as_u64().unwrap();
    assert!(released_bytes>=per_message);
    rpc_id+=1;
    let retained=agent.tool(rpc_id,"peerwork_inbox",json!({"scope":"team","view":"pending",
        "after":gap["sequence"].as_u64().unwrap()-1,"limit":1,"max_bytes":65536}));
    assert_eq!(retained["items"][0]["item"],gap);
    let head=selected(&owner,"structure.records.read",&scope,json!({"entity_id":entity})).await["records"][0].clone();
    assert_eq!(head["revision"],5);
    assert_eq!(head["structure"]["challenge"],"The signed reviewer found a stale artifact mapping");
    assert_eq!(head["structure"]["source_ref"],source);
    assert_eq!(selected(&owner,"structure.record.get",&scope,verdict).await["author_intent"],verdict_receipt);
    let consumed=event_delivery().await;
    assert!(consumed["recipients"][0]["application_consumed_at"].is_number());
    let prior_frontier=directory().await["next_sequence"].as_u64().unwrap();
    service.config(json!({"resident_worker":true})).await;
    let resumed=wait_for_recovery("released capacity did not admit a deferred delivery",Duration::from_secs(10),||async{
        let current=directory().await;
        (current["next_sequence"].as_u64().unwrap()>prior_frontier).then_some(current)
    }).await;
    eprintln!("RESTART_CORRECTION_TEST {}",json!({"offline_and_recovery_ms":interrupted.elapsed().as_millis(),
        "restart_to_first_effect_ms":first_effect,"full":full["capacity"],"post_consume":released,
        "bytes_released":released_bytes,"refilled_sequence":resumed["next_sequence"],"gap_sequence":gap["sequence"],"correction_sequence":correction_item["sequence"]}));
    agent.finish();
    let stop=Command::new(&installed).args(["runtime","admin",restarted["admin_endpoint"].as_str().unwrap(),"stop"]).output().unwrap();
    assert!(stop.status.success());
    runtime.finish();
    owner.close().await.unwrap();
    reviewer.close().await.unwrap();
    validator.close().await.unwrap();
}
