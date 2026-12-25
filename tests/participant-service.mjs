// Synthetic real-HTTP participant acceptance fixture. Only test identities and
// an isolated PostgreSQL schema are used; no user profile is opened.
import {createRequire} from 'node:module';
import {inflateSync,deflateSync} from 'node:zlib';
import {pathToFileURL} from 'node:url';
import {join} from 'node:path';
import {once} from 'node:events';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {createServer,connect} from 'node:net';
import {createServer as createTlsServer} from 'node:tls';
import {spawn} from 'node:child_process';
import {setTimeout as pause} from 'node:timers/promises';
import {delayFixtureResponse,minimumFixtureDelay} from './fixture-latency.mjs';
import {observeFixtureQueries} from './fixture-query-metrics.mjs';

const root=process.env.PEERWORK_STRUCTURE_REFERENCE_ROOT;
if(!root||!process.env.PEERWORK_POSTGRES_TEST_URL)throw Error('explicit product root and synthetic PostgreSQL required');
const require=createRequire(join(root,'package.json'));
// The upgrade adapter and the route must share the same module instance.
const nodeServer=pathToFileURL(require.resolve('@hono/node-server'));
const {serve}=await import(new URL('./index.mjs',nodeServer));
const {postgresFixture}=await import(pathToFileURL(join(root,'dist-workspace/tests/fixtures/workspace-postgres-fixture.js')));
const {createPostgresControlApp}=await import(pathToFileURL(join(root,'dist-workspace/src/workspace-postgres-http.js')));
const {signTypedJws}=await import(pathToFileURL(join(root,'dist-workspace/src/workspace-jws.js')));
const {COMMUNICATION_STREAM_TYPE}=await import(pathToFileURL(join(root,'dist-workspace/src/workspace-communication-contract.js')));
const {hash,canonicalStructured}=await import(pathToFileURL(join(root,'dist-workspace/src/workspace-contract.js')));
const {stepEventDelivery}=await import(pathToFileURL(join(root,'dist-workspace/src/workspace-event-delivery.js')));
const {stepConversationBodyExpiry}=await import(pathToFileURL(join(root,'dist-workspace/src/workspace-postgres-conversation-retention.js')));
const privateBaseline=process.env.PEERWORK_TEST_PRIVATE_BASELINE;
const f=privateBaseline
 ?await (await import('./fixture-private-cutover.mjs')).privateCutoverFixture(privateBaseline,root)
 :await postgresFixture();
f.clock.now=Date.now();
let holdDroppedOperation=false,heldOperation=null;
let cutoverReceipt=null;

let residentWorker=null,workerDirectory=null,workerPort=null;
async function startResidentWorker(){
 if(residentWorker)return;
 const probe=createServer();probe.listen(0,'127.0.0.1');await once(probe,'listening');workerPort=probe.address().port;await new Promise(resolve=>probe.close(resolve));
 workerDirectory=mkdtempSync(join(tmpdir(),'peerwork-synthetic-worker-'));
 const seed=join(workerDirectory,'receipt-seed');writeFileSync(seed,Buffer.alloc(32,7),{mode:0o600});
 const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('WORKSPACE_')));
 Object.assign(env,{WORKSPACE_ROLE:'worker',WORKSPACE_POSTGRES_URL:process.env.PEERWORK_POSTGRES_TEST_URL,WORKSPACE_POSTGRES_SCHEMA:f.schema,WORKSPACE_AUDIENCE:f.kernel.audience,WORKSPACE_RECEIPT_KEY_FILE:seed,HOST:'127.0.0.1',PORT:String(workerPort)});
 residentWorker=spawn(process.execPath,[join(root,'dist-workspace/src/workspace-postgres-server.js')],{env,stdio:['ignore','ignore','inherit']});
 const end=Date.now()+10000;
 for(;;){
  if(residentWorker.exitCode!==null)throw Error('synthetic resident worker exited');
  try{if((await fetch('http://127.0.0.1:'+workerPort+'/healthz')).ok)return;}catch{}
  if(Date.now()>end)throw Error('synthetic resident worker readiness timeout');await pause(25);
 }
}
async function stopResidentWorker(){
 const child=residentWorker;
 if(child){
  const stopped=child.exitCode===null&&child.signalCode===null?once(child,'exit'):undefined;
  if(stopped){
   child.kill('SIGTERM');
   const timer=setTimeout(()=>child.kill('SIGKILL'),3000);timer.unref();
   try{await stopped;}finally{clearTimeout(timer);}
  }
  residentWorker=null;
 }
 if(workerDirectory){rmSync(workerDirectory,{recursive:true,force:true});workerDirectory=null;}
}
let captureDisclosure=false,lastDisclosure=null;
let reportQuotaBlocked=false;const reportQuotaLimits=new Map();
let clockOffset=0;const ticker=setInterval(()=>{f.clock.now=Date.now()+clockOffset;},10);
const compactReceiving=process.env.PEERWORK_TEST_COMPACT_RECEIVING==='1';
const receiptDelayMs=Number(process.env.PEERWORK_FIXTURE_RECEIPT_DELAY_MS??0);
if(!Number.isSafeInteger(receiptDelayMs)||receiptDelayMs<0||receiptDelayMs>10000)throw Error('invalid fixture receipt delay');
const shortGrant=Number(process.env.PEERWORK_TEST_STREAM_GRANT_MS??0);
if(!Number.isSafeInteger(shortGrant)||shortGrant!==0&&(shortGrant<5000||shortGrant>60000))throw Error('invalid test stream grant lifetime');
const sockets=compactReceiving?new (require('ws').WebSocketServer)({noServer:true,maxPayload:8196,perMessageDeflate:false}):null;
const socketCounters={opened:0,request_bytes:0,response_bytes:0};
const socketOrigins=new Map();
const scopeTraffic={attach_requests:0,detach_requests:0,connection_probes:0,combined_probes:0,signed_rotations:0,command_requests:0,command_replies:0,command_refusals:0,packed_deliveries:0};
sockets?.on('connection',ws=>{
 const socket=ws._socket,baseline=[socket.bytesRead,socket.bytesWritten];
 const duration=streamDurationOnce;
 streamDurationOnce=0;
 const closeTimer=duration?setTimeout(()=>ws.close(1000),duration):undefined;
 socketCounters.opened++;
 // Count lease extensions returned with a slot-zero renewal separately from
 // explicit probe requests. The receiver accepts only a bounded lease.
 const send=ws.send.bind(ws);
 let receipts=0;
 ws.send=(data,...args)=>{
  // Model a congested service: every fifth renewal receipt is late.
  if(receiptDelayMs&&Buffer.isBuffer(data)&&(data[0]===8||(data[0]&0xf8)===0x90)&&++receipts%5===0){
   setTimeout(()=>{if(ws.readyState===1)send(data,...args);},receiptDelayMs);
   return;
  }
  if(Buffer.isBuffer(data)){
   if(data[0]===24)scopeTraffic.command_replies++;
   else if(data[0]===25)scopeTraffic.command_refusals++;
   else if(data[0]===26)scopeTraffic.packed_deliveries++;
  }
  if(Buffer.isBuffer(data)&&data.length===10&&data[0]===0x90){
   const ttl=data.readUInt16BE(8)*2;
   if(ttl>=60000&&ttl<=90000)scopeTraffic.combined_probes++;
  }
  return send(data,...args);
 };
 ws.on('message',data=>{
  if(!Buffer.isBuffer(data))return;
  if(data[0]===9)scopeTraffic.attach_requests++;
  if(data[0]===11)scopeTraffic.detach_requests++;
  if(data[0]===13)scopeTraffic.connection_probes++;
  if(data[0]===16||data[0]===19)scopeTraffic.signed_rotations++;
  if(data[0]===23)scopeTraffic.command_requests++;
 });
 socketOrigins.set(socket,baseline);
 ws.once('close',()=>{
  if(closeTimer)clearTimeout(closeTimer);
  const [request,response]=socketOrigins.get(socket);
  socketCounters.request_bytes+=socket.bytesRead-request;
  socketCounters.response_bytes+=socket.bytesWritten-response;
  socketOrigins.delete(socket);
 });
});
function socketTraffic(){
 const traffic={...socketCounters};
 for(const [socket,[request,response]] of socketOrigins){
  traffic.request_bytes+=socket.bytesRead-request;
  traffic.response_bytes+=socket.bytesWritten-response;
 }
 return traffic;
}
const pulseTraffic={request_bytes:0,response_bytes:0};
const encryptedTraffic={request_bytes:0,response_bytes:0,connections:0};
const plainTraffic={request_bytes:0,response_bytes:0};
const commandBodies=Object.create(null);
const app=(f.control??createPostgresControlApp)(f.kernel,{source:()=> '127.0.0.1',compactReceiving});
const appFetch=app.fetch.bind(app);
// Socket-carried commands call app.fetch with env.socketCommand=true; route
// them through handle so fixture delays, counts and drop hooks apply equally.
app.fetch=(request,env)=>env?.socketCommand?handle(request,env):appFetch(request,env);
let activeControl=app;
let rollbackControl=null;
let offline=false,dropAction=null,dropSocketAction=null,delayName=null,delayAction=null,release=null,streamDurationOnce=0;
let rejectNextRebindMailbox=null,corruptFrame=null,keyDelayWorkspace=null,delayMailbox=null;
let keyDelayMs=0,earlyEofCount=0,timeoutAction=null;const timeoutReleases=new Set();
let resourceRefusal=null;const signedResourceRefusals=new Map();
let ignoreLeasePreference=false;
let advertiseActionFeatures=true;
let rejectSocket=false;
const leaseReplies={preferred:0,compact:0,full:0};
const counts={key_head_reads:0,key_head_bytes:0,commands:0,socket_commands:0,socket_command_drops:0,discovery:0,context:0,journal_reads:0,dropped:0,native_streams:0,corrupted_frames:0,delayed_keys:0,delayed:0,delayed_completed:0,members_batches:0,grant_batches:0,claim_commands:[],actions:{},socket_actions:{},ack_batches:{RECEIVER_STORED:{requests:0,items:0,max:0},APPLICATION_CONSUMED:{requests:0,items:0,max:0}},command_request_bytes:0,command_response_bytes:0,sse_bytes:0};
const instanceResolve={preferred:0,full:{requests:0,response_bytes:0},routing:{requests:0,response_bytes:0}};
const commandIds=new Set();
// Explicit maintainer measurement only. Buffer closed metadata in memory and
// write once after the fixture stops; never log packets, IDs or request bodies.
const timingOutput=process.env.PEERWORK_PARTICIPANT_HTTP_TIMINGS;
if(process.env.PEERWORK_PARTICIPANT_QUERY_TIMINGS==='1'&&!timingOutput)throw Error('query diagnostics require a new protected HTTP timing output');
const queryObserver=process.env.PEERWORK_PARTICIPANT_QUERY_TIMINGS==='1'?observeFixtureQueries(f.store.pool):null;
const timings=[];let timingsTruncated=false;
const linkRttMs=Number(process.env.PEERWORK_FIXTURE_LINK_RTT_MS??0);
if(!Number.isSafeInteger(linkRttMs)||linkRttMs<0||linkRttMs>1000)throw Error('invalid explicit fixture RTT');
const minimumUplink=process.env.PEERWORK_FIXTURE_MIN_UPLINK==='1';
if(!['0','1'].includes(process.env.PEERWORK_FIXTURE_MIN_UPLINK??'0'))throw Error('invalid minimum uplink flag');
let invalidActivityBounds=false;
const handle=async (request,env)=>{
 const requestStarted=performance.now();
 const path=new URL(request.url).pathname;
 if(path==='/__test/config'){
  const options=await request.json();
  if(options.migrate_private_cutover===true){
   if(!privateBaseline||!heldOperation||!cutoverReceipt||residentWorker)throw Error('private cutover requires the held schema 47 receipt');
   offline=true;
   activeControl=await f.migrate();
   // Advance only the synthetic service clock past the signed submission's
   // expiry. The SDK must establish a new verified time for selected reads.
   clockOffset=Math.max(0,cutoverReceipt.expires_at-Date.now()+2_000);
   f.clock.now=Date.now()+clockOffset;
   heldOperation=null;
   offline=false;
   return Response.json({schema:52,expired_wire:f.clock.now>cutoverReceipt.expires_at,
    command_id:cutoverReceipt.command_id,original:cutoverReceipt.result});
  }
  if(options.advertise_action_features!==undefined)advertiseActionFeatures=options.advertise_action_features===true;
  if(options.rollback_control===true){
   const rollbackRoot=process.env.PEERWORK_TEST_ROLLBACK_STRUCTURE_REFERENCE_ROOT??process.env.PEERWORK_TEST_PRE_VALIDATOR_ROOT;
   if(!rollbackRoot)throw Error('explicit previous Control fixture required');
   if(!rollbackControl){
    const {PostgresKernel}=await import(pathToFileURL(join(rollbackRoot,'dist-workspace/src/workspace-postgres-kernel.js')));
    const {createPostgresControlApp}=await import(pathToFileURL(join(rollbackRoot,'dist-workspace/src/workspace-postgres-http.js')));
    const previous=new PostgresKernel(f.store,f.kernel.audience,Buffer.alloc(32,7),()=>f.clock.now);
    rollbackControl=createPostgresControlApp(previous,{source:()=> '127.0.0.1'});
   }
   activeControl=rollbackControl;
  }else if(options.rollback_control===false)activeControl=app;
  if(options.ignore_lease_preference!==undefined)ignoreLeasePreference=options.ignore_lease_preference===true;
  if(options.resource_refusal!==undefined){
   const value=options.resource_refusal;
   if(value!==null&&(!['structure.mailbox.get','structure.mailbox.claim','structure.mailbox.pulse','structure.mailbox.ack','structure.communication.stream.get'].includes(value.action)||!['RESOURCE_EXHAUSTED','CAPACITY_RESERVATION_EXHAUSTED'].includes(value.code)))throw Error('invalid synthetic resource refusal');
   resourceRefusal=value;
  }
  if(options.invalid_activity_bounds!==undefined)invalidActivityBounds=options.invalid_activity_bounds===true;
  if(options.capture_disclosure!==undefined)captureDisclosure=options.capture_disclosure===true;
  if(options.resident_worker===true)await startResidentWorker();
  if(options.resident_worker===false)await stopResidentWorker();
  if(options.pump_events){for(let i=0;i<256;i++){const step=await stepEventDelivery(f.kernel);if(step.job_id===null)break;}}
  if(options.early_eof_count!==undefined){if(!Number.isSafeInteger(options.early_eof_count)||options.early_eof_count<0||options.early_eof_count>16)throw Error('invalid synthetic EOF count');earlyEofCount=options.early_eof_count;}
  if(options.corrupt_frame!==undefined)corruptFrame=options.corrupt_frame;
  if(options.key_delay_workspace!==undefined)keyDelayWorkspace=options.key_delay_workspace;
  if(options.key_delay_ms!==undefined){if(!Number.isSafeInteger(options.key_delay_ms)||options.key_delay_ms<0||options.key_delay_ms>15000)throw Error('invalid synthetic key delay');keyDelayMs=options.key_delay_ms;}
  if(options.offline!==undefined)offline=options.offline;
  if(options.report_quota_blocked!==undefined){
   reportQuotaBlocked=options.report_quota_blocked;
   if(!reportQuotaBlocked){for(const [workspace,limit]of reportQuotaLimits)await f.store.pool.query(`UPDATE "${f.schema}".workspace_capacity SET byte_limit=$2 WHERE workspace_id=$1`,[workspace,limit]);reportQuotaLimits.clear();}
  }
  if(options.fence_mailbox!==undefined)await f.store.pool.query(`UPDATE "${f.schema}".communication_mailboxes SET epoch=epoch+1,lease_until=0,ready=false WHERE mailbox_id=$1`,[options.fence_mailbox]);
  if(options.clock_offset_ms!==undefined){clockOffset=options.clock_offset_ms;f.clock.now=Date.now()+clockOffset;}
  if(options.expire_conversation_body===true){
   f.kernel.conversationBodyExpiryEnabled=true;
   const result=await stepConversationBodyExpiry(f.kernel);
   if(!result.expired)throw Error('synthetic body did not expire');
  }
  if(options.drop_action!==undefined)dropAction=options.drop_action;
  if(options.drop_socket_action!==undefined)dropSocketAction=options.drop_socket_action;
  if(options.hold_dropped_operation!==undefined)holdDroppedOperation=options.hold_dropped_operation===true;
  if(options.release_held_operation===true)heldOperation=null;
  if(options.reject_next_rebind_mailbox!==undefined)rejectNextRebindMailbox=options.reject_next_rebind_mailbox;
  if(options.delay_name!==undefined)delayName=options.delay_name;
  if(options.timeout_action!==undefined)timeoutAction=options.timeout_action;
  if(options.delay_action!==undefined)delayAction=options.delay_action;
  if(options.delay_mailbox!==undefined)delayMailbox=options.delay_mailbox;
  if(options.stream_duration_once_ms!==undefined)streamDurationOnce=options.stream_duration_once_ms;
  if(options.reject_socket!==undefined)rejectSocket=options.reject_socket===true;
  if(options.close_connections)setTimeout(()=>{server.closeAllConnections();for(const socket of sockets?.clients??[])socket.terminate();},10);
  if(options.release){release?.();release=null;delayName=null;timeoutAction=null;for(const fn of timeoutReleases)fn();timeoutReleases.clear();}
  return Response.json({ok:true});
 }
 if(path==='/__test/gate-bundle'&&request.method==='GET'){
  const {collaborationGateWorkbenchBundle}=await import(pathToFileURL(join(root,'dist-workspace/src/workspace-collaboration-gate-bundle.js')));
  return Response.json(collaborationGateWorkbenchBundle());
 }
 if(path==='/__test/handoff-manifest'&&request.method==='GET'){
  const {entityHeadsFixture}=await import(pathToFileURL(join(root,'dist-workspace/tests/fixtures/workspace-entity-heads.js')));
  const {manifest}=entityHeadsFixture(true);
  delete manifest.record_schemas['entity.note'].protection;
  return Response.json(manifest);
 }
 if(path==='/__test/counts')return Response.json({...counts,instance_resolve:instanceResolve,lease_replies:leaseReplies,compact_wire:socketTraffic(),scope_wire:scopeTraffic,pulse_wire:pulseTraffic,encrypted_wire:encryptedTraffic,plain_wire:plainTraffic,command_bodies:commandBodies,...(captureDisclosure?{last_disclosure:lastDisclosure}:{}),unique_commands:commandIds.size,resident_worker_running:residentWorker!==null&&residentWorker.exitCode===null,
  workspaces:Number((await f.store.pool.query(`SELECT count(*) n FROM "${f.schema}".workspaces`)).rows[0].n),
  key_epochs:Number((await f.store.pool.query(`SELECT count(*) n FROM "${f.schema}".structure_content_key_epochs`)).rows[0].n),
  events:Number((await f.store.pool.query(`SELECT count(*) n FROM "${f.schema}".events`)).rows[0].n),
  records:Number((await f.store.pool.query(`SELECT count(*) n FROM "${f.schema}".records`)).rows[0].n)});
 if(path.endsWith('/discovery'))counts.discovery++;
 if(path.endsWith('/context'))counts.context++;
 if(path.endsWith('/journal'))counts.journal_reads++;
 if(path.endsWith('/communication/socket')){
  counts.socket_attempts=(counts.socket_attempts??0)+1;
  if(rejectSocket)return new Response(null,{status:503});
 }
 if(offline)return new Response('synthetic disconnected link',{status:503});
 let command=null,commandJws=null,wasDelayed=false,bodyCounter;
 if(path==='/api/workspace/v1/commands'&&request.method==='POST'){
  const wire=await request.clone().text();counts.command_request_bytes+=Buffer.byteLength(wire);const envelope=JSON.parse(wire);
  commandJws=envelope.jws;
  command=JSON.parse(Buffer.from(envelope.jws.split('.')[1],'base64url').toString('utf8'));
  bodyCounter=commandBodies[command.action_id]??={request_bytes:0,response_bytes:0,requests:0};
  bodyCounter.requests++;
  bodyCounter.request_bytes+=Buffer.byteLength(wire);
  if(command.action_id==='structure.records.read'){
   bodyCounter.accept_bytes=(bodyCounter.accept_bytes??0)+Buffer.byteLength(request.headers.get('Accept')??'');
  }
  if(command.action_id==='structure.mailbox.pulse'&&env?.outgoing){
   const {incoming,outgoing}=env,socket=incoming.socket,baseline=socket.bytesWritten;
   pulseTraffic.request_bytes+=Buffer.byteLength(wire)+Buffer.byteLength(incoming.method+' '+incoming.url+' HTTP/'+incoming.httpVersion+'\r\n\r\n');
   for(let i=0;i<incoming.rawHeaders.length;i+=2)pulseTraffic.request_bytes+=Buffer.byteLength(incoming.rawHeaders[i]+': '+incoming.rawHeaders[i+1]+'\r\n');
   outgoing.once('finish',()=>{pulseTraffic.response_bytes+=socket.bytesWritten-baseline;});
  }
  if(command.action_id==='structure.mailbox.get'&&command.body?.view==='KEY_HEAD'){
   counts.key_head_reads++;
   counts.key_head_bytes+=Buffer.byteLength(wire);
  }
  counts.commands++;commandIds.add(command.command_id);
  if(env?.socketCommand){
   counts.socket_commands++;
   counts.socket_actions[command.action_id]=(counts.socket_actions[command.action_id]??0)+1;
  }
  if(heldOperation?.actor_id===command.actor_id&&(command.command_id===heldOperation.command_id||
     command.action_id==='structure.operation.get'&&command.body.command_id===heldOperation.command_id)){
   counts.held_operation_reads=(counts.held_operation_reads??0)+1;
   return new Response('synthetic temporarily unavailable original operation',{status:503});
  }
  if(command.workspace_id===keyDelayWorkspace&&command.action_id==='structure.mailbox.get'&&keyDelayMs){counts.delayed_keys++;await pause(keyDelayMs);}
  counts.actions[command.action_id]=(counts.actions[command.action_id]??0)+1;
  if(command.action_id==='structure.mailbox.ack'){
   const stage=counts.ack_batches[command.body.stage];if(stage){stage.requests++;stage.items+=command.body.items.length;stage.max=Math.max(stage.max,command.body.items.length);}
  }
  if(command.action_id==='structure.members.read'&&Array.isArray(command.body.actor_ids))counts.members_batches++;
  if(command.action_id==='structure.grant.get'&&Array.isArray(command.body.actor_ids))counts.grant_batches++;
  if(command.action_id==='structure.mailbox.claim')counts.claim_commands.push({command_id:command.command_id,receiver_id:command.body.receiver_id,replace:command.body.replace,expected_epoch:command.body.expected_epoch});
  const refusalKey=command.actor_id+':'+command.command_id;
  if(signedResourceRefusals.has(refusalKey)){
   counts.replayed_signed_resource_refusals=(counts.replayed_signed_resource_refusals??0)+1;
   return Response.json(signedResourceRefusals.get(refusalKey));
  }
  if(resourceRefusal?.action===command.action_id){
   counts.resource_refusals=(counts.resource_refusals??0)+1;
   if(resourceRefusal.signed===true){
    // Use the actual service receipt producer. A rejected command stays
    // rejected after capacity returns, just like a durable terminal outcome.
    if(signedResourceRefusals.size>=128)throw Error('synthetic refusal bound');
    const response=f.kernel.response(command,hash(envelope.jws),{profile:'backend-structure-v1',assurance:'BACKEND_CURRENT_STATE',workspace_id:command.workspace_id,instance_id:command.instance_id,protocol_digest:command.protocol_digest,status:'REJECTED_NO_EFFECT',effect_certainty:'NOT_APPLIED',error:{phase:'EXECUTION',code:resourceRefusal.code,retryable:false,recovery:'NEW_INTENT_REQUIRED'},author_intent:envelope.jws});
    signedResourceRefusals.set(refusalKey,response);
    counts.signed_resource_refusals=(counts.signed_resource_refusals??0)+1;
    return Response.json(response);
   }
   return Response.json({error:{code:resourceRefusal.code}},{status:429});
  }
  if(command.action_id==='structure.mailbox.claim'&&command.body.replace===true&&command.body.mailbox_id===rejectNextRebindMailbox){
   rejectNextRebindMailbox=null;
   await f.store.pool.query(`UPDATE "${f.schema}".communication_mailboxes SET epoch=epoch+1,lease_until=0,ready=false WHERE mailbox_id=$1`,[command.body.mailbox_id]);
  }
  if(timeoutAction===command.action_id)await new Promise(resolve=>{timeoutReleases.add(resolve);});
  if(delayAction===command.action_id&&(!delayMailbox||command.body.mailbox_id===delayMailbox)){delayAction=null;counts.delayed++;wasDelayed=true;await new Promise(resolve=>{release=resolve;});}
  if(reportQuotaBlocked&&command.action_id==='structure.mailbox.report'){
   const workspace=command.workspace_id;
   if(!reportQuotaLimits.has(workspace)){
    const row=(await f.store.pool.query(`SELECT byte_limit FROM "${f.schema}".workspace_capacity WHERE workspace_id=$1`,[workspace])).rows[0];reportQuotaLimits.set(workspace,row.byte_limit);
   }
   await f.store.pool.query(`UPDATE "${f.schema}".workspace_capacity SET byte_limit=used_bytes+1048576 WHERE workspace_id=$1`,[workspace]);
  }
  if(delayName&&command.body?.name===delayName)await new Promise(resolve=>{release=resolve;});
 }
 const pulse=command?.action_id==='structure.mailbox.pulse';
 if(pulse&&request.headers.get('Prefer')==='return=minimal'){
  leaseReplies.preferred++;
  if(ignoreLeasePreference){
   const headers=new Headers(request.headers);headers.delete('Prefer');
   request=new Request(request,{headers});
  }
 }
 if(path.endsWith('/discovery')&&!advertiseActionFeatures){
  const headers=new Headers(request.headers);
  headers.set('Accept-Encoding','identity');
  request=new Request(request,{headers});
 }
 if(captureDisclosure&&command?.action_id==='structure.conversation.messages.read'){
  const headers=new Headers(request.headers);
  headers.set('Accept-Encoding','identity');
  headers.set('Accept','application/json');
  request=new Request(request,{headers});
 }
 const selectedControl=activeControl;
 const dispatch=selectedControl===app?appFetch:selectedControl.fetch.bind(selectedControl);
 const measured=queryObserver?await queryObserver.measure(()=>dispatch(request,env)):null;
 let response=measured?measured.value:await dispatch(request,env);
 const readJson=async()=>{
  const wire=Buffer.from(await response.clone().arrayBuffer());
  return JSON.parse((response.headers.get('Content-Encoding')==='deflate'?inflateSync(wire):wire).toString());
 };
 const replaceSignedResult=result=>{
  const headers=new Headers(response.headers);
  headers.delete('content-length');
  const bytes=Buffer.from(JSON.stringify(f.kernel.response(command,hash(commandJws),result)));
  return new Response(headers.get('Content-Encoding')==='deflate'?deflateSync(bytes,{level:3}):bytes,{headers});
 };
 if(shortGrant&&command?.action_id==='structure.communication.stream.get'&&response.ok){
  const {result}=await readJson();
  if(result.stream){
   const type=COMMUNICATION_STREAM_TYPE+'+jws';
   const claims=JSON.parse(Buffer.from(result.stream.token.split('.')[1],'base64url').toString('utf8'));
   claims.expires_at=f.clock.now+shortGrant;
   result.stream.expires_at=claims.expires_at;
   result.stream.token=signTypedJws(claims,type,f.kernel.receiptKey);
  }
  response=replaceSignedResult(result);
 }
 if(path.endsWith('/discovery')&&response.ok&&!advertiseActionFeatures){
  const discovery=await response.json();
  delete discovery.extensions?.action_features;
  return Response.json(discovery);
 }
 if(invalidActivityBounds&&command?.action_id==='structure.stats.read'&&response.ok){
  const {result}=await readJson();
  result.coverage.observed_submissions=4097;
  return replaceSignedResult(result);
 }
 if(pulse&&response.ok)leaseReplies[response.headers.get('Preference-Applied')==='return=minimal'?'compact':'full']++;
 if(captureDisclosure&&command?.action_id==='structure.conversation.messages.read'&&response.ok){const value=await readJson();lastDisclosure=value.result?.messages?.[0]??lastDisclosure;}
 if(wasDelayed)counts.delayed_completed++;
 if(command){
  const bytes=(await response.clone().arrayBuffer()).byteLength;
  counts.command_response_bytes+=bytes;
  bodyCounter.response_bytes+=bytes;
  if(['structure.records.read','structure.instance.records.read','structure.instance.resolve','structure.instance.get','structure.protocol.resolve','structure.conversation.messages.read'].includes(command.action_id)&&response.ok){
   const {result}=await readJson();
   if(result===null)bodyCounter.hits=(bodyCounter.hits??0)+1;
   if(command.action_id==='structure.conversation.messages.read'){
    const refs=result?.messages?.filter(Number.isInteger).length??0;
    bodyCounter.reused_messages=(bodyCounter.reused_messages??0)+refs;
    (bodyCounter.samples??=[]).push([bytes,Buffer.byteLength(request.headers.get('Accept')??''),refs]);
    if(bodyCounter.samples.length>16)bodyCounter.samples.shift();
   }
  }
  if(response.headers.get('Content-Encoding')==='deflate'){
   bodyCounter.deflated=(bodyCounter.deflated??0)+1;
  }
  if(command.action_id==='structure.mailbox.get'&&command.body?.view==='KEY_HEAD')counts.key_head_bytes+=bytes;
  if(command.action_id==='structure.instance.resolve'){
   if(request.headers.get('Prefer')==='return=minimal')instanceResolve.preferred++;
   const view=instanceResolve[response.headers.get('Preference-Applied')==='return=minimal'?'routing':'full'];
   view.requests++;
   view.response_bytes+=bytes;
  }
 }
 if(timingOutput&&command){
  const elapsed=performance.now()-requestStarted;
  let errorCode=null;
  try{const value=await readJson();const code=value.result?.error?.code??value.error?.code??value.code;if(typeof code==='string'&&/^[A-Z][A-Z0-9_]{0,79}$/.test(code))errorCode=code;}catch{}
  if(timings.length<8192)timings.push({action:command.action_id,http_status:response.status,elapsed_ms:elapsed,error_code:errorCode,...(measured?{database:measured.metrics}:{})});
  else timingsTruncated=true;
 }
 if(path==='/api/workspace/v1/structure/communication/stream'&&response.ok){
  counts.native_streams++;
  if(earlyEofCount){earlyEofCount--;void response.body.cancel().catch(()=>{});return new Response(new ReadableStream({start(controller){controller.enqueue(new TextEncoder().encode('event: delivery\ndata: {'));controller.close();}}),{status:200,headers:response.headers});}
  const duration=streamDurationOnce;streamDurationOnce=0;
  const reader=response.body.getReader();let closed=false,timer,buffer='';const decoder=new TextDecoder(),encoder=new TextEncoder();
  return new Response(new ReadableStream({start(controller){
   const close=()=>{if(closed)return;closed=true;clearTimeout(timer);void reader.cancel().catch(()=>{});try{controller.close();}catch{}};
   if(duration)timer=setTimeout(close,duration);
   void(async()=>{try{for(;;){const r=await reader.read();if(closed)return;if(r.done){close();return;}
    buffer+=decoder.decode(r.value,{stream:true});
    if(buffer.length>3*1024*1024)throw Error('synthetic frame exceeds bound');
    let end;
    while((end=buffer.indexOf('\n\n'))>=0){let block=buffer.slice(0,end+2);buffer=buffer.slice(end+2);
     if(captureDisclosure&&block.startsWith('event: delivery\n')){const frame=JSON.parse(block.split('\ndata: ')[1]);const message=frame.items.find(v=>v.message?.conversation)?.message;if(message)lastDisclosure=message;}
     if(corruptFrame&&block.startsWith('event: delivery\n')){
      const frame=JSON.parse(block.split('\ndata: ')[1]),proof=JSON.parse(Buffer.from(frame.proof.split('.')[1],'base64url').toString('utf8'));
      if(proof.mailbox_id===corruptFrame.mailbox_id&&frame.items.length){
       const mode=corruptFrame.mode;corruptFrame=null;counts.corrupted_frames++;
       if(mode==='ITEM_PROOF'){frame.items[0].message.author_intent='bad.signature.bytes';proof.items_digest=hash(canonicalStructured(frame.items));}
       else if(mode==='TIME')proof.server_time=proof.server_time+120000;
       else if(mode==='UNKNOWN_SCOPE')proof.mailbox_id='X'.repeat(43);
       else if(mode==='CONTROL_PROOF'){
        proof.control_checkpoint++;
        frame.controls=[{sequence:proof.control_checkpoint,kind:'communication.message.withdrawn',target:{},intent_digest:'a'.repeat(64),author_intent:'bad.signature.bytes',source_response:{}}];
        proof.controls_digest=hash(canonicalStructured(frame.controls));
       }
       else if(mode==='DIGEST')proof.items_digest='0'.repeat(64);
       if(mode==='SIGNATURE'){const parts=frame.proof.split('.');const sig=Buffer.from(parts[2],'base64url');sig[0]^=1;parts[2]=sig.toString('base64url');frame.proof=parts.join('.');}
       else frame.proof=signTypedJws(proof,'peerwork.mailbox-frame.v1+jws',f.kernel.receiptKey);
       block='event: delivery\ndata: '+(mode==='MALFORMED'?'{':JSON.stringify(frame))+'\n\n';
      }
     }
     const outgoing=encoder.encode(block);counts.sse_bytes+=outgoing.length;controller.enqueue(outgoing);
    }
   }}catch{close();}})();
  },cancel(){closed=true;clearTimeout(timer);return reader.cancel().catch(()=>{});}}),{status:response.status,headers:response.headers});
 }
 if(env?.socketCommand&&command?.action_id===dropSocketAction&&response.status===200){
  const result=await readJson();
  if(result.result?.workspace_id&&!result.result.error){
   dropSocketAction=null;counts.socket_command_drops++;
   for(const socket of sockets?.clients??[])socket.terminate();
   await pause(20);
   return response;
  }
 }
 if(command?.action_id===dropAction&&response.status===200){
  const result=await readJson();
  if(result.result?.workspace_id&&!result.result.error){
   if(privateBaseline&&command.action_id==='structure.message.send'){
    cutoverReceipt={command_id:command.command_id,expires_at:command.expires_at,result:result.result};
   }
   dropAction=null;counts.dropped++;
   if(holdDroppedOperation)heldOperation={actor_id:command.actor_id,command_id:command.command_id};
   else offline=true;
   return new Response('synthetic lost committed response',{status:503});
  }
 }
 return response;
};
const server=serve({hostname:'127.0.0.1',port:0,...sockets?{websocket:{server:sockets}}:{},fetch:async (request,env)=>{
 if(new URL(request.url).pathname.startsWith('/__test/'))return handle(request,env);
 if(linkRttMs)await(minimumUplink?minimumFixtureDelay(linkRttMs/2):pause(linkRttMs/2));
 return delayFixtureResponse(await handle(request,env),linkRttMs/2);
}});
await once(server,'listening');
const backendPort=server.address().port,controlOrigin=`http://127.0.0.1:${backendPort}`;
const tlsKey=process.env.PEERWORK_TEST_TLS_KEY,tlsCert=process.env.PEERWORK_TEST_TLS_CERT,tlsRoot=process.env.PEERWORK_TEST_TLS_ROOT;
let origin=controlOrigin,tlsServer,wire;
const pipe=(left,right)=>{
 const close=()=>{left.destroy();right.destroy();};
 for(const socket of [left,right]){socket.on('error',close);socket.on('close',close);}
 left.pipe(right);right.pipe(left);
};
const wireSockets=new Set();
if(tlsKey&&tlsCert&&tlsRoot){
 tlsServer=createTlsServer({key:readFileSync(tlsKey),cert:readFileSync(tlsCert),minVersion:'TLSv1.3'},socket=>{
  const backend=connect(backendPort,'127.0.0.1');
  socket.on('data',chunk=>{plainTraffic.request_bytes+=chunk.length;});
  backend.on('data',chunk=>{plainTraffic.response_bytes+=chunk.length;});
  pipe(socket,backend);
 });
 tlsServer.listen(0,'127.0.0.1');await once(tlsServer,'listening');
 wire=createServer(client=>{
  encryptedTraffic.connections++;
  const tls=connect(tlsServer.address().port,'127.0.0.1');
  wireSockets.add(client);client.once('close',()=>wireSockets.delete(client));
  client.on('data',chunk=>{encryptedTraffic.request_bytes+=chunk.length;});
  tls.on('data',chunk=>{encryptedTraffic.response_bytes+=chunk.length;});
  pipe(client,tls);
 });
 wire.listen(0,'127.0.0.1');await once(wire,'listening');
 origin=`https://127.0.0.1:${wire.address().port}`;
}
process.stdout.write(JSON.stringify({origin,control_origin:controlOrigin,tls_root:tlsRoot,simulated_link_rtt_ms:linkRttMs,simulated_minimum_uplink_ms:minimumUplink?linkRttMs/2:0})+'\n');
process.once('SIGTERM',async()=>{
 clearInterval(ticker);release?.();for(const fn of timeoutReleases)fn();timeoutReleases.clear();server.closeAllConnections();
 for(const socket of wireSockets)socket.destroy();
 wire?.close();tlsServer?.close();
 if(sockets){for(const socket of sockets.clients)socket.terminate();sockets.close();}
 await stopResidentWorker();
 await new Promise(resolve=>server.close(resolve));await f.close();
 if(timingOutput)writeFileSync(timingOutput,JSON.stringify({format:'peerwork.synthetic-http-timings.v1',timing_basis:'service process monotonic request entry to response headers; excludes SSE body consumption',timings,truncated:timingsTruncated}),{mode:0o600,flag:'wx'});
 process.exit(0);
});
