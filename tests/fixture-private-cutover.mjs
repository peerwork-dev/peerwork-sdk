// The SDK uses one origin and receipt identity across the schema transition.
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

export async function privateCutoverFixture(baseline, candidate) {
 const load=(root,name)=>import(pathToFileURL(join(root,'dist-workspace/src',name)));
 const {PostgresStore:OldStore}=await load(baseline,'workspace-postgres-store.js');
 const {PostgresKernel:OldKernel}=await load(baseline,'workspace-postgres-kernel.js');
 const {createPostgresControlApp:oldControl}=await load(baseline,'workspace-postgres-http.js');
 const connectionString=process.env.PEERWORK_POSTGRES_TEST_URL;
 const schema='test_'+randomBytes(12).toString('hex');
 const options={connectionString,schema,max:8};
 const audience='structure-test',seed=Buffer.alloc(32,7),clock={now:Date.now()};
 const store=new OldStore(options),kernel=new OldKernel(store,audience,seed,()=>clock.now);
 const version=async selected=>Number((await selected.pool.query(`SELECT version FROM "${schema}".store_meta WHERE id=1`)).rows[0].version);
 try{
  await kernel.initialize();
  assert.equal(await version(store),47);
 }catch(error){
  await store.close();
  throw error;
 }
 return {
  schema,clock,store,kernel,control:oldControl,
  async migrate(){
   assert.equal(await version(this.store),47);
   const pin=this.kernel.discovery().receipt_public_key;
   await this.store.close();
   const {PostgresStore}=await load(candidate,'workspace-postgres-store.js');
   const {PostgresKernel}=await load(candidate,'workspace-postgres-kernel.js');
   const {createPostgresControlApp}=await load(candidate,'workspace-postgres-http.js');
   this.store=new PostgresStore(options);
   const migrated=await this.store.migrate(audience,pin);
   assert.deepEqual([migrated.previous_version,migrated.version,migrated.already_applied],[47,52,false]);
   this.kernel=new PostgresKernel(this.store,audience,seed,()=>clock.now);
   await this.kernel.initialize();
   assert.equal(this.kernel.discovery().receipt_public_key,pin);
   return createPostgresControlApp(this.kernel,{source:()=> '127.0.0.1'});
  },
  async close(){
   try{
    await this.store.pool.query(`DROP SCHEMA IF EXISTS "${schema}_archive" CASCADE; DROP SCHEMA "${schema}" CASCADE`);
   }finally{
    await this.store.close();
   }
  },
 };
}
