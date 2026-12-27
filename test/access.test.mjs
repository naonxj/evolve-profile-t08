import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,randomBytes,createHash} from 'node:crypto';
import {handleRegistration,handleDirectRecord} from '../server/registration.mjs';
test('direct record URLs require sessions, enforce both owner directions and ignore injected account names',async t=>{
 const origin='https://example.test',oldFetch=globalThis.fetch;
 const old={APP_ORIGIN:process.env.APP_ORIGIN,SUPABASE_URL:process.env.SUPABASE_URL,SUPABASE_SERVER_KEY:process.env.SUPABASE_SERVER_KEY};
 Object.assign(process.env,{APP_ORIGIN:origin,SUPABASE_URL:'https://db.example.test',SUPABASE_SERVER_KEY:'test-only'});
 t.after(()=>{globalThis.fetch=oldFetch;for(const [k,v] of Object.entries(old))if(v===undefined)delete process.env[k];else process.env[k]=v;});
 const a={id:randomUUID(),username:'demo-a'},b={id:randomUUID(),username:'demo-b'};
 const records=[{id:randomUUID(),user_id:a.id,title:'A ONLY',content:'fictional'},{id:randomUUID(),user_id:b.id,title:'B ONLY',content:'fictional'}];
 const token=()=>randomBytes(32).toString('base64url'),hash=s=>createHash('sha256').update(s).digest('hex'),ta=token(),tb=token();
 const sessions=new Map([[hash(ta),a.id],[hash(tb),b.id]]);
 globalThis.fetch=async(url,opt)=>{
   assert.equal(opt.method,'GET');
   const u=new URL(url),table=u.pathname.split('/').at(-1),get=k=>u.searchParams.get(k)?.replace(/^eq\./,'');
   if(table==='sessions'){const id=sessions.get(get('token_hash'));return Response.json(id?[{user_id:id,expires_at:new Date(Date.now()+60000).toISOString()}]:[]);}
   if(table==='users')return Response.json([a,b].filter(x=>x.id===get('id')));
   if(table==='private_records')return Response.json(records.filter(r=>r.user_id===get('user_id')&&(!get('id')||r.id===get('id'))));
   throw Error('unexpected table '+table);
 };
 const response=()=>({headers:{},setHeader(k,v){this.headers[k]=v;},status(n){this.statusCode=n;return this;},json(v){this.body=v;return this;}});
 const direct=async(id,who='',extra='')=>{const res=response();await handleDirectRecord({method:'GET',url:'/api/record?id='+id+extra,headers:{cookie:who?'__Host-t08_session='+who:''}},res);return res;};
 const list=async(who,foreign)=>{const res=response();await handleRegistration({method:'POST',url:'/api/auth?username='+foreign.username,headers:{origin,cookie:'__Host-t08_session='+who},body:{action:'private-records',username:foreign.username,userId:foreign.id}},res);return res;};
 assert.equal((await direct(records[0].id)).statusCode,401);
 for(const [own,foreign,who,owner,other] of [[records[0],records[1],ta,a,b],[records[1],records[0],tb,b,a]]){
   const ok=await direct(own.id,who);assert.equal(ok.statusCode,200);assert.equal(ok.body.record.id,own.id);
   const denied=await direct(foreign.id,who,'&username='+other.username);assert.equal(denied.statusCode,404);assert.equal(denied.body.code,'RECORD_NOT_FOUND');
   assert.deepEqual(denied.body,(await direct(randomUUID(),who)).body);
   const spoof=await list(who,other);assert.equal(spoof.statusCode,200);assert.equal(spoof.body.username,owner.username);assert.deepEqual(spoof.body.records.map(r=>r.id),[own.id]);
 }
 assert.equal(records.length,2);
});
