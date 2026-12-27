import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {handleRegistration} from '../server/registration.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
test('passkey management uses session identity, unique bound challenges, protects last credential and rejects removed credential',async t=>{
 const origin='https://example.test', oldFetch=globalThis.fetch;
 const old={APP_ORIGIN:process.env.APP_ORIGIN,SUPABASE_URL:process.env.SUPABASE_URL,SUPABASE_SERVER_KEY:process.env.SUPABASE_SERVER_KEY};
 Object.assign(process.env,{APP_ORIGIN:origin,SUPABASE_URL:'https://db.example.test',SUPABASE_SERVER_KEY:'test-only'});
 t.after(()=>{globalThis.fetch=oldFetch;for(const [k,v] of Object.entries(old))if(v===undefined)delete process.env[k];else process.env[k]=v;});
 const user={id:randomUUID(),username:'demo-a'},other={id:randomUUID(),username:'demo-b'};
 const key=(u,name)=>({id:randomBytes(32).toString('base64url'),user_id:u.id,name,transports:[],created_at:new Date().toISOString()});
 const a=key(user,'A'),b=key(user,'B'),c=key(other,'C');let keys=[a,b,c];
 const token=randomBytes(32).toString('base64url'),token2=randomBytes(32).toString('base64url');
 const sessions=new Map([[hash(token),user.id],[hash(token2),user.id]]);
 const challenges=new Map();
 globalThis.fetch=async(url,opt)=>{
   const u=new URL(url),table=u.pathname.split('/').at(-1),get=k=>u.searchParams.get(k)?.replace(/^eq\./,''),body=opt.body?JSON.parse(opt.body):null;
   if(table==='sessions'){const id=sessions.get(get('token_hash'));return Response.json(id?[{user_id:id,expires_at:new Date(Date.now()+60000).toISOString()}]:[]);}
   if(table==='users')return Response.json([user,other].filter(x=>get('username')?x.username===get('username'):x.id===get('id')));
   if(table==='passkeys')return Response.json(keys.filter(x=>x.user_id===get('user_id')&&(!get('id')||x.id===get('id'))));
   if(table==='challenges'&&opt.method==='POST'){const row={...body,id:randomUUID(),expires_at:new Date(Date.now()+300000).toISOString()};challenges.set(row.id,row);return Response.json([row]);}
   if(table==='challenges'&&['PATCH','DELETE'].includes(opt.method)){const row=challenges.get(get('id'));if(!row||row.used_at||row.kind!==get('kind')||row.binding_hash!==get('binding_hash')||(get('user_id')&&row.user_id!==get('user_id')))return Response.json([]);if(opt.method==='DELETE'){challenges.delete(row.id);return Response.json([row]);}row.used_at=body.used_at;return Response.json([row]);}
   if(table==='t08_delete_passkey'){
     assert.equal(body.p_user_id,user.id);
     if(!keys.some(k=>k.id===body.p_credential_id&&k.user_id===user.id))return Response.json('CREDENTIAL_REJECTED');
     if(keys.filter(k=>k.user_id===user.id).length<=1)return Response.json('LAST_PASSKEY');
     keys=keys.filter(k=>k.id!==body.p_credential_id);sessions.clear();return Response.json('DELETED');
   }
   throw Error('unexpected db call '+table);
 };
 const post=async(body,cookie='')=>{const r={headers:{},setHeader(k,v){this.headers[k]=v;},status(n){this.statusCode=n;return this;},json(v){this.body=v;return this;}};await handleRegistration({method:'POST',headers:{origin,cookie},body},r);return r;};
 const session='__Host-t08_session='+token,session2='__Host-t08_session='+token2;
 assert.equal((await post({action:'passkey-list'})).statusCode,401);
 assert.deepEqual((await post({action:'passkey-list',userId:other.id},session)).body.passkeys.map(k=>k.id),[a.id,b.id]);
 const options=await post({action:'add-passkey-options',userId:other.id},session);
 const second=await post({action:'add-passkey-options'},session);
 assert.equal(options.statusCode,200);
 assert.notEqual(options.body.options.challenge,second.body.options.challenge);
 assert.deepEqual(options.body.options.excludeCredentials.map(x=>x.id),[a.id,b.id]);
 assert.equal(options.body.options.user.id,Buffer.from(user.id).toString('base64url'));
 const flow=options.headers['Set-Cookie'].split(';')[0];
 assert.equal((await post({action:'add-passkey-verify',challengeId:options.body.challengeId,name:'X',response:{}},session2+'; '+flow)).body.code,'CHALLENGE_REJECTED');
 assert.equal((await post({action:'add-passkey-cancel',challengeId:options.body.challengeId},session+'; '+flow)).statusCode,200);
 assert.equal(challenges.has(options.body.challengeId),false);
 assert.equal((await post({action:'passkey-delete',id:c.id},session)).statusCode,404);
 assert.equal((await post({action:'passkey-delete',id:b.id},session)).statusCode,200);
 assert.equal((await post({action:'passkey-list'},session)).statusCode,401);
 sessions.set(hash(token),user.id);
 assert.equal((await post({action:'passkey-delete',id:a.id},session)).body.code,'LAST_PASSKEY');
 const login=await post({action:'login-options',username:user.username});
 assert.deepEqual(login.body.options.allowCredentials.map(x=>x.id),[a.id]);
 assert.equal((await post({action:'login-verify',challengeId:login.body.challengeId,response:{id:b.id}},login.headers['Set-Cookie'].split(';')[0])).body.code,'CREDENTIAL_REJECTED');
});
