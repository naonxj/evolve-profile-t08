import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID,randomBytes,createHash,sign} from 'node:crypto';
import {handleRegistration} from '../server/registration.mjs';
const sha=v=>createHash('sha256').update(v).digest();
function response(){return {headers:{},setHeader(k,v){this.headers[k]=v;},status(n){this.statusCode=n;return this;},json(v){this.body=v;return this;}};}
test('real ES256 signature, new challenges, bad signature, replay rejection, session ownership, logout replay',async(t)=>{
  const old={APP_ORIGIN:process.env.APP_ORIGIN,SUPABASE_URL:process.env.SUPABASE_URL,SUPABASE_SERVER_KEY:process.env.SUPABASE_SERVER_KEY};
  const origin='https://example.test';Object.assign(process.env,{APP_ORIGIN:origin,SUPABASE_URL:'https://db.example.test',SUPABASE_SERVER_KEY:'test-only'});
  const originalFetch=globalThis.fetch;
  t.after(()=>{globalThis.fetch=originalFetch;for(const [k,v] of Object.entries(old)){if(v===undefined)delete process.env[k];else process.env[k]=v;}});
  const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const jwk=publicKey.export({format:'jwk'});
  const cose=Buffer.concat([Buffer.from('a5010203262001215820','hex'),Buffer.from(jwk.x,'base64url'),Buffer.from('225820','hex'),Buffer.from(jwk.y,'base64url')]);
  const user={id:randomUUID(),username:'demo-a'}, other={id:randomUUID(),username:'demo-b'};
  const key={id:randomBytes(32).toString('base64url'),user_id:user.id,public_key:cose.toString('base64url'),counter:0,transports:['internal']};
  const challenges=new Map(), sessions=new Map();
  const records=[{id:randomUUID(),user_id:user.id,title:'A ONLY',content:'fictional'},{id:randomUUID(),user_id:other.id,title:'B ONLY',content:'fictional'}];
  globalThis.fetch=async(url,options)=>{
    const u=new URL(url), table=u.pathname.split('/').at(-1);
    const get=k=>u.searchParams.get(k)?.replace(/^eq\./,'');
    const b=options.body?JSON.parse(options.body):null;
    if(table==='users')return Response.json([user,other].filter(x=>get('username')?x.username===get('username'):x.id===get('id')));
    if(table==='passkeys')return Response.json([key].filter(k=>k.user_id===get('user_id')&&(!get('id')||k.id===get('id'))));
    if(table==='challenges'&&options.method==='POST'){
      const row={...b,id:randomUUID(),used_at:null,expires_at:new Date(Date.now()+300000).toISOString()};challenges.set(row.id,row);return Response.json([row]);
    }
    if(table==='challenges'&&options.method==='PATCH'){
      const row=challenges.get(get('id'));
      if(!row||row.used_at||row.binding_hash!==get('binding_hash')||row.kind!==get('kind'))return Response.json([]);
      row.used_at=b.used_at;return Response.json([row]);
    }
    if(table==='t08_finish_login'){
      assert.equal(b.p_user_id,user.id);assert.equal(b.p_expected_counter,key.counter);assert.equal(challenges.get(b.p_challenge_id).kind,'login');
      key.counter=b.p_new_counter;
      const row={token_hash:b.p_token_hash,user_id:user.id,expires_at:new Date(Date.now()+7200000).toISOString(),revoked_at:null};sessions.set(row.token_hash,row);return Response.json(row);
    }
    if(table==='sessions'){
      const row=sessions.get(get('token_hash'));
      if(!row||row.revoked_at)return Response.json([]);
      if(options.method==='PATCH')row.revoked_at=b.revoked_at;
      return Response.json([row]);
    }
    if(table==='private_records')return Response.json(records.filter(x=>x.user_id===get('user_id')));
    throw Error('unexpected db call: '+table);
  };
  async function post(body,cookie=''){const r=response();await handleRegistration({method:'POST',headers:{origin,cookie},body},r);return r;}
  function assertion(options,invalid=false){
    const client=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:options.challenge,origin,crossOrigin:false}));
    const auth=Buffer.concat([sha('example.test'),Buffer.from([5]),Buffer.alloc(4)]);
    const signature=sign('sha256',Buffer.concat([auth,sha(client)]),privateKey);
    if(invalid)signature[signature.length-1]^=1;
    return {id:key.id,rawId:key.id,type:'public-key',response:{clientDataJSON:client.toString('base64url'),authenticatorData:auth.toString('base64url'),signature:signature.toString('base64url'),userHandle:Buffer.from(user.id).toString('base64url')},clientExtensionResults:{}};
  }
  const cookie=r=>r.headers['Set-Cookie'].split(';')[0];
  assert.equal((await post({action:'private-records'})).statusCode,401);
  const a=await post({action:'login-options',username:'demo-a'}),b=await post({action:'login-options',username:'demo-a'});
  assert.equal(a.statusCode,200);assert.equal(b.statusCode,200);assert.notEqual(a.body.options.challenge,b.body.options.challenge);
  const bad={action:'login-verify',challengeId:a.body.challengeId,response:assertion(a.body.options,true)};
  assert.equal((await post(bad,cookie(a))).body.code,'SIGNATURE_INVALID');assert.equal(sessions.size,0);
  assert.equal((await post(bad,cookie(a))).body.code,'CHALLENGE_REJECTED');
  const good={action:'login-verify',challengeId:b.body.challengeId,response:assertion(b.body.options)};
  const success=await post(good,cookie(b));
  assert.equal(success.statusCode,200,JSON.stringify(success.body));assert.equal(success.body.verified,true);assert.equal(sessions.size,1);
  const token=success.headers['Set-Cookie'][1].split(';')[0];
  assert.match(success.headers['Set-Cookie'][1],/HttpOnly; SameSite=Strict; Max-Age=7200; Secure/);
  assert.equal((await post(good,cookie(b))).body.code,'CHALLENGE_REJECTED');
  const mine=await post({action:'private-records',userId:other.id},token);
  assert.equal(mine.statusCode,200);assert.deepEqual(mine.body.records.map(x=>x.title),['A ONLY']);
  assert.equal((await post({action:'logout'},token)).statusCode,200);
  assert.equal((await post({action:'private-records'},token)).body.code,'SESSION_INVALID');
});
