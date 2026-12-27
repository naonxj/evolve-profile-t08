import test from 'node:test';
import assert from 'node:assert/strict';
import {handleRegistration,cookieValue} from '../server/registration.mjs';
function response(){ return {headers:{},setHeader(k,v){this.headers[k]=v;},status(n){this.statusCode=n;return this;},json(v){this.body=v;return this;}}; }
test('GET is rejected and cache is disabled',async()=>{const res=response();await handleRegistration({method:'GET',headers:{}},res);assert.equal(res.statusCode,405);assert.match(res.headers['Cache-Control'],/no-store/);});
test('unconfigured server fails closed',async()=>{const res=response();await handleRegistration({method:'POST',headers:{},body:{}},res);assert.equal(res.statusCode,503);});
test('cookie parser matches exact name',()=>assert.equal(cookieValue({cookie:'other=1; __Host-t08_reg=abc'},'__Host-t08_reg'),'abc'));

test('registration persists unique server challenges; cancellation, origin and replay checks',async(t)=>{
  const previous={APP_ORIGIN:process.env.APP_ORIGIN,SUPABASE_URL:process.env.SUPABASE_URL,SUPABASE_SERVER_KEY:process.env.SUPABASE_SERVER_KEY};
  Object.assign(process.env,{APP_ORIGIN:'https://example.test',SUPABASE_URL:'https://db.example.test',SUPABASE_SERVER_KEY:'test-only'});
  const rows=new Map();
  let writes=0;
  const originalFetch=globalThis.fetch;
  t.after(()=>{globalThis.fetch=originalFetch;for(const [k,v] of Object.entries(previous)){if(v===undefined)delete process.env[k];else process.env[k]=v;}});
  globalThis.fetch=async(url,options)=>{
    const u=new URL(url), table=u.pathname.split('/').at(-1);
    if(table==='users')return Response.json([]);
    if(table==='challenges' && options.method==='POST'){
      const id=crypto.randomUUID(), record={...JSON.parse(options.body),id,used_at:null,expires_at:new Date(Date.now()+300000).toISOString()};
      rows.set(id,record);return Response.json([record]);
    }
    if(table==='challenges'){
      const id=u.searchParams.get('id').slice(3), record=rows.get(id);
      if(!record || record.used_at || u.searchParams.get('binding_hash')!=='eq.'+record.binding_hash || u.searchParams.get('kind')!=='eq.'+record.kind)return Response.json([]);
      if(options.method==='DELETE'){rows.delete(id);return Response.json([record]);}
      if(options.method==='PATCH'){record.used_at=JSON.parse(options.body).used_at;return Response.json([record]);}
    }
    writes++;throw new Error('Unexpected database write');
  };
  async function post(body,cookie='',origin='https://example.test'){
    const res=response();await handleRegistration({method:'POST',headers:{origin,cookie},body},res);return res;
  }
  assert.equal((await post({action:'register-options',username:'demo-a'},'','https://bad.example')).statusCode,403);
  const a=await post({action:'register-options',username:'demo-a'});
  const b=await post({action:'register-options',username:'demo-a'});
  assert.equal(a.statusCode,200);assert.equal(b.statusCode,200);
  assert.notEqual(a.body.options.challenge,b.body.options.challenge);
  assert.equal(rows.size,2);
  const cookieA=a.headers['Set-Cookie'].split(';')[0],cookieB=b.headers['Set-Cookie'].split(';')[0];
  assert.equal((await post({action:'register-cancel',challengeId:a.body.challengeId},cookieA)).statusCode,200);
  assert.equal(rows.size,1);
  const malformed={action:'register-verify',challengeId:b.body.challengeId,name:'test',response:{id:'bad'}};
  assert.equal((await post(malformed,cookieA)).body.code,'CHALLENGE_REJECTED');
  assert.equal((await post(malformed,cookieB)).body.code,'VERIFICATION_FAILED');
  assert.equal((await post(malformed,cookieB)).body.code,'CHALLENGE_REJECTED');
  assert.equal(writes,0);
});
