import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const usernamePattern = /^demo-[a-z0-9]{1,20}$/;
const digest = value => createHash('sha256').update(value).digest('hex');
class HttpError extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}
const fail = (status, code, message) => { throw new HttpError(status, code, message); };

function config() {
  const { APP_ORIGIN, SUPABASE_URL, SUPABASE_SERVER_KEY } = process.env;
  if (!APP_ORIGIN || !SUPABASE_URL || !SUPABASE_SERVER_KEY) {
    fail(503, 'SERVER_NOT_CONFIGURED', '인증 서버 연결이 준비되지 않았습니다.');
  }
  const origin = new URL(APP_ORIGIN);
  if (origin.origin !== APP_ORIGIN || (origin.protocol !== 'https:' && !(origin.protocol === 'http:' && origin.hostname === 'localhost'))) {
    fail(503, 'INVALID_ORIGIN_CONFIG', '서버 주소 설정을 확인해 주세요.');
  }
  return { origin: origin.origin, rpID: origin.hostname, url: SUPABASE_URL.replace(/\/$/, ''),
    key: SUPABASE_SERVER_KEY, secure: origin.protocol === 'https:',
    cookieName: origin.protocol === 'https:' ? '__Host-t08_reg' : 't08_reg' };
}

export function cookieValue(headers, name) {
  const part = (headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(name + '='));
  return part ? part.slice(name.length + 1) : '';
}
const cookieHeader = (cfg, value, maxAge) => cfg.cookieName + '=' + value + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' + maxAge + (cfg.secure ? '; Secure' : '');
function bodyOf(req) {
  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch { fail(400,'BAD_JSON','잘못된 요청입니다.'); }
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) fail(400,'BAD_BODY','잘못된 요청입니다.');
  return body;
}
function dbPath(table, filters = {}) { const params = new URLSearchParams(filters); return table + (params.size ? '?' + params : ''); }
async function database(cfg, path, method = 'GET', body) {
  const headers = { apikey: cfg.key, 'Content-Type': 'application/json', Prefer: 'return=representation' };
  // Legacy service_role JWTs need Authorization; new secret keys authenticate via apikey.
  if (cfg.key.startsWith('eyJ')) headers.Authorization = 'Bearer ' + cfg.key;
  const r = await fetch(cfg.url + '/rest/v1/' + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store' });
  const data = await r.json().catch(() => null);
  if (!r.ok) {
    if (data?.code === '23505') fail(409,'ALREADY_EXISTS','이미 등록된 계정 또는 패스키입니다.');
    fail(503,'DATABASE_ERROR','인증 데이터베이스 요청을 처리하지 못했습니다.');
  }
  return data;
}
function validatedChallenge(body) {
  if (typeof body.challengeId !== 'string' || !UUID.test(body.challengeId)) fail(400,'BAD_CHALLENGE','등록 요청을 다시 시작해 주세요.');
  return body.challengeId;
}

function sessionCookie(cfg, token, maxAge) {
  const name = cfg.secure ? '__Host-t08_session' : 't08_session';
  return cookieHeader({...cfg,cookieName:name},token,maxAge);
}
function sessionToken(req,cfg) {
  return cookieValue(req.headers,cfg.secure?'__Host-t08_session':'t08_session');
}
async function requireSession(req,cfg) {
  const token=sessionToken(req,cfg);
  if (!/^[\w-]{43}$/.test(token)) fail(401,'SESSION_REQUIRED','패스키 로그인이 필요합니다.');
  const [session]=await database(cfg,dbPath('sessions',{
    token_hash:'eq.'+digest(token),revoked_at:'is.null',expires_at:'gt.'+new Date().toISOString(),select:'user_id,expires_at'
  }));
  if(!session) fail(401,'SESSION_INVALID','로그인이 만료되었거나 로그아웃되었습니다.');
  const [user]=await database(cfg,dbPath('users',{id:'eq.'+session.user_id,select:'id,username'}));
  if(!user) fail(401,'SESSION_INVALID','계정이 존재하지 않습니다.');
  return {user,expiresAt:session.expires_at,tokenHash:digest(token)};
}
// Direct record URLs always resolve ownership from the authenticated session.
export async function handleDirectRecord(req,res) {
  res.setHeader('Cache-Control','no-store, private');
  res.setHeader('X-Content-Type-Options','nosniff');
  try {
    if(req.method!=='GET'){res.setHeader('Allow','GET');return res.status(405).json({ok:false,code:'METHOD_NOT_ALLOWED'});}
    const cfg=config();
    const session=await requireSession(req,cfg);
    const id=new URL(req.url,cfg.origin).searchParams.get('id');
    if(!id||!UUID.test(id))fail(400,'BAD_RECORD_ID','자료 ID를 확인하세요.');
    // A nonexistent ID and another account's ID return exactly the same denial.
    const [record]=await database(cfg,dbPath('private_records',{id:'eq.'+id,user_id:'eq.'+session.user.id,select:'id,title,content,created_at',limit:'1'}));
    if(!record)fail(404,'RECORD_NOT_FOUND','접근할 수 없는 자료입니다.');
    return res.status(200).json({ok:true,username:session.user.username,record});
  }catch(error){
    if(error instanceof HttpError)return res.status(error.status).json({ok:false,code:error.code,message:error.message});
    return res.status(500).json({ok:false,code:'INTERNAL_ERROR',message:'서버 요청 처리에 실패했습니다.'});
  }
}
async function handleLogin(req,res,cfg,body) {
  const action=body.action;
  const flowCfg={...cfg,cookieName:cfg.secure?'__Host-t08_login':'t08_login'};
  if(action==='session-status'||action==='private-records'||action==='logout') {
    const session=await requireSession(req,cfg);
    if(action==='session-status') return res.status(200).json({ok:true,username:session.user.username,expiresAt:session.expiresAt});
    if(action==='private-records') {
      const records=await database(cfg,dbPath('private_records',{user_id:'eq.'+session.user.id,select:'id,title,content,created_at',order:'created_at.asc'}));
      return res.status(200).json({ok:true,username:session.user.username,records});
    }
    const rows=await database(cfg,dbPath('sessions',{token_hash:'eq.'+session.tokenHash,revoked_at:'is.null'}),'PATCH',{revoked_at:new Date().toISOString()});
    res.setHeader('Set-Cookie',sessionCookie(cfg,'',0));
    if(rows.length!==1) fail(401,'SESSION_INVALID','이미 로그아웃되었습니다.');
    return res.status(200).json({ok:true,loggedOut:true,message:'세션이 서버에서 무효화되었습니다.'});
  }
  if(action==='login-options') {
    const username=String(body.username||'').trim().toLowerCase();
    if(!usernamePattern.test(username)) fail(400,'BAD_USERNAME','가상 계정 이름을 입력해 주세요.');
    const [user]=await database(cfg,dbPath('users',{username:'eq.'+username,select:'id,username',limit:'1'}));
    if(!user) fail(401,'LOGIN_UNAVAILABLE','로그인할 수 있는 패스키가 없습니다.');
    const passkeys=await database(cfg,dbPath('passkeys',{user_id:'eq.'+user.id,select:'id,transports'}));
    if(!passkeys.length) fail(401,'LOGIN_UNAVAILABLE','로그인할 수 있는 패스키가 없습니다.');
    const options=await generateAuthenticationOptions({rpID:cfg.rpID,userVerification:'required',timeout:120000,
      allowCredentials:passkeys.map(p=>({id:p.id,transports:p.transports||[]}))});
    const binding=randomBytes(32).toString('base64url');
    const [record]=await database(cfg,'challenges','POST',{kind:'login',challenge:options.challenge,user_id:user.id,username:user.username,binding_hash:digest(binding)});
    res.setHeader('Set-Cookie',cookieHeader(flowCfg,binding,300));
    return res.status(200).json({ok:true,challengeId:record.id,options,expiresAt:record.expires_at});
  }
  const challengeId=validatedChallenge(body);
  const binding=cookieValue(req.headers,flowCfg.cookieName);
  if(!/^[\w-]{43}$/.test(binding)) fail(400,'CHALLENGE_REJECTED','로그인 챌린지가 만료되었거나 이미 사용되었습니다.');
  const filters={id:'eq.'+challengeId,kind:'eq.login',binding_hash:'eq.'+digest(binding),used_at:'is.null'};
  if(action==='login-cancel') {
    await database(cfg,dbPath('challenges',filters),'DELETE');
    res.setHeader('Set-Cookie',cookieHeader(flowCfg,'',0));
    return res.status(200).json({ok:true,cancelled:true});
  }
  if(!body.response || typeof body.response!=='object') fail(400,'BAD_AUTHENTICATION','로그인 응답을 확인해 주세요.');
  const rows=await database(cfg,dbPath('challenges',{...filters,expires_at:'gt.'+new Date().toISOString()}),'PATCH',{used_at:new Date().toISOString()});
  res.setHeader('Set-Cookie',cookieHeader(flowCfg,'',0));
  if(rows.length!==1) fail(400,'CHALLENGE_REJECTED','로그인 챌린지가 만료되었거나 이미 사용되었습니다.');
  const record=rows[0];
  const id=body.response.id;
  if(typeof id!=='string'||!/^[\w-]{1,4096}$/.test(id)) fail(401,'CREDENTIAL_REJECTED','등록되지 않은 패스키입니다.');
  const [key]=await database(cfg,dbPath('passkeys',{id:'eq.'+id,user_id:'eq.'+record.user_id,select:'id,user_id,public_key,counter,transports'}));
  if(!key) fail(401,'CREDENTIAL_REJECTED','이 계정에 등록되지 않은 패스키입니다.');
  const userHandle=body.response.response?.userHandle;
  if(userHandle!=null && userHandle!==Buffer.from(record.user_id,'utf8').toString('base64url')) fail(401,'CREDENTIAL_REJECTED','이 계정에 등록되지 않은 패스키입니다.');
  let verification;
  try {
    verification=await verifyAuthenticationResponse({
      response:body.response,expectedChallenge:record.challenge,expectedOrigin:cfg.origin,
      expectedRPID:cfg.rpID,requireUserVerification:true,
      credential:{id:key.id,publicKey:Buffer.from(key.public_key,'base64url'),counter:Number(key.counter),transports:key.transports||[]}
    });
  } catch { fail(401,'SIGNATURE_INVALID','패스키 서명 검증에 실패했습니다.'); }
  if(!verification.verified) fail(401,'SIGNATURE_INVALID','패스키 서명 검증에 실패했습니다.');
  const token=randomBytes(32).toString('base64url');
  const previous=sessionToken(req,cfg);
  const saved=await database(cfg,'rpc/t08_finish_login','POST',{
    p_challenge_id:record.id,p_user_id:record.user_id,p_credential_id:key.id,
    p_expected_counter:Number(key.counter),p_new_counter:verification.authenticationInfo.newCounter,
    p_token_hash:digest(token),p_previous_token_hash:/^[\w-]{43}$/.test(previous)?digest(previous):null,
    p_backed_up:verification.authenticationInfo.credentialBackedUp
  });
  const session=Array.isArray(saved)?saved[0]:saved;
  if(!session?.expires_at) fail(503,'DATABASE_ERROR','세션 저장 결과를 확인하지 못했습니다.');
  res.setHeader('Set-Cookie',[cookieHeader(flowCfg,'',0),sessionCookie(cfg,token,7200)]);
  return res.status(200).json({ok:true,verified:true,username:record.username,expiresAt:session.expires_at});
}

async function managePasskeys(req,res,cfg,body) {
  const session=await requireSession(req,cfg);
  const {user,tokenHash}=session;
  const action=body.action;
  const flow={...cfg,cookieName:cfg.secure?'__Host-t08_add':'t08_add'};
  const list=()=>database(cfg,dbPath('passkeys',{user_id:'eq.'+user.id,select:'id,name,created_at,transports,device_type,backed_up',order:'created_at.asc'}));
  if(action==='passkey-list') return res.status(200).json({ok:true,username:user.username,passkeys:await list()});
  if(action==='passkey-delete') {
    if(typeof body.id!=='string'||!/^[-_a-zA-Z0-9]{1,4096}$/.test(body.id)) fail(400,'BAD_CREDENTIAL','패스키 ID를 확인해 주세요.');
    const outcome=await database(cfg,'rpc/t08_delete_passkey','POST',{p_user_id:user.id,p_token_hash:tokenHash,p_credential_id:body.id});
    if(outcome==='LAST_PASSKEY') fail(409,'LAST_PASSKEY','마지막 패스키는 삭제할 수 없습니다. 모두 분실하면 계정에 로그인할 수 없습니다.');
    if(outcome==='CREDENTIAL_REJECTED') fail(404,'CREDENTIAL_REJECTED','이 계정에 등록되지 않은 패스키입니다.');
    if(outcome==='SESSION_INVALID') fail(401,'SESSION_INVALID','다시 로그인해 주세요.');
    if(outcome!=='DELETED') fail(503,'DATABASE_ERROR','삭제 결과를 확인하지 못했습니다.');
    res.setHeader('Set-Cookie',sessionCookie(cfg,'',0));
    return res.status(200).json({ok:true,deleted:true,username:user.username,deletedId:body.id,message:'패스키가 삭제되고 계정의 모든 세션이 무효화되었습니다.'});
  }
  if(action==='add-passkey-options') {
    const keys=await list();
    const options=await generateRegistrationOptions({
      rpName:'EVOLVE Private Space',rpID:cfg.rpID,userID:Buffer.from(user.id,'utf8'),
      userName:user.username,userDisplayName:user.username,attestationType:'none',
      authenticatorSelection:{residentKey:'required',userVerification:'required'},timeout:120000,
      supportedAlgorithmIDs:[-7,-257],excludeCredentials:keys.map(k=>({id:k.id,transports:k.transports||[]}))
    });
    const binding=randomBytes(32).toString('base64url');
    const [row]=await database(cfg,'challenges','POST',{kind:'add_passkey',challenge:options.challenge,user_id:user.id,username:user.username,binding_hash:digest(binding+':'+tokenHash)});
    res.setHeader('Set-Cookie',cookieHeader(flow,binding,300));
    return res.status(200).json({ok:true,challengeId:row.id,options,expiresAt:row.expires_at});
  }
  const challengeId=validatedChallenge(body);
  const binding=cookieValue(req.headers,flow.cookieName);
  if(!/^[-_a-zA-Z0-9]{43}$/.test(binding)) fail(400,'CHALLENGE_REJECTED','추가 등록 챌린지가 만료되었거나 사용되었습니다.');
  const filters={id:'eq.'+challengeId,kind:'eq.add_passkey',user_id:'eq.'+user.id,binding_hash:'eq.'+digest(binding+':'+tokenHash),used_at:'is.null'};
  if(action==='add-passkey-cancel'){
    await database(cfg,dbPath('challenges',filters),'DELETE');
    res.setHeader('Set-Cookie',cookieHeader(flow,'',0));
    return res.status(200).json({ok:true,cancelled:true});
  }
  const name=typeof body.name==='string'?body.name.trim():'';
  if(!name||name.length>80||!body.response||typeof body.response!=='object') fail(400,'BAD_REGISTRATION','패스키 이름과 등록 응답을 확인해 주세요.');
  const now=new Date().toISOString();
  const rows=await database(cfg,dbPath('challenges',{...filters,expires_at:'gt.'+now}),'PATCH',{used_at:now});
  res.setHeader('Set-Cookie',cookieHeader(flow,'',0));
  if(rows.length!==1) fail(400,'CHALLENGE_REJECTED','추가 등록 챌린지가 만료되었거나 사용되었습니다.');
  let result;
  try{
    result=await verifyRegistrationResponse({response:body.response,expectedChallenge:rows[0].challenge,expectedOrigin:cfg.origin,expectedRPID:cfg.rpID,requireUserVerification:true});
  }catch{fail(400,'VERIFICATION_FAILED','등록 응답 검증에 실패했습니다.');}
  if(!result.verified||!result.registrationInfo) fail(400,'VERIFICATION_FAILED','등록 응답 검증에 실패했습니다.');
  const {credential,credentialDeviceType,credentialBackedUp}=result.registrationInfo;
  const saved=await database(cfg,'rpc/t08_add_passkey','POST',{
    p_challenge_id:challengeId,p_user_id:user.id,p_token_hash:tokenHash,p_credential_id:credential.id,
    p_public_key:Buffer.from(credential.publicKey).toString('base64url'),p_counter:credential.counter,p_name:name,
    p_transports:credential.transports||[],p_device_type:credentialDeviceType,p_backed_up:credentialBackedUp
  });
  const row=Array.isArray(saved)?saved[0]:saved;
  if(!row?.id) fail(503,'DATABASE_ERROR','저장 결과를 확인하지 못했습니다.');
  return res.status(201).json({ok:true,verified:true,username:user.username,passkey:{id:row.id,name:row.name,createdAt:row.created_at}});
}

export async function handleRegistration(req, res) {
  res.setHeader('Cache-Control','no-store, private');
  res.setHeader('X-Content-Type-Options','nosniff');
  try {
    if (req.method !== 'POST') { res.setHeader('Allow','POST'); return res.status(405).json({ok:false,code:'METHOD_NOT_ALLOWED'}); }
    const cfg = config();
    if (req.headers.origin !== cfg.origin) fail(403,'ORIGIN_REJECTED','허용되지 않은 요청 출처입니다.');
    const body = bodyOf(req);
    const action = body.action;
    if (['passkey-list','passkey-delete','add-passkey-options','add-passkey-verify','add-passkey-cancel'].includes(action)) return await managePasskeys(req,res,cfg,body);
    if (['login-options','login-verify','login-cancel','session-status','private-records','logout'].includes(action)) {
      return await handleLogin(req,res,cfg,body);
    }
    if (action === 'register-options') {
      const username = String(body.username || '').trim().toLowerCase();
      if (!usernamePattern.test(username)) fail(400,'BAD_USERNAME','가상 계정 이름은 demo-a 형식으로 입력해 주세요.');
      const existing = await database(cfg, dbPath('users',{username:'eq.'+username,select:'id',limit:'1'}));
      if (existing.length) fail(409,'ALREADY_EXISTS','이미 등록된 계정입니다. 로그인 기능을 이용해 주세요.');
      const userID = randomUUID();
      const options = await generateRegistrationOptions({
        rpName: 'EVOLVE Private Space', rpID: cfg.rpID,
        userID: Buffer.from(userID, 'utf8'), userName: username, userDisplayName: username,
        attestationType: 'none',
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        timeout: 120000, supportedAlgorithmIDs: [-7,-257]
      });
      const binding = randomBytes(32).toString('base64url');
      const [record] = await database(cfg,'challenges','POST',{
        kind:'register',challenge:options.challenge,user_id:userID,username,binding_hash:digest(binding)
      });
      res.setHeader('Set-Cookie',cookieHeader(cfg,binding,300));
      return res.status(200).json({ok:true,challengeId:record.id,options,expiresAt:record.expires_at});
    }
    if (action !== 'register-verify' && action !== 'register-cancel') fail(404,'UNKNOWN_ACTION','지원하지 않는 요청입니다.');
    const challengeId = validatedChallenge(body);
    const binding = cookieValue(req.headers,cfg.cookieName);
    if (!/^[\w-]{43}$/.test(binding)) fail(400,'CHALLENGE_REJECTED','등록 요청이 만료되었거나 이미 사용되었습니다.');
    const filters = {id:'eq.'+challengeId,kind:'eq.register',binding_hash:'eq.'+digest(binding),used_at:'is.null'};
    if (action === 'register-cancel') {
      await database(cfg,dbPath('challenges',filters),'DELETE');
      res.setHeader('Set-Cookie',cookieHeader(cfg,'',0));
      return res.status(200).json({ok:true,cancelled:true,message:'등록이 취소되었습니다. 계정과 패스키는 생성되지 않았습니다.'});
    }
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name || name.length > 80 || !body.response || typeof body.response !== 'object') fail(400,'BAD_REGISTRATION','패스키 이름과 등록 응답을 확인해 주세요.');
    // Atomic one-shot claim, including failed signature verification attempts.
    const now = new Date().toISOString();
    const rows = await database(cfg,dbPath('challenges',{...filters,expires_at:'gt.'+now}),'PATCH',{used_at:now});
    res.setHeader('Set-Cookie',cookieHeader(cfg,'',0));
    if (rows.length !== 1) fail(400,'CHALLENGE_REJECTED','등록 요청이 만료되었거나 이미 사용되었습니다.');
    const record = rows[0];
    let result;
    try {
      result = await verifyRegistrationResponse({
        response:body.response,expectedChallenge:record.challenge,
        expectedOrigin:cfg.origin,expectedRPID:cfg.rpID,requireUserVerification:true,
      });
    } catch { fail(400,'VERIFICATION_FAILED','등록 응답 검증에 실패했습니다.'); }
    if (!result.verified || !result.registrationInfo) fail(400,'VERIFICATION_FAILED','등록 응답 검증에 실패했습니다.');
    const {credential,credentialDeviceType,credentialBackedUp} = result.registrationInfo;
    const saved = await database(cfg,'rpc/t08_finish_registration','POST',{
      p_challenge_id:record.id,p_user_id:record.user_id,p_username:record.username,
      p_credential_id:credential.id,p_public_key:Buffer.from(credential.publicKey).toString('base64url'),
      p_counter:credential.counter,p_name:name,p_transports:credential.transports || [],
      p_device_type:credentialDeviceType,p_backed_up:credentialBackedUp,
    });
    const row = Array.isArray(saved) ? saved[0] : saved;
    if (!row?.id || !row.public_key) fail(503,'DATABASE_ERROR','저장 결과를 확인하지 못했습니다.');
    return res.status(201).json({ok:true,verified:true,username:record.username,passkey:{
      id:row.id,publicKey:row.public_key,name:row.name,createdAt:row.created_at,deviceType:row.device_type,backedUp:row.backed_up,transports:row.transports
    }});
  } catch(error) {
    if (error instanceof HttpError) return res.status(error.status).json({ok:false,code:error.code,message:error.message});
    return res.status(500).json({ok:false,code:'INTERNAL_ERROR',message:'서버 요청 처리에 실패했습니다.'});
  }
}


