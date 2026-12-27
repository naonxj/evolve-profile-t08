'use strict';
const form = document.querySelector('#register-form');
const status = document.querySelector('#register-status');
const button = document.querySelector('#register-submit');
const result = document.querySelector('#registration-result');
function show(message, style = '') {
    status.textContent = message;
    status.dataset.state = style;
}
async function request(body) {
    const r = await fetch('/api/auth',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(body)});
    const data = await r.json().catch(()=>({message:'인증 서버에 연결할 수 없습니다.'}));
    if (!r.ok || !data.ok) { const err = new Error(data.message || '요청 실패'); err.code = data.code; err.status = r.status; throw err; }
    return data;
}
form.addEventListener('submit', async event => {
    event.preventDefault();
    result.hidden = true;
    if (!window.isSecureContext || !window.PublicKeyCredential || !window.SimpleWebAuthnBrowser) {
        show('HTTPS 또는 localhost에서 패스키를 지원하는 브라우저로 실행해 주세요.', 'error');
        return;
    }
    const username = form.elements.username.value.trim();
    const name = form.elements.passkeyName.value.trim();
    if (!name) { show('패스키 이름을 입력해 주세요.','error'); return; }
    button.disabled = true;
    let challengeId, credential;
    try {
        show('서버에서 일회용 챌린지를 발급하는 중…');
        const data = await request({action:'register-options',username});
        challengeId = data.challengeId;
        show('기기의 패스키 등록 안내를 따라 주세요.');
        try {
            credential = await window.SimpleWebAuthnBrowser.startRegistration({optionsJSON:data.options});
        } catch(error) {
            try { await request({action:'register-cancel',challengeId}); } catch {}
            show(error.name === 'NotAllowedError' || error.name === 'AbortError'
                ? '패스키 등록이 취소되었습니다. 계정과 패스키는 생성되지 않았습니다.'
                : '인증기 등록을 완료하지 못했습니다. 계정과 패스키는 생성되지 않았습니다.', 'error');
            return;
        }
        show('등록 응답을 검증하고 공개키를 저장하는 중…');
        const saved = await request({action:'register-verify',challengeId,name,response:credential});
        document.querySelector('#registered-user').textContent = saved.username;
        document.querySelector('#registered-name').textContent = saved.passkey.name;
        document.querySelector('#registered-date').textContent = new Date(saved.passkey.createdAt).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
        document.querySelector('#registered-id').textContent = saved.passkey.id;
        document.querySelector('#registered-key').textContent = saved.passkey.publicKey;
        result.hidden = false;
        show('패스키 등록 성공! 서버에 공개키가 저장되었습니다. 등록한 계정으로 로그인하세요.','success');
    } catch (error) { show(error.message || '등록 요청을 완료하지 못했습니다.','error'); }
    finally { button.disabled = false; }
});

const loginForm=document.querySelector('#login-form');
const loginStatus=document.querySelector('#login-status');
const testStatus=document.querySelector('#test-status');
const loginButton=document.querySelector('#login-submit');
const badButton=document.querySelector('#invalid-signature');
const replayButton=document.querySelector('#replay-login');
const logoutButton=document.querySelector('#logout-button');
let lastLogin=null;
let deletedKey=null;
try{deletedKey=JSON.parse(sessionStorage.getItem('t08_deleted_key')||'null');}catch{}
const deletedButton=document.querySelector('#deleted-passkey-test');
deletedButton.hidden=!deletedKey;
const passkeyStatus=document.querySelector('#passkey-status');
const keyList=document.querySelector('#passkey-list');
const addForm=document.querySelector('#add-passkey-form');
let keyBusy=false;
function keyMessage(message,state=''){passkeyStatus.textContent=message;passkeyStatus.dataset.state=state;}
async function loadPasskeys(){
  const data=await request({action:'passkey-list'});
  keyList.replaceChildren();
  const count=document.createElement('p');count.textContent='등록된 패스키: '+data.passkeys.length+'개';keyList.append(count);
  for(const key of data.passkeys){
    const item=document.createElement('div');item.className='passkey-item';
    const info=document.createElement('div');
    const name=document.createElement('strong');name.textContent=key.name;
    const date=document.createElement('small');date.textContent='등록 날짜 (KST): '+new Date(key.created_at).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
    info.append(name,date);
    const remove=document.createElement('button');remove.type='button';remove.className='secondary-auth';remove.textContent='삭제';
    remove.setAttribute('aria-label',key.name+' 삭제');
    remove.addEventListener('click',async()=>{
      if(keyBusy)return;
      if(data.passkeys.length>1&&!confirm(key.name+' 패스키를 서버에서 삭제하고 모든 세션을 로그아웃할까요?'))return;
      keyBusy=true;remove.disabled=true;
      try{
        const deleted=await request({action:'passkey-delete',id:key.id});
        deletedKey={id:key.id,username:data.username,name:key.name};
        try{sessionStorage.setItem('t08_deleted_key',JSON.stringify(deletedKey));}catch{}
        deletedButton.hidden=false;
        locked();loginForm.elements.username.value=data.username;
        loginMessage(deleted.message+' 남아 있는 패스키로 로그인하세요.','success');
        testMessage('HTTP 200 · '+key.name+' 삭제 완료','success');
      }catch(error){
        if(error.status===401)locked();
        keyMessage('HTTP '+(error.status||'오류')+' · '+(error.code||'')+' · '+error.message,'error');
      }finally{keyBusy=false;remove.disabled=false;}
    });
    item.append(info,remove);keyList.append(item);
  }
}
addForm.addEventListener('submit',async e=>{
  e.preventDefault();if(keyBusy)return;
  keyBusy=true;const btn=document.querySelector('#add-passkey');btn.disabled=true;
  let challengeId;
  try{
    const data=await request({action:'add-passkey-options'});challengeId=data.challengeId;
    keyMessage('기존 패스키와 다른 인증기에서 등록하세요.');
    let credential;
    try{credential=await window.SimpleWebAuthnBrowser.startRegistration({optionsJSON:data.options});}
    catch(error){
      try{await request({action:'add-passkey-cancel',challengeId});}catch{}
      keyMessage('추가 등록이 취소되었거나 기존 인증기에서는 등록할 수 없습니다. 다른 인증기를 선택하세요.','error');return;
    }
    await request({action:'add-passkey-verify',challengeId,name:addForm.elements.passkeyName.value.trim(),response:credential});
    addForm.reset();await loadPasskeys();keyMessage('추가 패스키 등록 성공!','success');
  }catch(error){if(error.status===401)locked();keyMessage(error.message,'error');}
  finally{keyBusy=false;btn.disabled=false;}
});
let busy=false;
function loginMessage(message,state='') { loginStatus.textContent=message;loginStatus.dataset.state=state; }
function testMessage(message,state='') {testStatus.hidden=false;testStatus.textContent=message;testStatus.dataset.state=state;}
function locked() {
  document.querySelector('#login-area').hidden=false;
  document.querySelector('#registration-area').hidden=false;
  document.querySelector('#session-area').hidden=true;
  document.querySelector('#private-record-list').replaceChildren();
  keyList.replaceChildren();
  document.querySelector('#access-output').replaceChildren();
  document.querySelector('#session-user').textContent='';
  document.querySelector('#session-expiry').textContent='';
  document.querySelector('#lock-status').lastChild.textContent=' 잠금 상태';
}
async function records() {
  const data=await request({action:'private-records'});
  const list=document.querySelector('#private-record-list');
  list.replaceChildren();
  for(const item of data.records){
    const article=document.createElement('article');article.className='private-notice';
    const h=document.createElement('strong');h.textContent=item.title;
    const p=document.createElement('p');p.textContent=item.content;
    const id=document.createElement('p');id.className='long-value';id.textContent='자료 ID: '+item.id;
    const use=document.createElement('button');use.className='secondary-auth';use.type='button';use.textContent='이 자료 ID로 확인';
    use.addEventListener('click',()=>{document.querySelector('#target-record').value=item.id;document.querySelector('#access-heading').scrollIntoView({block:'start'});});
    article.append(h,p,id,use);list.append(article);
  }
  if(!data.records.length)list.textContent='등록된 비공개 자료 없음';
}
async function unlocked(data) {
  document.querySelector('#session-user').textContent=data.username+' · 패스키 인증 완료';
  document.querySelector('#session-expiry').textContent=new Date(data.expiresAt).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
  document.querySelector('#login-area').hidden=true;
  document.querySelector('#registration-area').hidden=true;
  document.querySelector('#session-area').hidden=false;
  document.querySelector('#lock-status').lastChild.textContent=' 인증 완료';
  try{await records();await loadPasskeys();}catch(error){if(error.status===401){locked();loginMessage(error.message,'error');}else testMessage(error.message,'error');}
}
function corruptSignature(value){
  // Change an actual signature byte (not merely insignificant Base64 padding bits).
  const b=atob(value.replace(/-/g,'+').replace(/_/g,'/'));
  const first=String.fromCharCode(b.charCodeAt(0)^1)+b.slice(1);
  return btoa(first).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
async function login(invalid=false,deleted=false){
  if(busy)return;
  if(deleted&&deletedKey)loginForm.elements.username.value=deletedKey.username;
  if(!loginForm.reportValidity())return;
  if(!window.isSecureContext||!window.PublicKeyCredential||!window.SimpleWebAuthnBrowser){loginMessage('패스키를 지원하는 안전한 브라우저에서 접속하세요.','error');return;}
  busy=true;loginButton.disabled=true;badButton.disabled=true;deletedButton.disabled=true;
  let challengeId;
  try{
    loginMessage('새 로그인 챌린지 발급 중…');
    const data=await request({action:'login-options',username:loginForm.elements.username.value.trim()});
    challengeId=data.challengeId;
    loginMessage('인증기에서 패스키를 선택하세요.');
    let assertion;
    // This diagnostic uses a fresh server challenge and asks the authenticator for the
    // deleted credential only. The server still checks the real credential registry.
    if(deleted&&deletedKey)data.options.allowCredentials=[{id:deletedKey.id,type:'public-key'}];
    try{assertion=await window.SimpleWebAuthnBrowser.startAuthentication({optionsJSON:data.options});}
    catch(error){try{await request({action:'login-cancel',challengeId});}catch{}loginMessage('로그인이 취소되었거나 인증기를 사용할 수 없습니다.','error');return;}
    if(invalid) assertion.response.signature=corruptSignature(assertion.response.signature);
    const payload={action:'login-verify',challengeId,response:assertion};
    loginMessage('저장된 공개키로 서명 검증 중…');
    const verified=await request(payload);
    lastLogin=payload;replayButton.hidden=false;
    if(deleted){testMessage('오류: 삭제한 패스키가 승인되었습니다.','error');}
    else if(invalid){testMessage('오류: 잘못된 서명이 승인되었습니다.','error');}
    else{testMessage('HTTP 200 · 서명 검증 성공','success');}
    await unlocked(verified);
  }catch(error){
    loginMessage(error.message,'error');
    if(deleted)testMessage('HTTP '+(error.status||'오류')+' · '+(error.code||'')+' · '+error.message,error.code==='CREDENTIAL_REJECTED'?'success':'error');
    else if(invalid)testMessage('HTTP '+(error.status||'오류')+' · '+(error.code||'')+' · '+error.message,error.code==='SIGNATURE_INVALID'?'success':'error');
  }finally{busy=false;loginButton.disabled=false;badButton.disabled=false;deletedButton.disabled=false;}
}
loginForm.addEventListener('submit',e=>{e.preventDefault();login();});
badButton.addEventListener('click',()=>login(true));
deletedButton.addEventListener('click',()=>login(false,true));
replayButton.addEventListener('click',async()=>{
  if(!lastLogin)return;
  replayButton.disabled=true;
  try{await request(lastLogin);testMessage('오류: 이전 로그인 응답이 승인되었습니다.','error');}
  catch(error){testMessage('HTTP '+(error.status||'오류')+' · '+(error.code||'')+' · '+error.message,error.code==='CHALLENGE_REJECTED'?'success':'error');}
  finally{replayButton.disabled=false;}
});
logoutButton.addEventListener('click',async()=>{
  logoutButton.disabled=true;
  try{
    const data=await request({action:'logout'});
    locked();loginMessage('로그아웃 완료. '+data.message,'success');
    try{await request({action:'private-records'});testMessage('오류: 로그아웃 후 자료가 열렸습니다.','error');}
    catch(error){testMessage('로그아웃 후 자료 조회: HTTP '+(error.status||'오류')+' · '+(error.code||'')+' · '+error.message,error.status===401?'success':'error');}
  }catch(error){if(error.status===401)locked();testMessage(error.message,'error');}
  finally{logoutButton.disabled=false;}
});
document.querySelector('#reload-records').addEventListener('click',async()=>{try{await records();}catch(error){if(error.status===401)locked();testMessage(error.message,'error');}});
request({action:'session-status'}).then(unlocked).catch(()=>locked());



// The evidence panel displays the actual network response, never request cookies.
const accessOut=document.querySelector('#access-output');
let accessBusy=false;
async function evidence(url,method,body){
  if(accessBusy)return;
  accessBusy=true;
  const card=document.createElement('article');card.className='private-notice';
  const heading=document.createElement('strong');heading.textContent=method+' '+url;
  const payload=document.createElement('pre');payload.textContent=body?JSON.stringify(body,null,2):'(요청 본문 없음)';
  const status=document.createElement('strong');status.textContent='요청 중…';
  const output=document.createElement('pre');
  card.append(heading,payload,status,output);accessOut.prepend(card);
  try{
    const options={method,credentials:'same-origin',cache:'no-store'};
    if(body){options.headers={'Content-Type':'application/json'};options.body=JSON.stringify(body);}
    const r=await fetch(url,options);
    const data=await r.json();
    status.textContent='HTTP '+r.status+' · '+(data.code||'OK');
    status.dataset.state=r.ok?'success':'error';
    output.textContent=JSON.stringify(data,null,2);
  }catch(error){status.textContent='요청 실패';output.textContent=error.message;}
  finally{accessBusy=false;}
}
document.querySelector('#access-form').addEventListener('submit',event=>{
  event.preventDefault();const id=event.currentTarget.elements.recordId.value.trim();
  evidence('/api/record?id='+encodeURIComponent(id),'GET');
});
document.querySelector('#scope-form').addEventListener('submit',event=>{
  event.preventDefault();const username=event.currentTarget.elements.username.value.trim();
  evidence('/api/auth?username='+encodeURIComponent(username),'POST',{action:'private-records',username});
});
document.querySelector('#clear-access').addEventListener('click',()=>accessOut.replaceChildren());
