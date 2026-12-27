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
    if (!r.ok || !data.ok) { const err = new Error(data.message || '요청 실패'); err.code = data.code; throw err; }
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
        show('패스키 등록 성공! 서버에 공개키가 저장되었습니다. 로그인 기능은 다음 단계에서 연결됩니다.','success');
    } catch (error) { show(error.message || '등록 요청을 완료하지 못했습니다.','error'); }
    finally { button.disabled = false; }
});
