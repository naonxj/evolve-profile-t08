# T08 — 로그인·로그아웃

- `api/auth.js` → `server/registration.mjs`: login-options, login-verify, login-cancel 및 session-status, logout, private-records.
- 등록한 자격 증명 ID를 계정과 함께 조회하고 공개키/카운터로 SimpleWebAuthn 서명 검증을 수행한다. RP ID, origin, user verification, challenge, userHandle(제공된 경우)를 확인한다.
- 챌린지는 서버 DB에서 사용 전/만료 전/브라우저 바인딩 일치 조건으로 원자적으로 소모한다. 실패한 인증 시도도 소모한다.
- `db/login.sql`은 검증 후 카운터 갱신과 서버 세션 생성을 원자적으로 처리한다. 세션 원문은 Secure, HttpOnly, SameSite=Strict 쿠키에 넣으며 DB에는 SHA-256 해시만 저장한다. 발급 후 2시간 만료; 로그아웃은 DB revoked_at 업데이트 후 쿠키 제거.
- `private-records`는 요청의 계정 값이 아니라 현재 검증된 세션의 계정 ID로만 조회한다. 실제 계정 양방향 검증 및 단건 조회 기능은 이후 단계에서 수행한다.
- `private.js`는 로그인 UI/자료 표시/로그아웃 및 교육용 실패 검증 버튼을 제공한다. 잘못된 서명 테스트는 본인 인증기의 서명 바이트 하나를 변경해 전송한다. 재사용 테스트는 직전 로그인 요청을 메모리에만 보관 후 재전송한다. 비밀 세션은 노출하지 않는다.
- `test/login.test.mjs`: 임시 ES256 키로 서명한 실제 WebAuthn 응답을 검증하며 DB는 모의 응답을 사용한다. 재사용/변조/로그아웃 후 동일 쿠키 재전송/계정 필터 검사. 실제 맥북 인증기는 배포 환경에서 별도로 확인한다.
