# T08 — 등록 단계

- `api/auth.js`: Vercel Node.js API 진입점
- `server/registration.mjs`: register-options, register-verify, register-cancel. 5분 만료, 등록 흐름 쿠키 해시, 원자적 챌린지 사용 처리, RP ID/origin/UV 검증.
- `private.js`: 브라우저에서 SimpleWebAuthn으로 인증기를 호출하고 등록 응답만 전송.
- `db/schema.sql` 및 `db/registration.sql`: 서버 전용 테이블 및 계정/패스키 원자적 저장.

서버 환경 변수: APP_ORIGIN (정확한 HTTPS 운영 주소, 끝에 / 없음), SUPABASE_URL, SUPABASE_SERVER_KEY (서버 전용 Supabase secret 또는 legacy service_role key). 서버 키를 저장소, 클라이언트, 로그에 넣지 않는다. 정적 빌드는 dist에 허용 파일만 복사한다.

가상 계정 이름은 demo-a 형식만 사용한다. 등록 자체에서 세션을 발급하지 않으며 실제 로그인과 비공개 자료 조회는 다음 단계에서 구현한다. attestationType=none, 공개키는 Base64URL 형식으로 저장한다. 취소 시 미사용 챌린지만 삭제하며 계정 및 패스키는 생성하지 않는다. 네트워크 장애 시 챌린지 만료까지 남을 수 있다.

검사: npm ci && npm test && npm run build. 실제 인증기 테스트는 배포/환경 변수 연결 후 수행한다.
