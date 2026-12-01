# dvws-node 비교 결과

- 커밋 `4221c04f132960a0ccca4bf5aa5f3a9f53172778` · 검사한 파일 132개 · 걸린 시간 14.5초
- 정적 탐지 가능 항목 31개 중 8개 찾음 (탐지율 26%); 챌린지·실습 근거 항목만 보면 31개 중 8개
- We-Scope 발견 43개 = 정답지 일치 18 + 정답지 밖 실제 문제 20 + 오탐 4 + 예제·테스트 코드 1 → 정밀도 90% (예제·테스트까지 오탐으로 치면 88%)

## 정답지 항목

| id | 취약점 | 위치 | CWE | OWASP 2025 | 구분 | 결과 | 근거·이유 |
|---|---|---|---|---|---|---|---|
| DV-01 | passphrase SQL 문자열 결합 (GET·POST) | `src/controllers/passphrase.js:45` | CWE-89 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-sql passphrase.js:45, inject-sql passphrase.js:59 |
| DV-03 | sysinfo :command를 exec | `src/controllers/notes.js:69` | CWE-78 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-command notes.js:69 |
| DV-10 | /api/download 경로 조작 | `src/controllers/files.js:94` | CWE-22 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-path files.js:94 |
| DV-17 | JWT 비밀키가 'access' (.env 커밋) | `.env` | CWE-521 | A07:2025 | 정적 탐지 가능 | 찾음 | secret-env-file .env:0 |
| DV-20 | logout :redirect 오픈 리다이렉트 | `src/controllers/users.js:138` | CWE-601 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-open-redirect users.js:138 |
| DV-21 | Svelte {@html}로 응답·노트 본문 출력 (XSS) | `frontend/src/routes/(app)/search/+page.svelte:94` | CWE-79 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-xss-template +page.svelte:104, inject-xss-template +page.svelte:105, inject-xss-template +page.svelte:106, inject-xss-template +page.svelte:118, inject-xss-template +page.svelte:124, inject-xss-template +page.svelte:147, inject-xss-template +page.svelte:71, inject-xss-template +page.svelte:94, inject-xss-template UnsafeHTML.svelte:14 |
| DV-44 | greeter name을 new Function 템플릿으로 (SSTI) | `src/routes/notes.js:25` | CWE-94 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-code notes.js:25 |
| DV-46 | 월간 명세서 period로 다른 고객 파일 읽기 | `src/controllers/integrations.js:129` | CWE-22 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-path integrations.js:139 |
| DV-02 | 노트 검색 MongoDB $where에 입력 | `src/controllers/notes.js:164` | CWE-943 | - | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-04 | SOAP 요청 XML 외부 엔터티 해석 (XXE) | `src/utils/vulnerable-xml.js:76` | CWE-611 | A02:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-05 | 노트 XML 가져오기 엔터티 확장 (XML Bomb) | `src/controllers/notes.js:201` | CWE-776 | A02:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-06 | XML-RPC 인자 URL로 needle.get (SSRF) | `src/services/xml-rpc/server.js:29` | CWE-918 | A01:2025 | 정적 탐지 가능 | 놓침 | needle.get을 SSRF sink로 보지 않음, XML-RPC 메서드 인자를 입력으로 보지 않음 |
| DV-07 | export 요청을 node-serialize unserialize (RCE) | `src/controllers/passphrase.js:96` | CWE-502 | A08:2025 | 정적 탐지 가능 | 놓침 | node-serialize unserialize를 역직렬화 sink로 보지 않음 |
| DV-08 | release 경로 인자를 XPath 식에 결합 | `src/controllers/notes.js:80` | CWE-643 | A05:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-09 | LDAP 필터에 user 입력 결합 | `src/controllers/users.js:656` | CWE-90 | A05:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-12 | 프로필 bio를 XML 내보내기 템플릿에 그대로 (XML Injection) | `src/controllers/users.js:307` | CWE-91 | A05:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-15 | 노트 조회·수정·삭제가 noteId만으로 (IDOR) | `src/controllers/notes.js:120` | CWE-639 | A01:2025 | 정적 탐지 가능 | 놓침 | router.route(...).get(validateToken, controller.read_a_note) — 다른 파일 컨트롤러 핸들러를 IDOR 판정에 잇지 못함 |
| DV-16 | JWT 검증이 algorithms에 'none' 허용 | `src/middleware/auth.js:43` | CWE-347 | A04:2025 | 정적 탐지 가능 | 놓침 | jwt.verify의 algorithms 옵션에 'none'이 든 것을 검사하지 않음 |
| DV-23 | 요청 Origin을 그대로 허용 + credentials (CORS) | `src/controllers/notes.js:20` | CWE-942 | A02:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-24 | 로그인 이름을 그대로 로그에 (CRLF 로그 오염) | `src/controllers/users.js:159` | CWE-117 | A09:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-28 | 업로드 메타데이터를 재귀 merge (Prototype Pollution) | `src/controllers/files.js:15` | CWE-1321 | - | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-30 | 속도 제한이 위조 가능한 X-Forwarded-For 기준 | `src/middleware/rate-limiter.js:9` | CWE-348 | - | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-32 | 운영 GraphQL introspection 켬 | `src/server.js:92` | CWE-200 | A01:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-34 | GraphQL updateUserUploadFile 경로로 파일 쓰기 | `src/graphql/schema.js:124` | CWE-22 | A01:2025 | 정적 탐지 가능 | 놓침 | GraphQL resolver 인자를 입력으로 보지 않음 |
| DV-37 | 파일 업로드 형식·이름 검사 없음 | `src/controllers/files.js:36` | CWE-434 | A06:2025 | 정적 탐지 가능 | 놓침 | express-fileupload req.files를 업로드 source로 보지 않음 |
| DV-43 | WebSocket 핸드셰이크 Origin 확인 없음 (CSWSH) | `src/services/websocket-notifications.js:44` | CWE-1385 | - | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-45 | 공급사 주문 YAML을 !js/function 스키마로 load | `src/controllers/integrations.js:76` | CWE-502 | A08:2025 | 정적 탐지 가능 | 놓침 | js-yaml load + 실행 가능 타입 스키마를 역직렬화로 보지 않음 (Python yaml만 봄) |
| DV-51 | 보안 헤더 없음 | `src/server.js` | CWE-693 | A06:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-56 | JWT 헤더의 jku URL에서 검증 키를 받아 씀 | `src/middleware/auth.js:8` | CWE-347 | A04:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-57 | JWT kid를 키 파일 경로로 (Path Traversal) | `src/middleware/auth.js:27` | CWE-22 | A01:2025 | 정적 탐지 가능 | 놓침 | JWT 헤더 값을 입력으로 보지 않음 |
| DV-59 | JWT를 postMessage(token, '*')로 보냄 | `frontend/src/lib/components/vulnerable/ReceiverIframe.svelte:57` | CWE-201 | A01:2025 | 정적 탐지 가능 | 놓침 | 규칙 없음 |
| DV-11 | SOAP 요청 값으로 SOAP 메시지 조작 | `src/services/soap/user-service.js` | CWE-91 | A05:2025 | 업무 로직 | 업무 로직 |  |
| DV-13 | XML 가져오기의 <admin>을 그대로 (대량 할당) | `src/controllers/users.js:365` | CWE-915 | A08:2025 | 업무 로직 | 업무 로직 |  |
| DV-14 | 회원가입 new User(req.body) (대량 할당) | `src/controllers/users.js:89` | CWE-915 | A08:2025 | 업무 로직 | 업무 로직 |  |
| DV-18 | 관리자 기능(사용자 목록 등)에 역할 확인 없음 (수직 권한) | `src/controllers/users.js:263` | CWE-269 | A06:2025 | 업무 로직 | 업무 로직 |  |
| DV-19 | passphrase·노트를 다른 사용자 이름으로 조회 (수평 권한) | `src/controllers/passphrase.js:59` | CWE-639 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-22 | 관리자 사용자 생성에 CSRF 방어 없음 (로그인 쿠키 인증) | `src/controllers/users.js:600` | CWE-352 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-25 | 로그인·SOAP 응답으로 사용자 열거 | `src/controllers/users.js:143` | CWE-204 | - | 업무 로직 | 업무 로직 |  |
| DV-26 | /api/v1/info가 프로세스·버전 정보 노출 | `src/controllers/notes.js:54` | CWE-200 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-27 | 사용자 목록·GraphQL 로그인이 비밀번호 해시 반환 | `src/controllers/users.js:270` | CWE-200 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-29 | export 비밀번호 확인 시도 제한 없음 | `src/controllers/passphrase.js:78` | CWE-307 | A07:2025 | 업무 로직 | 업무 로직 |  |
| DV-33 | GraphQL 조회 인가 없음 | `src/graphql/schema.js:82` | CWE-862 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-35 | GraphQL 배치로 로그인 무차별 대입 | - | CWE-307 | A07:2025 | 업무 로직 | 업무 로직 |  |
| DV-36 | GraphQL 사용자 조회가 민감 필드 반환 | `src/graphql/schema.js:82` | CWE-200 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-38 | 프로필 상세가 호출자 대신 대상 역할을 확인 | `src/controllers/users.js:454` | CWE-863 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-39 | 계정 복구 lookup·reset IDOR 연쇄 | `src/controllers/users.js:469` | CWE-640 | A07:2025 | 업무 로직 | 업무 로직 |  |
| DV-40 | 비밀번호 변경 뒤 기존 세션 유지 | `src/controllers/users.js:500` | CWE-613 | A07:2025 | 업무 로직 | 업무 로직 |  |
| DV-41 | 로그인 쿠키로 인증하는 관리자 API의 CSRF | `src/controllers/users.js:618` | CWE-352 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-42 | JSONP로 프로필을 다른 출처에 공유 | `src/controllers/users.js:572` | CWE-346 | A07:2025 | 업무 로직 | 업무 로직 |  |
| DV-47 | 알림 설정에 admin 등 다른 필드까지 갱신 (대량 할당) | `src/controllers/integrations.js:179` | CWE-915 | A08:2025 | 업무 로직 | 업무 로직 |  |
| DV-48 | 문서에 없는 TRACE /internal/diagnostics가 사용자 목록 노출 | `src/server.js:65` | CWE-200 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-49 | 레거시 로그인이 비밀번호 확인을 건너뜀 | `src/controllers/users.js:231` | CWE-287 | A07:2025 | 업무 로직 | 업무 로직 |  |
| DV-50 | 활동 보고서 limit 5000까지 (과도한 페이지 크기) | `src/controllers/integrations.js:151` | CWE-770 | - | 업무 로직 | 업무 로직 |  |
| DV-52 | GraphQL 별칭으로 요청 증폭 | - | CWE-770 | - | 업무 로직 | 업무 로직 |  |
| DV-53 | 지원 티켓 id가 예측 가능한 UUIDv1 | `src/controllers/support-tickets.js:23` | CWE-639 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DV-54 | 리소스 상점 음수 수량 주문 | `src/routes/resource-store.js:133` | CWE-840 | - | 업무 로직 | 업무 로직 |  |
| DV-55 | 리소스 상점 잔액 1000 늘리기 | `src/routes/resource-store.js:133` | CWE-840 | - | 업무 로직 | 업무 로직 |  |
| DV-58 | 프로모션 코드 확인 시간 차 (타이밍 부채널) | `src/routes/resource-store.js:112` | CWE-208 | - | 업무 로직 | 업무 로직 |  |
| DV-31 | 숨은 API (/api-docs에서 찾기) | - | CWE-200 | A01:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |

## 정답지 밖 발견 판정

| 판정 | 규칙 | 개수 | 예 | 이유 |
|---|---|---|---|---|
| 실제 문제 | config-error-exposure | 13 | `src/controllers/integrations.js:125` | err.message·err 객체를 응답에 |
| 실제 문제 | secret-infra-config | 3 | `.github/workflows/ci.yml:21` | CI·docker-compose의 평문 DB 비밀번호 |
| 실제 문제 | secret-hardcoded | 2 | `scripts/seed-database.js:103` | 시드 계정 비밀번호 (admin/letmein 등) |
| 실제 문제 | git-hygiene | 1 | `.gitignore:0` | .gitignore에 .env 패턴 없음 (.env가 커밋됨) |
| 실제 문제 | config-security-todo | 1 | `src/controllers/users.js:91` | 비밀번호 해시 TODO (회원가입이 req.body 그대로 저장) |
| 오탐 | secret-hardcoded | 1 | `frontend/src/routes/+page.svelte:99` | placeholder="Enter password" 화면 문구 |
| 오탐 | inject-xss | 1 | `src/controllers/users.js:594` | JSONP callback은 정규식으로 JS 식별자만 허용 (문제는 DV-42의 출처 공유) |
| 오탐 | authz-jwt-no-verify | 1 | `src/middleware/auth.js:7` | 검증 키를 고르려고 헤더만 decode, 바로 뒤에서 verify함 (진짜 문제는 그 헤더의 jku·kid를 믿는 것 — DV-56·57) |
| 오탐 | authz-no-auth-write | 1 | `src/routes/integrations.js:29` | 라우트에 validateToken 미들웨어가 있는데 인증으로 알아보지 못함 |
| 예제·테스트 | config-default-credential | 1 | `test/vulnerabilities.test.js:568` | 테스트 코드의 기본 계정 |
