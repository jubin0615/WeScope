# vuln-node-express-app 비교 결과

- 커밋 `b977c7407f328da929577745ad509639e26c428a` · 검사한 파일 90개 · 걸린 시간 10.5초
- 정적 탐지 가능 항목 24개 중 14개 찾음 (탐지율 58%); 챌린지·실습 근거 항목만 보면 24개 중 14개
- We-Scope 발견 33개 = 정답지 일치 28 + 정답지 밖 실제 문제 2 + 오탐 2 + 예제·테스트 코드 1 → 정밀도 94% (예제·테스트까지 오탐으로 치면 91%)

## 정답지 항목

| id | 취약점 | 위치 | CWE | OWASP 2025 | 구분 | 결과 | 근거·이유 |
|---|---|---|---|---|---|---|---|
| NE-01 | 검색 SQL 문자열 결합 (filter·query 경로 인자) | `src/router/routes/order.js:65` | CWE-89 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-sql order.js:67 |
| NE-02 | 브랜드 상태 확인 curl 명령 주입 (RCE) | `src/router/routes/system.js:13` | CWE-78 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-command system.js:17 |
| NE-03 | 맥주 사진 경로 조작 | `src/router/routes/order.js:26` | CWE-22 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-path order.js:33 |
| NE-04 | /v1/redirect 오픈 리다이렉트 | `src/router/routes/system.js:37` | CWE-601 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-open-redirect system.js:37 |
| NE-06 | /v1/test SSRF | `src/router/routes/system.js:76` | CWE-918 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-ssrf system.js:81 |
| NE-09 | message를 {{message | safe}}로 출력 (반사형 XSS) | `src/templates/user.html:139` | CWE-79 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-xss-template auth-login-basic.html:139, inject-xss-template user-register.html:139, inject-xss-template user.html:139 |
| NE-10 | 주소를 {{ user.address |safe }}로 출력 (저장형 XSS) | `src/templates/profile.html:136` | CWE-79 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-xss-template beer.html:136, inject-xss-template profile.html:136 |
| NE-11 | JWT·세션 비밀키 하드코딩 'SuperSecret' (JWT Secret Key Brute Force) | `src/server.js:57` | CWE-798 | A07:2025 | 정적 탐지 가능 | 찾음 | config-weak-secret server.js:43, config-weak-secret user.js:18, config-weak-secret user.js:253, config-weak-secret user.js:406, secret-hardcoded server.js:57, secret-hardcoded user.js:251 |
| NE-12 | JWT를 verify 없이 decode (Unverified JWT manipulation) | `src/middleware/authJwt.js:13` | CWE-347 | A04:2025 | 정적 탐지 가능 | 찾음 | authz-jwt-no-verify authJwt.js:13, authz-jwt-no-verify user.js:182 |
| NE-16 | GET /v1/user/:id 소유자 확인 없음 (BOLA·IDOR·PII) | `src/router/routes/user.js:51` | CWE-639 | A01:2025 | 정적 탐지 가능 | 찾음 | authz-idor user.js:51 |
| NE-17 | DELETE /v1/user/:id 인증·권한 없음 (Broken Function Level) | `src/router/routes/user.js:64` | CWE-862 | A01:2025 | 정적 탐지 가능 | 찾음 | authz-no-auth-write user.js:64 |
| NE-18 | PUT /v1/user/:id가 req.body 전체로 갱신 (수평 권한 상승·대량 할당) | `src/router/routes/user.js:321` | CWE-915 | A08:2025 | 정적 탐지 가능 | 찾음 | authz-no-auth-write user.js:321 |
| NE-19 | PUT /v1/admin/promote/:id 인증 없음 (수직 권한 상승) | `src/router/routes/user.js:353` | CWE-269 | A06:2025 | 정적 탐지 가능 | 찾음 | authz-admin-route user.js:353, authz-no-auth-write user.js:353 |
| NE-20 | 관리자 맥주·사진·XML 등록 라우트 인증 없음 (Privileged Interface Exposure) | `src/router/routes/admin.js:16` | CWE-306 | A07:2025 | 정적 탐지 가능 | 찾음 | authz-admin-route admin.js:16, authz-admin-route admin.js:51, authz-admin-route admin.js:83, authz-no-auth-write admin.js:16, authz-no-auth-write admin.js:83 |
| NE-05 | node-serialize unserialize(요청 본문) | `src/router/routes/system.js:62` | CWE-502 | A08:2025 | 정적 탐지 가능 | 놓침 | node-serialize unserialize를 역직렬화 sink로 보지 않음 |
| NE-07 | XML 업로드를 libxmljs noent:true로 파싱 (XXE) | `src/router/routes/admin.js:93` | CWE-611 | A02:2025 | 정적 탐지 가능 | 놓침 | XXE 규칙 없음 (libxmljs noent:true) |
| NE-08 | 쿼리 message를 nunjucks.renderString (SSTI) | `src/router/routes/frontend.js:15` | CWE-1336 | - | 정적 탐지 가능 | 놓침 | nunjucks.renderString(입력) SSTI 규칙 없음 |
| NE-13 | 세션 id가 uid_123·현재 시각 (Session fixation·Insufficient randomness) | `src/server.js:44` | CWE-330 | A04:2025 | 정적 탐지 가능 | 놓침 | 세션 id 생성 함수의 예측 가능한 값 규칙 없음 |
| NE-14 | 세션 쿠키 httpOnly·secure 끔 | `src/server.js:55` | CWE-1004 | A02:2025 | 정적 탐지 가능 | 놓침 | express-session 옵션의 httpOnly·secure false를 쿠키 설정으로 보지 않음 |
| NE-15 | 비밀번호를 md5로 저장 (Insufficient computational effort) | `src/router/routes/frontend.js:79` | CWE-916 | A04:2025 | 정적 탐지 가능 | 놓침 | md5 패키지 함수(md5(...))를 약한 해시로 보지 않음 (crypto.createHash만 봄) |
| NE-21 | GET 로그인이 비밀번호를 쿼리로 (Credentials in URL) | `src/router/routes/frontend.js:110` | CWE-598 | A06:2025 | 정적 탐지 가능 | 놓침 | GET 쿼리로 비밀번호 받기 규칙 없음 |
| NE-22 | console.log(req.session) 남은 디버그 코드 | `src/router/routes/frontend.js:13` | CWE-532 | A09:2025 | 정적 탐지 가능 | 놓침 | 로그에 세션 기록 규칙 없음 |
| NE-23 | 이메일 검증 정규식 ReDoS | `src/router/routes/user.js:89` | CWE-1333 | - | 정적 탐지 가능 | 놓침 | ReDoS 규칙 없음 |
| NE-24 | 보안 헤더 없음 (Click Jacking) | `src/server.js` | CWE-1021 | A06:2025 | 정적 탐지 가능 | 놓침 | 보안 헤더(helmet) 검사 없음 |
| NE-25 | /v1/admin/users가 위조 가능한 JWT의 역할만 믿음 (Authorization bypass) | `src/router/routes/user.js:15` | CWE-285 | A01:2025 | 업무 로직 | 업무 로직 |  |
| NE-26 | OTP 검증 우회·시드를 URL로 (Insecure OTP/2FA) | `src/router/routes/user.js:381` | CWE-287 | A07:2025 | 업무 로직 | 업무 로직 |  |
| NE-27 | 로그인 실패 문구로 사용자 열거 | `src/router/routes/user.js:283` | CWE-204 | - | 업무 로직 | 업무 로직 |  |
| NE-28 | 비밀번호 강도 검사 없음 | `src/router/routes/user.js:81` | CWE-521 | A07:2025 | 업무 로직 | 업무 로직 |  |
| NE-29 | GET으로 상태를 바꾸는 '좋아요' (CSRF) | `src/router/routes/user.js:118` | CWE-352 | A01:2025 | 업무 로직 | 업무 로직 |  |
| NE-30 | 주문 목록이 사용자 정보까지 (Excessive data exposure) | `src/router/routes/order.js:12` | CWE-200 | A01:2025 | 업무 로직 | 업무 로직 |  |
| NE-32 | 로그·감시 부족 (Insufficient Logging & Monitoring) | - | CWE-778 | A09:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |
| NE-31 | 취약한 의존성 (Vulnerable and Outdated Components) | `package.json` | CWE-1104 | A03:2025 | 지원 범위 밖 | 지원 범위 밖 |  |

## 정답지 밖 발견 판정

| 판정 | 규칙 | 개수 | 예 | 이유 |
|---|---|---|---|---|
| 실제 문제 | authz-idor | 1 | `src/router/routes/user.js:381` | OTP 검증이 경로의 :id 사용자 대상, 세션 사용자 확인 없음 (NE-26과 같은 곳) |
| 실제 문제 | git-hygiene | 1 | `.gitignore:0` | .gitignore에 .env·키 파일 패턴 없음 |
| 오탐 | authz-no-auth-write | 1 | `src/router/routes/user.js:81` | POST /v1/user/ 회원가입은 원래 로그인 전에 쓰는 공개 라우트 |
| 오탐 | inject-open-redirect | 1 | `src/router/routes/user.js:145` | "/beer?user=..."로 시작하는 같은 사이트 경로 (외부로 못 보냄) |
| 예제·테스트 | secret-hardcoded | 1 | `populate.sh:33` | 예시 curl의 Bearer 토큰 |
