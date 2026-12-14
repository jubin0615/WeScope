# dvna 비교 결과

- 커밋 `9ba473add536f66ac9007966acb2a775dd31277a` · 검사한 파일 149개 · 걸린 시간 7.5초
- 정적 탐지 가능 항목 13개 중 10개 찾음 (탐지율 77%); 챌린지·실습 근거 항목만 보면 13개 중 10개
- We-Scope 발견 17개 = 정답지 일치 15 + 정답지 밖 실제 문제 2 + 오탐 0 + 예제·테스트 코드 0 → 정밀도 100% (예제·테스트까지 오탐으로 치면 100%)

## 정답지 항목

| id | 취약점 | 위치 | CWE | OWASP 2025 | 구분 | 결과 | 근거·이유 |
|---|---|---|---|---|---|---|---|
| DN-01 | 사용자 검색 SQL 문자열 결합 (A1) | `core/appHandler.js:10` | CWE-89 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-sql appHandler.js:11 |
| DN-02 | ping 명령 주입 (A1) | `core/appHandler.js:39` | CWE-78 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-command appHandler.js:39 |
| DN-03 | 비밀번호 재설정 토큰이 md5(login) (A2) | `core/authHandler.js:49` | CWE-640 | A07:2025 | 정적 탐지 가능 | 찾음 | config-weak-hash authHandler.js:78 |
| DN-04 | 세션 비밀키 'keyboard cat' (A2) | `server.js:23` | CWE-321 | A04:2025 | 정적 탐지 가능 | 찾음 | config-weak-secret server.js:23 |
| DN-07 | 상품 XML 업로드를 noent:true로 파싱 (A4 XXE) | `core/appHandler.js:235` | CWE-611 | A02:2025 | 정적 탐지 가능 | 찾음 | inject-xxe appHandler.js:235 |
| DN-08 | 관리자 사용자 API가 로그인만 확인 (A5) | `routes/app.js:42` | CWE-285 | A01:2025 | 정적 탐지 가능 | 찾음 | authz-admin-route app.js:42, authz-admin-route app.js:44 |
| DN-12 | 검색어를 <%- %>로 출력 (A7 반사형 XSS) | `views/app/products.ejs:20` | CWE-79 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-xss-template products.ejs:20 |
| DN-13 | 상품 목록을 <%- %>로 출력 (A7 저장형 XSS) | `views/app/products.ejs:49` | CWE-79 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-xss-template products.ejs:49, inject-xss-template products.ejs:50, inject-xss-template products.ejs:51, inject-xss-template products.ejs:52, inject-xss-template products.ejs:53 |
| DN-15 | 상품 일괄 등록 node-serialize unserialize (A8) | `core/appHandler.js:218` | CWE-502 | A08:2025 | 정적 탐지 가능 | 찾음 | inject-deserialize appHandler.js:218 |
| DN-19 | /redirect?url 오픈 리다이렉트 (A10:2013) | `core/appHandler.js:186` | CWE-601 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-open-redirect appHandler.js:188 |
| DN-09 | 사용자 수정이 req.body.id 그대로 (A5 IDOR) | `core/appHandler.js:144` | CWE-639 | A01:2025 | 정적 탐지 가능 | 놓침 | 다른 파일의 핸들러(appHandler.userEditSubmit)에서 req.body.id로 조회하는 것을 IDOR로 잇지 못함 |
| DN-11 | X-Powered-By 헤더 그대로 (A6) | `server.js` | CWE-200 | A01:2025 | 정적 탐지 가능 | 놓침 | X-Powered-By·보안 헤더 검사 없음 |
| DN-14 | 사용자 목록 innerHTML (A7 DOM XSS) | `views/app/adminusers.ejs:40` | CWE-79 | A05:2025 | 정적 탐지 가능 | 놓침 | .ejs 파일 안의 <script> innerHTML은 JS로 검사하지 않음 |
| DN-05 | 사용자 API가 비밀번호 해시까지 반환 (A3) | `core/appHandler.js:206` | CWE-200 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DN-06 | Sequelize 기본 로깅으로 쿼리 속 민감 정보 기록 (A3) | `models/index.js:12` | CWE-532 | A09:2025 | 업무 로직 | 업무 로직 |  |
| DN-18 | 상품·사용자 수정 CSRF (A8:2013) | `routes/app.js:56` | CWE-352 | A01:2025 | 업무 로직 | 업무 로직 |  |
| DN-10 | 계산기 오류 시 스택 트레이스 노출 (A6) | `core/appHandler.js:197` | CWE-209 | A10:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |
| DN-17 | 로그·감시 부족 (A10) | - | CWE-778 | A09:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |
| DN-16 | 취약한 mathjs 버전의 eval (A9) | `package.json` | CWE-1104 | A03:2025 | 지원 범위 밖 | 지원 범위 밖 |  |

## 정답지 밖 발견 판정

| 판정 | 규칙 | 개수 | 예 | 이유 |
|---|---|---|---|---|
| 실제 문제 | git-hygiene | 1 | `.gitignore:0` | .gitignore에 .env·키 파일 패턴 없음 |
| 실제 문제 | config-cookie-flags | 1 | `server.js:23` | express-session 쿠키에 secure·httpOnly 설정 없음 |
