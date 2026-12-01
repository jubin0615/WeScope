# faultshop 비교 결과

- 커밋 `a5bc2aafa18bc12813f1849cd8b012a7aee70632` · 검사한 파일 37개 · 걸린 시간 6.0초
- 정적 탐지 가능 항목 18개 중 16개 찾음 (탐지율 89%); 챌린지·실습 근거 항목만 보면 15개 중 13개
- We-Scope 발견 31개 = 정답지 일치 18 + 정답지 밖 실제 문제 6 + 오탐 7 + 예제·테스트 코드 0 → 정밀도 77% (예제·테스트까지 오탐으로 치면 77%)

## 정답지 항목

| id | 취약점 | 위치 | CWE | OWASP 2025 | 구분 | 결과 | 근거·이유 |
|---|---|---|---|---|---|---|---|
| FS-01 | 로그인 SQL 문자열 결합 | `app.py:101` | CWE-89 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-sql app.py:109 |
| FS-02 | 검색어 반사형 XSS ({{ query | safe }}) | `templates/search.html:6` | CWE-79 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-xss-template search.html:20, inject-xss-template search.html:6 |
| FS-03 | 리뷰 저장형 XSS ({{ r.content | safe }}) | `templates/product.html:29` | CWE-79 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-xss-template product.html:29 |
| FS-04 | 주문 상세가 order_id만으로 (IDOR) | `app.py:195` | CWE-639 | A01:2025 | 정적 탐지 가능 | 찾음 | authz-idor app.py:195 |
| FS-05 | 송장 다운로드 경로 조작 | `app.py:256` | CWE-22 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-path app.py:259 |
| FS-06 | 관리자 도구 명령 주입 | `app.py:331` | CWE-78 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-command app.py:339 |
| FS-07 | CSRF 토큰 없음 + 세션 쿠키 SameSite None | `app.py:276` | CWE-352 | A01:2025 | 정적 탐지 가능 | 찾음 | config-cookie-flags app.py:9 |
| FS-08 | 재설정 토큰이 MD5(이름+시각) | `app.py:148` | CWE-640 | A07:2025 | 정적 탐지 가능 | 찾음 | config-weak-hash app.py:149 |
| FS-09 | JWT 서명 검증 끔 | `app.py:372` | CWE-347 | A04:2025 | 정적 탐지 가능 | 찾음 | authz-jwt-no-verify app.py:373 |
| FS-11 | URL 미리보기 SSRF | `app.py:423` | CWE-918 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-ssrf app.py:424 |
| FS-12 | 업로드 파일 형식·이름 검사 없음 | `app.py:234` | CWE-434 | A06:2025 | 정적 탐지 가능 | 찾음 | inject-upload app.py:236 |
| FS-17 | debug=True | `app.py:467` | CWE-489 | A02:2025 | 정적 탐지 가능 | 찾음 | config-debug app.py:467 |
| FS-18 | /api/admin/users가 토큰 유무만 확인 (역할 확인 없음) | `app.py:404` | CWE-285 | A01:2025 | 정적 탐지 가능 | 찾음 | authz-admin-route app.py:404 |
| FS-19 | 하드코딩한 약한 secret_key | `app.py:7` | CWE-321 | A04:2025 | 정적 탐지 가능 | 찾음 | config-weak-secret app.py:7 |
| FS-20 | 약한 JWT 비밀키 'secret' | `app.py:11` | CWE-321 | A04:2025 | 정적 탐지 가능 | 찾음 | config-weak-secret app.py:11 |
| FS-21 | 세션 쿠키 HttpOnly·Secure 끔 | `app.py:8` | CWE-1004 | A02:2025 | 정적 탐지 가능 | 찾음 | config-cookie-flags app.py:10, config-cookie-flags app.py:8 |
| FS-14 | /api/users가 인증 없이 비밀번호까지 반환 | `app.py:396` | CWE-306 | A07:2025 | 정적 탐지 가능 | 놓침 | 경로에 admin이 없는 조회 라우트는 '인증 없는 민감 정보 조회'로 보지 않음 (규칙 없음) |
| FS-16 | 보안 헤더 없음 | `app.py:51` | CWE-693 | A06:2025 | 정적 탐지 가능 | 놓침 | 보안 헤더 검사 없음 |
| FS-10 | API 회원가입이 role을 그대로 (대량 할당) | `app.py:384` | CWE-915 | A08:2025 | 업무 로직 | 업무 로직 |  |
| FS-13 | API 로그인 시도 제한 없음 | `app.py:352` | CWE-307 | A07:2025 | 업무 로직 | 업무 로직 |  |
| FS-15 | 비밀번호·카드 번호 평문 저장 | `app.py:130` | CWE-256 | A06:2025 | 업무 로직 | 업무 로직 |  |

## 정답지 밖 발견 판정

| 판정 | 규칙 | 개수 | 예 | 이유 |
|---|---|---|---|---|
| 실제 문제 | config-error-exposure | 3 | `app.py:264` | 예외 문구 str(e)를 응답에 |
| 실제 문제 | authz-no-auth-write | 1 | `app.py:443` | /setup이 인증 없이 실습 DB를 초기화 |
| 실제 문제 | config-default-credential | 1 | `init_db.py:57` | 시드 계정 admin/admin123 |
| 실제 문제 | git-hygiene | 1 | `.gitignore:0` | .gitignore에 .env·키 파일 패턴 없음 |
| 오탐 | authz-admin-route | 2 | `app.py:311` | 함수 안의 session role != 'admin' 확인을 관리자 확인으로 알아보지 못함 |
| 오탐 | inject-xss-template | 2 | `templates/product.html:28` | HTML 주석 <!-- ... |safe filter --> 안의 글자 |
| 오탐 | authz-no-auth-write | 1 | `app.py:141` | 비밀번호 재설정 요청은 원래 로그인 전에 쓰는 공개 흐름 |
| 오탐 | authz-no-auth-write | 1 | `app.py:164` | 재설정 확인은 토큰으로 확인하는 공개 흐름 (토큰이 약한 건 FS-08) |
| 오탐 | authz-no-auth-write | 1 | `app.py:226` | 함수 첫 줄의 `if not session.get('user'): redirect`를 인증 확인으로 알아보지 못함 |
