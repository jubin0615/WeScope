# vampi 비교 결과

- 커밋 `f16052dce83f05847133ec98f01c5193a41de7d8` · 검사한 파일 22개 · 걸린 시간 6.3초
- 정적 탐지 가능 항목 6개 중 1개 찾음 (탐지율 17%); 챌린지·실습 근거 항목만 보면 6개 중 1개
- We-Scope 발견 5개 = 정답지 일치 1 + 정답지 밖 실제 문제 2 + 오탐 1 + 예제·테스트 코드 1 → 정밀도 75% (예제·테스트까지 오탐으로 치면 60%)

## 정답지 항목

| id | 취약점 | 위치 | CWE | OWASP 2025 | 구분 | 결과 | 근거·이유 |
|---|---|---|---|---|---|---|---|
| VA-09 | JWT 서명 키가 'random' | `config.py:13` | CWE-321 | A04:2025 | 정적 탐지 가능 | 찾음 | config-weak-secret config.py:13 |
| VA-01 | 사용자 조회 SQL을 f-string으로 (username은 경로 인자) | `models/user_model.py:72` | CWE-89 | A05:2025 | 정적 탐지 가능 | 놓침 | 입력 출처가 request가 아니라 함수 인자 (connexion이 경로 인자를 넘기고, 다른 파일의 모델 함수에서 쿼리를 만듦) |
| VA-02 | 남의 비밀번호 변경 (경로의 username을 그대로 조회·수정) | `api_views/users.py:186` | CWE-639 | A01:2025 | 정적 탐지 가능 | 놓침 | connexion(OpenAPI 명세)으로 연결한 라우트를 인식하지 못함 |
| VA-03 | 책 조회가 제목만으로 (소유자 확인 없음, BOLA) | `api_views/books.py:50` | CWE-639 | A01:2025 | 정적 탐지 가능 | 놓침 | connexion(OpenAPI 명세)으로 연결한 라우트를 인식하지 못함 |
| VA-05 | /users/v1/_debug가 인증 없이 비밀번호까지 노출 | `api_views/users.py:24` | CWE-200 | A01:2025 | 정적 탐지 가능 | 놓침 | connexion(OpenAPI 명세)으로 연결한 라우트를 인식하지 못함 |
| VA-07 | 이메일 검증 정규식 ReDoS | `api_views/users.py:143` | CWE-1333 | - | 정적 탐지 가능 | 놓침 | ReDoS 규칙 없음 |
| VA-04 | 회원가입 요청의 admin 필드를 그대로 (대량 할당) | `api_views/users.py:60` | CWE-915 | A08:2025 | 업무 로직 | 업무 로직 |  |
| VA-06 | 로그인 실패 문구로 사용자·비밀번호 열거 | `api_views/users.py:101` | CWE-204 | - | 업무 로직 | 업무 로직 |  |
| VA-08 | 로그인 시도·요청 수 제한 없음 | `api_views/users.py:90` | CWE-307 | A07:2025 | 업무 로직 | 업무 로직 |  |

## 정답지 밖 발견 판정

| 판정 | 규칙 | 개수 | 예 | 이유 |
|---|---|---|---|---|
| 실제 문제 | git-hygiene | 1 | `.gitignore:0` | .gitignore에 .env·키 파일 패턴 없음 |
| 실제 문제 | config-debug | 1 | `app.py:17` | app.run(debug=True) |
| 오탐 | secret-hardcoded | 1 | `api_views/users.py:199` | 응답 메시지 'Password': 'Updated.' (키 이름에 password가 있어 값으로 봄) |
| 예제·테스트 | secret-hardcoded | 1 | `openapi_specs/openapi3.yml:193` | API 문서의 예시 토큰 |
