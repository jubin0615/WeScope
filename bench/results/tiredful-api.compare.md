# tiredful-api 비교 결과

- 커밋 `0134124496b3c4f1b969e51a24fd8a059104fb98` · 검사한 파일 123개 · 걸린 시간 41.1초
- 정적 탐지 가능 항목 3개 중 2개 찾음 (탐지율 67%); 챌린지·실습 근거 항목만 보면 3개 중 2개
- We-Scope 발견 10개 = 정답지 일치 3 + 정답지 밖 실제 문제 6 + 오탐 1 + 예제·테스트 코드 0 → 정밀도 90% (예제·테스트까지 오탐으로 치면 90%)

## 정답지 항목

| id | 취약점 | 위치 | CWE | OWASP 2025 | 구분 | 결과 | 근거·이유 |
|---|---|---|---|---|---|---|---|
| TA-02 | 성적표를 base64 id만으로 조회 (IDOR) | `Tiredful-API/exams/views.py:38` | CWE-639 | A01:2025 | 정적 탐지 가능 | 찾음 | authz-idor views.py:38 |
| TA-05 | 건강 기록 조회 SQL 문자열 결합 | `Tiredful-API/health/views.py:46` | CWE-89 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-sql views.py:47, inject-sql views.py:57 |
| TA-01 | ISBN이 대문자면 traceback을 응답에 (정보 노출) | `Tiredful-API/library/views.py:33` | CWE-209 | A10:2025 | 정적 탐지 가능 | 놓침 | traceback.format_exception을 Response로 돌려주는 것을 오류 노출로 보지 않음 (str(e)만 봄) |
| TA-03 | 글 삭제를 누구에게나 허용하고 IsAdmin 요청 헤더를 믿음 (접근 통제) | `Tiredful-API/blog/views.py:56` | CWE-285 | A01:2025 | 업무 로직 | 업무 로직 |  |
| TA-04 | PNR 조회 속도 제한 우회 (Throttling) | `Tiredful-API/trains/views.py:36` | CWE-307 | A07:2025 | 업무 로직 | 업무 로직 |  |
| TA-06 | 광고 글 저장 시 HTML 검증 없음 (저장형 XSS, 출력하는 화면은 저장소 밖 클라이언트) | `Tiredful-API/advertisements/views.py:48` | CWE-79 | A05:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |

## 정답지 밖 발견 판정

| 판정 | 규칙 | 개수 | 예 | 이유 |
|---|---|---|---|---|
| 실제 문제 | secret-hardcoded | 1 | `Tiredful-API/Tiredful_API/settings.py:33` | Django SECRET_KEY 하드코딩 |
| 실제 문제 | git-hygiene | 1 | `.gitignore:0` | .gitignore에 .env·키 파일 패턴 없음 |
| 실제 문제 | config-cookie-flags | 1 | `Tiredful-API/Tiredful_API/settings.py:0` | SESSION_COOKIE_SECURE·CSRF_COOKIE_SECURE 설정 없음 |
| 실제 문제 | config-debug | 1 | `Tiredful-API/Tiredful_API/settings.py:36` | DEBUG = True |
| 실제 문제 | config-allowed-hosts | 1 | `Tiredful-API/Tiredful_API/settings.py:38` | ALLOWED_HOSTS = ['*'] |
| 실제 문제 | secret-data-file | 1 | `Tiredful-API/db.sqlite3:0` | 커밋된 db.sqlite3 (사용자·토큰 데이터) |
| 오탐 | authz-idor | 1 | `Tiredful-API/library/views.py:26` | 공개 도서 정보를 ISBN으로 조회 (소유자 개념 없음) |
