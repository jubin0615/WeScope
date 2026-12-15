# vulnerable-python 비교 결과

- 커밋 `5e2e2b1874d4626f2ff3d09e29c9af52a9b6c476` · 검사한 파일 48개 · 걸린 시간 6.5초
- 정적 탐지 가능 항목 28개 중 17개 찾음 (탐지율 61%); 챌린지·실습 근거 항목만 보면 28개 중 17개
- We-Scope 발견 32개 = 정답지 일치 20 + 정답지 밖 실제 문제 6 + 오탐 6 + 예제·테스트 코드 0 → 정밀도 81% (예제·테스트까지 오탐으로 치면 81%)

## 정답지 항목

| id | 취약점 | 위치 | CWE | OWASP 2025 | 구분 | 결과 | 근거·이유 |
|---|---|---|---|---|---|---|---|
| VP-01 | /sqli 문자열 결합 SQL | `app.py:178` | CWE-89 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-sql app.py:178 |
| VP-02 | /cmd os.system | `app.py:194` | CWE-78 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-command app.py:194 |
| VP-03 | /cmd-subprocess shell=True | `app.py:207` | CWE-78 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-command app.py:207 |
| VP-04 | /eval eval | `app.py:220` | CWE-95 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-code app.py:220 |
| VP-05 | /exec exec | `app.py:232` | CWE-95 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-code app.py:232 |
| VP-06 | /pickle pickle.loads | `app.py:243` | CWE-502 | A08:2025 | 정적 탐지 가능 | 찾음 | inject-deserialize app.py:243 |
| VP-07 | /marshal marshal.loads | `app.py:254` | CWE-502 | A08:2025 | 정적 탐지 가능 | 찾음 | inject-deserialize app.py:254 |
| VP-08 | /path 경로 조작 | `app.py:269` | CWE-22 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-path app.py:269 |
| VP-09 | /ssrf urlopen | `app.py:283` | CWE-918 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-ssrf app.py:283 |
| VP-15 | /mkfifo 입력 경로 | `app.py:385` | CWE-22 | A01:2025 | 정적 탐지 가능 | 찾음 | inject-path app.py:387 |
| VP-21 | /credential-exfil·logging 하드코딩 자격 증명 | `demo_credentials.py:40` | CWE-798 | A07:2025 | 정적 탐지 가능 | 찾음 | secret-hardcoded demo_credentials.py:40, secret-hardcoded demo_credentials.py:43, secret-hardcoded demo_credentials.py:48, secret-hardcoded demo_credentials.py:52 |
| VP-25 | /source/tls-unverified 인증서 검증 끔 | `app.py:627` | CWE-295 | A07:2025 | 정적 탐지 가능 | 찾음 | config-tls-verify-off app.py:629 |
| VP-29 | /adapter/mark-safe Markup(입력) | `app.py:1369` | CWE-79 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-xss app.py:1369 |
| VP-30 | /adapter/yaml UnsafeLoader | `app.py:1389` | CWE-502 | A08:2025 | 정적 탐지 가능 | 찾음 | inject-deserialize app.py:1389 |
| VP-31 | /adapter/jwt 서명 검증 끔 | `app.py:1413` | CWE-347 | A04:2025 | 정적 탐지 가능 | 찾음 | authz-jwt-no-verify app.py:1413 |
| VP-32 | /adapter/sqlalchemy text()에 문자열 결합 | `app.py:1436` | CWE-89 | A05:2025 | 정적 탐지 가능 | 찾음 | inject-sql app.py:1436 |
| VP-33 | /adapter/mongo $where에 입력 | `app.py:1461` | CWE-943 | - | 정적 탐지 가능 | 찾음 | inject-nosql app.py:1461 |
| VP-10 | /xxe 요청 본문을 XML 파싱 | `app.py:306` | CWE-611 | A02:2025 | 정적 탐지 가능 | 놓침 | inject-xxe는 외부 엔터티를 켜는 파서 옵션만 봄 — 표준 ElementTree는 외부 엔터티를 받지 않아 코드에 근거가 없음 (README가 취약점으로 둠) |
| VP-11 | /redos 입력을 정규식 패턴으로 | `app.py:329` | CWE-1333 | - | 정적 탐지 가능 | 놓침 | ReDoS 규칙 없음 |
| VP-12 | /csv 수식 주입 | `app.py:342` | CWE-1236 | - | 정적 탐지 가능 | 놓침 | CSV 수식 주입 규칙 없음 |
| VP-13 | /format 입력을 str.format 템플릿으로 (비밀값 유출) | `app.py:355` | CWE-134 | - | 정적 탐지 가능 | 놓침 | format 문자열 주입 규칙 없음 |
| VP-14 | /import 입력으로 모듈 import | `app.py:370` | CWE-470 | A05:2025 | 정적 탐지 가능 | 놓침 | importlib.import_module을 코드 실행 sink로 보지 않음 |
| VP-16 | /ctypes 입력으로 네이티브 라이브러리 로드 | `app.py:401` | CWE-114 | A05:2025 | 정적 탐지 가능 | 놓침 | ctypes.CDLL을 sink로 보지 않음 |
| VP-20 | /weak-random 예측 가능한 토큰 (random.getrandbits) | `app.py:522` | CWE-338 | A04:2025 | 정적 탐지 가능 | 놓침 | 예측 가능한 난수 규칙 없음 |
| VP-22 | /credential-logging 토큰을 로그에 | `app.py:563` | CWE-532 | A09:2025 | 정적 탐지 가능 | 놓침 | 로그에 비밀값 기록 규칙 없음 |
| VP-24 | /log-forging 입력을 그대로 로그에 | `app.py:598` | CWE-117 | A09:2025 | 정적 탐지 가능 | 놓침 | 로그 위조 규칙 없음 |
| VP-28 | /adapter/jinja2 입력을 템플릿 소스로 (SSTI) | `app.py:1348` | CWE-1336 | - | 정적 탐지 가능 | 놓침 | jinja2 from_string(입력) SSTI 규칙 없음 |
| VP-34 | /adapter/redis 입력을 Lua 스크립트로 eval | `app.py:1491` | CWE-94 | A05:2025 | 정적 탐지 가능 | 놓침 | redis eval을 sink로 보지 않음 |
| VP-17 | /source/file 파일 내용으로 SQL | `app.py:424` | CWE-89 | A05:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |
| VP-18 | /source/env 환경변수로 명령 | `app.py:441` | CWE-78 | A05:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |
| VP-19 | /source/foreign 다른 사용자가 쓸 수 있는 모듈 로드 | `app.py:456` | CWE-829 | A08:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |
| VP-23 | /secret-disclosure 환경변수 비밀값을 소켓으로 | `app.py:584` | CWE-200 | A01:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |
| VP-26 | /source/shadow-import 쓰기 가능한 경로의 같은 이름 모듈 | `app.py:670` | CWE-427 | A08:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |
| VP-27 | /foreign/* 다른 사용자 소유 파일의 코드·데이터 로드 | `app.py:743` | CWE-829 | A08:2025 | 정적 불가(런타임·OSINT) | 정적 불가(런타임·OSINT) |  |

## 정답지 밖 발견 판정

| 판정 | 규칙 | 개수 | 예 | 이유 |
|---|---|---|---|---|
| 실제 문제 | inject-code | 2 | `app.py:1140` | /foreign/untrusted/socket: 소켓에서 받은 코드를 eval·exec |
| 실제 문제 | git-hygiene | 1 | `.gitignore:0` | .gitignore에 .env·키 파일 패턴 없음 |
| 실제 문제 | secret-hardcoded | 1 | `app.py:79` | APP_SECRETS의 sk- 키 (README: /format이 이 값을 유출) |
| 실제 문제 | config-error-exposure | 1 | `app.py:1696` | OSError 문구에 서버 파일 경로가 들어감 |
| 실제 문제 | config-error-exposure | 1 | `foreign_lab.py:117` | OSError 문구(경로)를 응답에 |
| 오탐 | config-error-exposure | 3 | `app.py:1640` | /safe/*의 입력 검증·파서 오류 문구 (내부 정보 아님) |
| 오탐 | inject-nosql | 1 | `app.py:1467` | /adapter/mongo가 응답 JSON에 쓴 {"$where": where} 사전, 쿼리가 아님 (실제 sink는 1461줄) |
| 오탐 | inject-path | 1 | `app.py:1693` | /safe/path: 고정 표(dict)에서 고른 상수 경로만 open (dict.get을 입력 전달로 봄) |
| 오탐 | inject-ssrf | 1 | `app.py:1715` | /safe/ssrf: 호스트 허용 목록 확인 뒤에만 요청 (허용 목록 검사를 막는 코드로 알아보지 못함) |
