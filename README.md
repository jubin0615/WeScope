<p align="center">
  <img src="docs/assets/wescope-banner.svg" alt="WeScope — 내가 만든 웹앱을 코드부터 운영까지 지키는 로컬 보안 도구" width="100%">
</p>

**내가 만든 웹앱을 코드 → 배포된 사이트 → 운영 로그까지 이어서 지키는 로컬 보안 도구입니다. 위험을 내 PC에서 찾고, 왜 위험한지와 어떻게 고치는지를 한국어로 알려 줍니다.**

We-Scope는 세 가지를 한 대시보드에서 합니다.

- **코드 검사** — 저장소를 정적 분석해 비밀값 노출·입력값 주입·인증·인가 누락·위험한 기본값을 찾습니다. 발견은 **OWASP Top 10:2025** 기준으로 분류하고 규칙마다 **CWE·OWASP ASVS 5.0** 근거를 붙입니다.
- **사이트 점검** — 배포된 사이트에 GET·HEAD 요청만 보내 헤더·노출 파일·디버그 화면·번들 속 키처럼 코드에 없는 배포 환경 문제를 찾습니다.
- **로그 관제** — SSH로 접속할 수 있는 내 서버의 nginx·auth·ModSecurity 로그를 읽어 공격 시도를 찾고, 공격이 들어온 경로를 코드 위치와 이미 잡힌 코드 발견까지 이어 줍니다.

사용자 본인의 ChatGPT 구독을 연결하면, 고른 위험에 **로컬에서 적용·문법·재검사까지 확인한 수정안(diff)** 을 만들어 줍니다.

```bash
git clone https://github.com/jubin0615/WeScope.git
cd WeScope
pip install -e .
wescope
```

> **검사·점검·관제는 내 PC에서만 실행됩니다.** ChatGPT를 연결하고 [수정안 만들기]를 누를 때만 그 위험이 있는 파일(비밀값은 가림)이 내 ChatGPT 계정으로 전송됩니다. 저장소 전체와 `.env`, 수집한 로그는 보내지 않습니다.

---

## 목차

- [원칙](#원칙)
- [주요 기능](#주요-기능)
- [보안 표준 매핑 / 탐지 패턴](#보안-표준-매핑--탐지-패턴)
- [사용법](#사용법)
- [동작 원리](#동작-원리)
- [보안·개인정보 원칙](#보안개인정보-원칙)
- [지원 범위와 한계](#지원-범위와-한계)
- [기술 스택](#기술-스택)
- [개발·테스트](#개발테스트)
- [문서](#문서)

---

## 원칙

- **명령어는 하나, 나머지는 대시보드에서** — 설치한 뒤에는 터미널에 `wescope` 한 단어만 입력합니다. 프로젝트 연결·검사·결과 확인·보고서·설정은 전부 브라우저 대시보드에서 합니다.
- **찾는 것은 정적 분석, 고치는 것은 ChatGPT** — 위험은 정적 분석이 누구에게나 같은 기준으로 찾습니다. ChatGPT는 사용자가 고른 위험의 수정안만 만들고 검증합니다. 발견을 더하거나 지우거나 분류를 바꾸지 않습니다.
- **수정안이 핵심 산출물입니다** — 경고만 주지 않습니다. 모든 위험에 수정 방법을 주고, AI 코딩 도구에 그대로 붙여 넣을 수 있는 수정 요청 프롬프트를 만들어 줍니다.
- **We-Scope는 공격하지 않습니다** — 사이트 점검은 공격 문자열 없이 GET으로 읽어 보기만 합니다. 배포도 하지 않습니다. 배포는 사용자가 하고, We-Scope는 배포된 것을 지켜봅니다.
- **본 것과 판단을 나눕니다** — 응답 코드 하나로 "유출됨"·"막힘"을 확정하지 않습니다. 관측한 요청·응답·로그 줄과, 그로부터 내린 판단(시도 / 성공 의심 / 확인됨)을 따로 보여 줍니다.
- **결과는 "후보"입니다** — 안전을 보증하지 않습니다. 검사하지 못한 영역과 관제하지 못하는 공격은 "발견 없음"과 구분해 "검사 안 함·관제하지 않음"으로 정직하게 표시합니다.

---

## 주요 기능

### 1. 실행부터 결과까지 대시보드 하나로

| 순간 | 동작 |
|---|---|
| `wescope` 입력 | `127.0.0.1`에 로컬 서버를 띄우고, 접속 티켓이 붙은 주소로 기본 브라우저를 엽니다 |
| 이미 실행 중일 때 다시 입력 | 새 서버를 띄우지 않고 열려 있는 대시보드를 다시 엽니다 |
| 시작 화면 | 프로젝트가 없으면 **프로젝트 폴더 경로** 또는 **GitHub 주소**를 입력하는 칸만 보입니다 |
| 검사 | 연결하면 바로 첫 검사를 하고, 이후에는 **[다시 스캔]** 또는 **커밋할 때마다 자동 검사**로 다시 봅니다 |

| 입력 | 검사 대상 |
|---|---|
| **프로젝트 폴더 경로** (Git 저장소여도, 아니어도 됨) | 폴더의 현재 파일을 임시 폴더로 복사해 검사합니다. 저장하지 않은 변경까지 반영되고, 원본 폴더는 건드리지 않습니다 |
| **GitHub 주소** | We-Scope 전용 폴더에 clone한 뒤 기본 브랜치(또는 지정한 브랜치)의 최신 커밋을 검사합니다. 비공개 저장소는 PC의 git 로그인 정보를 사용합니다 |

### 2. 비밀값 노출 탐지

- **공급자 형식 키**: OpenAI·Anthropic·AWS·GitHub·GitLab·Stripe·Slack 키, Slack 웹훅, Supabase `service_role` JWT, 개인키 머리줄, DB 연결 문자열처럼 형식 자체가 증거인 값을 찾습니다. Supabase `anon` 키처럼 공개용인 키는 제외합니다.
- **인증정보 이름 변수**: `password`·`secret`·`token`·`api_key` 같은 이름의 변수에 들어간 리터럴을 찾습니다. 자리표시 값(`your-api-key`, `xxx`, `changeme` 등)과 환경변수 참조는 제외합니다.
- **파일 위치별 규칙**: 코드, 인프라·CI 설정(`docker-compose.yml`, GitHub Actions), 개발 도구 설정(`.npmrc`·`.netrc`), 문서(README의 curl 예시 등)를 나눠 판정합니다.
- **프론트엔드 노출**: `NEXT_PUBLIC_`·`VITE_` 등으로 브라우저에 실리는 비밀 이름 환경변수, 클라이언트 번들에 들어간 고권한 키를 따로 잡습니다.
- **민감 파일은 열지 않습니다**: `.env`, 서비스 계정 키, 개인키, `terraform.tfstate`, DB·로그 파일은 내용을 읽지 않고 경로와 종류만 기록합니다.
- **Git 상태로 판정합니다**: 같은 `.env`라도 커밋돼 있으면 CRITICAL, 아직 커밋 안 했지만 `.gitignore`에 없으면 한 단계 낮게, `.gitignore`로 제외돼 있으면 위험으로 보지 않습니다. Git이 아닌 폴더의 `.env`는 "공유·배포할 때 포함되지 않게 확인하세요"(Potential)로 알립니다.
- **Git 위생**: `.gitignore`가 없거나 `.env*`·`*.pem`·`*.key`·`serviceAccountKey*.json`·`*.tfstate`가 빠져 있으면 알려 줍니다.

### 3. 입력값 주입 탐지

Semgrep taint 분석으로 **요청 입력값이 위험한 함수까지 흘러가는지** 확인합니다. SQL·NoSQL 인젝션, 명령어 인젝션, 코드 인젝션(`eval`), 경로 조작, SSRF, XSS, 오픈 리다이렉트, 위험한 파일 업로드, 안전하지 않은 역직렬화, XXE를 Python·JavaScript·TypeScript에서 찾습니다. 파라미터 바인딩·`shlex.quote`·`secure_filename`·허용 목록처럼 이미 막혀 있는 경로는 잡지 않습니다.

### 4. 인증·인가와 위험한 기본값

- **라우트 분석**: Flask·FastAPI·Django(DRF 포함)·Express의 라우트를 추출해 인증 데코레이터·미들웨어·`Depends`·`before_request`·권한 클래스 같은 가드를 찾습니다. 관리자 경로의 권한 확인 누락, 인증 없는 쓰기 API, 소유자 확인 없는 객체 조회(IDOR), CSRF 보호 해제(`csrf_exempt`)를 찾습니다.
- **JWT**: 서명을 검증하지 않는 `jwt.decode`, `algorithms: ['none']`을 잡습니다.
- **설정**: `debug=True`, `ALLOWED_HOSTS = ['*']`, CORS 전체 허용(자격 증명 허용 포함), 쿠키 보안 속성 누락, 약한 서명 키, MD5·SHA-1 비밀번호 해시, TLS 검증 해제, 기본 계정, 오류·스택트레이스 노출, 실패 시 허용(fail-open), 예외 무시를 찾습니다.

### 5. 변화 추적과 커밋 자동 검사

- **발견 지문**: `규칙 + 파일 + 정규화한 코드`로 지문을 만들어, 줄이 밀려도 같은 발견으로 봅니다. 비밀값은 가린 뒤에 지문을 만들어 원문 해시도 남기지 않습니다.
- **NEW / 그대로 / FIXED**: 직전 검사와 비교해 새로 생긴 위험과 해결된 위험을 보여 줍니다.
- **커밋할 때마다 자동 검사**: 로컬 Git 폴더에 post-commit hook을 설치합니다(기본 켬, 설정에서 끔). 커밋 직후 백그라운드에서 검사해 커밋을 느리게 하지 않습니다. 기존 hook은 그대로 두고 한 줄만 덧붙입니다.
- **알림 없음**: 자동 검사가 끝나도 토스트·배너를 띄우지 않습니다. 열려 있는 대시보드가 조용히 갱신되고, 닫혀 있으면 다음에 열 때 최신 결과가 보입니다.
- **오탐 표시**: [오탐이에요]로 표시한 발견은 다음 검사부터 점수·요약에서 빠집니다. 이유와 시각이 기록되고 언제든 해제할 수 있습니다.
- **이력·여러 프로젝트**: 검사별 위험 점수와 변화, 발견 이력을 로컬 SQLite에 남깁니다(프로젝트마다 최근 코드 검사 300개). 프로젝트 여러 개를 연결해 오갈 수 있습니다.

### 6. ChatGPT 수정안 — 생성·검증

**Sign in with ChatGPT**로 사용자 본인의 구독을 씁니다. API 키도 서버 비용도 없습니다. 검사는 ChatGPT 없이 하고, 위험 후보에서 **[수정안 만들기]를 누를 때만** ChatGPT를 씁니다.

| 기능 | 내용 |
|---|---|
| **수정안 생성** | 고른 묶음에 내 코드에 바로 적용할 수 있는 diff, 파일별 변경 설명, 동작 변화, 코드 밖에서 할 일(키 폐기·재발급 등), 확인 방법을 만듭니다. 프로젝트의 프레임워크·DB 라이브러리·관례를 맥락으로 함께 보냅니다 |
| **수정안 검증** | 받은 diff를 원본이 아닌 **임시 사본**에 `git apply`로 적용하고 → 문법 검사(Python `ast`, JS·TS tree-sitter) → 같은 탐지기로 재검사해 문제가 사라졌는지, 새 문제가 생기지 않았는지 확인합니다. 실패하면 이유를 붙여 한 번 더 고치게 합니다 |
| **검증 상태 표시** | **✓ 검증됨**(적용·문법·재검사 통과) / **◐ 문법 확인**(적용·문법은 통과, 재검사로는 판단 불가) / **○ 검증 안 됨**(참고용) |
| **다른 수정안** | 마음에 들지 않으면 [다른 수정안]으로 이전 diff와 다른 방식으로 다시 만듭니다 |
| **캐시** | 코드가 안 바뀌면 이전 응답을 재사용합니다. 사용량 한도에 걸리면 그 수정안만 실패하고 검사 결과는 그대로입니다 |
| **최신 코드 기준** | 가장 최근 검사에서만 만듭니다. 검사한 뒤 발견 줄의 코드가 바뀌었으면 다시 검사하라고 알립니다 |

### 7. 결과 보기와 내려받기

| 형식 | 용도 | 방법 |
|---|---|---|
| 로컬 대시보드 | 위험 목록·상세·검증된 수정안·검사 범위 | `wescope` |
| 한국어 보고서 (Markdown) | 공유·제출용 | [보고서 내려받기] |
| 결과 JSON | 원본 결과 보관·다른 도구에 넘기기 | [결과 JSON 내려받기] |
| 수정 요청 프롬프트 | Cursor·Claude Code 같은 AI 코딩 도구에 붙여 넣어 고치기 (검증된 diff 포함, 비밀값 원문 없음) | 상세의 [수정 요청 프롬프트 복사] |
| 수정 diff | 직접 적용하기 | 상세의 [diff 복사] |

### 8. 정직한 검사 범위

검사 범위 탭은 OWASP Top 10:2025의 10개 카테고리마다 **취약 후보 / 부분 점검 / 해당 없음 / 건너뜀 / 수동 확인 필요**를 보여 줍니다. 발견이 없어도 카테고리 전체를 확인한 것은 아니므로 확인한 CWE 목록과 함께 "부분 점검"으로 적고, 탐지기가 실패하거나(예: Semgrep 미설치) 그 분류의 규칙이 없으면 "건너뜀"으로 사유를 보여 줍니다.

### 9. 배포된 사이트 점검

정적 분석은 PC의 코드 파일을 읽고, 사이트 점검은 배포된 사이트에 실제로 요청을 보내 응답을 봅니다. 코드에 없는 배포 환경 문제를 잡습니다.

| 항목 | 내용 |
|---|---|
| 확인 (12종) | HTTPS 리다이렉트, 보안 헤더, 서버 버전 노출, 쿠키 속성, 노출 파일(`.env`·`.git/HEAD`·백업), 디렉터리 목록, 디버그 화면, API 문서 공개, 관리 경로 공개, 공개 소스맵, 번들 JS 속 키, CORS |
| 요청 | GET·HEAD만, 공격 문자열 없음, 등록한 주소의 호스트·포트에만, 초당 2건, 한 번에 최대 100건 |
| 판정 | 관측(보낸 요청·상태·헤더·크기)과 판단을 나눕니다. `/.env`가 200이어도 내용이 실제 환경변수 파일일 때만 "확인됨" |
| 코드 연결 | 같은 원인의 코드 발견(예: 디버그 화면 ↔ `debug=True`, 번들 속 키 ↔ 하드코딩된 키)을 함께 보여 줍니다 |
| 시점 | [사이트 점검] 버튼, 새 배포 감지(첫 화면·배포 파일 변화), 자동 감시(하루 한 번) |

### 10. 운영 로그 관제

SSH로 접속할 수 있는 직접 운영 서버(EC2, GCP VM 등)의 로그를 We-Scope가 읽어 와서 공격 시도를 찾습니다. 서버에 프로그램을 깔지 않습니다.

| 항목 | 내용 |
|---|---|
| 가져오기 | PC의 `ssh` 프로그램으로 새로 쌓인 부분만 읽습니다. 자동 감시를 켜 두면 We-Scope가 켜져 있는 동안 정한 간격(5·10·30·60분)마다 가져오고, 꺼져 있던 동안의 로그는 켜면 한꺼번에 채웁니다. **SSH 개인키 내용은 We-Scope가 읽지도 저장하지도 않습니다** (키 파일 경로만 `ssh`에 넘기거나 `ssh-agent` 사용). 로그 읽기 전용 계정을 권장합니다 |
| 로그 | nginx·Apache 접근 로그(combined), `error.log`, `auth.log`, ModSecurity audit log(JSON, OWASP CRS 탐지만 모드) |
| 규칙 | Sigma 형식(YAML) — 주입 시도, 스캐너, 무차별 대입, 민감 파일 유출, 오류 급증, AI 기능 과다 호출, SSH 무차별 대입·낯선 로그인, 웹 방화벽 탐지 |
| 판정 | 같은 규칙·IP·경로를 한 시간 단위로 묶고, 시도 / 성공 의심 / 확인됨으로 나눕니다. We-Scope 자신의 사이트 점검·로그 가져오기는 알림에서 뺍니다 |
| 알림 | 새로 생긴 MEDIUM 이상과 관제 실패만, 대시보드 상단 바의 렌즈 캐릭터가 한 번 말합니다 (사이트를 등록한 프로젝트가 있을 때, 설정에서 끄면 문장만) |
| 차단 | 하지 않습니다. 탐지·알림까지만 하고 차단 방법을 안내합니다 |

| 공격 | 접근 로그 | + ModSecurity CRS |
|---|---|---|
| URL·쿼리 속 주입(SQL·XSS·경로·명령) | ✅ | ✅ |
| POST 본문·JSON 속 주입 | ❌ | ✅ |
| 스캐너·무차별 대입·요청 폭주 | ✅ | ✅ |
| IDOR·권한 우회·크리덴셜 스터핑 | ❌ | ❌·△ |
| SSH 무차별 대입·낯선 로그인 | `auth.log`로 ✅ | — |

### 11. 알림 ↔ 코드 연결

알림이 들어온 경로를 코드 검사의 라우트 목록과 맞춰 **핸들러 위치와 그 안의 열린 코드 발견**을 붙이고, 바로 [수정안 만들기]로 이어집니다. 서버에 배포된 커밋을 읽어 검사한 코드와 다르면 "배포된 코드와 검사한 코드가 달라요"를 표시합니다. 코드 검사·배포·사이트 점검·공격을 시각 순으로 이어 보는 타임라인도 있습니다.

---

## 보안 표준 매핑 / 탐지 패턴

We-Scope는 자체 분류를 만들지 않고 **공개된 공식 문서**만 기준으로 씁니다. 규칙마다 아래 근거가 붙고, CWE와 ASVS 항목이 둘 다 없는 규칙은 두지 않습니다.

| 기준 | 역할 | 쓰는 곳 |
|---|---|---|
| **OWASP Top 10:2025 (A01~A10)** | 분류. 규칙의 CWE를 OWASP 공식 카테고리별 CWE 목록(249개)과 대조해 **자동 부여** | 발견 배지, 보고서 순서, 검사 범위 표 |
| **CWE** (MITRE) | 규칙이 찾는 약점 하나 | 상세·보고서 |
| **OWASP ASVS 5.0.0** | 규칙이 확인하는 검증 요구사항 번호 | 상세·보고서 |
| **2025 CWE Top 25** (MITRE) | 우선순위 참고 (심각도를 바꾸지는 않음) | 상세·보고서 |

> OWASP Top 10은 인식 제고 문서이며 준수 체크리스트가 아닙니다. We-Scope는 "OWASP 준수·통과"라고 쓰지 않고 **"OWASP Top 10:2025 분류 기준 점검 범위"** 라고만 씁니다. 한 카테고리는 CWE 수십 개를 묶는데 규칙은 그중 일부만 보므로, 발견이 없어도 "검사함 · 미발견"이 아니라 **확인한 CWE 목록과 함께 "부분 점검"** 으로 보여 줍니다. 매핑할 CWE가 없는 규칙은 "OWASP Top 10 범위 밖"으로 둡니다.

### 정적 탐지 규칙 (38개)

탐지 조건은 [docs/RULES.md](docs/RULES.md)에 있습니다. 사이트 점검(12개)·로그 관제(18개) 규칙도 같은 문서에 있습니다.

규칙마다 실제로 탐지하는 로직을 기준으로 CWE를 하나 정하고, OWASP 카테고리는 그 CWE의 공식 2025 분류를 따릅니다. ASVS 항목은 그 규칙이 확인하는 OWASP ASVS 5.0.0 요구사항, Top 25는 2025 CWE Top 25 순위입니다.

| 규칙 ID | 이름 | 기본 심각도 | CWE | OWASP 2025 | ASVS 5.0.0 | Top 25 |
|---|---|---|---|---|---|---|
| **비밀값 노출** | | | | | | |
| `secret-env-file` | 환경변수 파일 노출 (Git 상태로 심각도 결정) | CRITICAL | CWE-540 | A01 | 13.3.1 | — |
| `secret-credential-file` | 인증 파일 노출 (서비스 계정·개인키·tfstate) | CRITICAL | CWE-540 | A01 | 13.3.1 | — |
| `secret-client-bundle` | 클라이언트 번들의 고권한 키 | CRITICAL | CWE-798 | A07 | 13.3.1 | — |
| `secret-hardcoded` | 하드코딩된 인증정보 | HIGH | CWE-798 | A07 | 13.3.1 | — |
| `secret-frontend-env` | 프론트엔드 환경변수 노출 (`NEXT_PUBLIC_` 등) | HIGH | CWE-200 | A01 | 13.3.1 | 20위 |
| `secret-infra-config` | 인프라·CI 설정의 하드코딩된 비밀값 | HIGH | CWE-798 | A07 | 13.3.1 | — |
| `secret-dev-tool` | 개발 도구 설정의 인증정보 (`.npmrc`·`.netrc` 등) | HIGH | CWE-798 | A07 | 13.3.1 | — |
| `secret-doc` | 문서의 하드코딩된 인증정보 | HIGH | CWE-798 | A07 | 13.3.1 | — |
| `secret-data-file` | 데이터·로그 파일 노출 | MEDIUM | CWE-538 | A01 | — | — |
| `git-hygiene` | Git 위생 (`.gitignore` 누락·미등록 패턴) | MEDIUM | — | 범위 밖 | 13.3.1 | — |
| **인증·인가 누락** | | | | | | |
| `authz-admin-route` | 관리자 경로 권한 확인 누락 | HIGH | CWE-862 | A01 | 8.2.1 | 4위 |
| `authz-idor` | IDOR (소유자 확인 없는 객체 조회) | HIGH | CWE-639 | A01 | 8.2.2 | 24위 |
| `authz-no-auth-write` | 인증 없는 쓰기 API | HIGH | CWE-306 | A07 | 8.2.1 | 21위 |
| `authz-jwt-no-verify` | JWT 서명 미검증 | HIGH | CWE-347 | A04 | 9.1.1, 9.1.2 | — |
| `authz-csrf-exempt` | CSRF 보호 해제 (`csrf_exempt`) | MEDIUM | CWE-352 | A01 | 3.5.1 | 3위 |
| **입력값 주입** | | | | | | |
| `inject-sql` | SQL 인젝션 (문자열 결합 쿼리) | HIGH | CWE-89 | A05 | 1.2.4 | 2위 |
| `inject-command` | 명령어 인젝션 (shell 실행) | HIGH | CWE-78 | A05 | 1.2.5 | 9위 |
| `inject-code` | 코드 인젝션 (`eval`·`exec`) | HIGH | CWE-94 | A05 | 1.3.2 | 10위 |
| `inject-xss` | XSS (크로스 사이트 스크립팅) | HIGH | CWE-79 | A05 | 1.2.1, 3.2.2 | 1위 |
| `inject-path` | 경로 조작 (Path Traversal) | HIGH | CWE-22 | A01 | 5.3.2 | 6위 |
| `inject-ssrf` | SSRF (서버 측 요청 위조) | HIGH | CWE-918 | A01 | 1.3.6 | 22위 |
| `inject-deserialize` | 안전하지 않은 역직렬화 (`pickle`·`yaml.load`) | HIGH | CWE-502 | A08 | 1.5.2 | 15위 |
| `inject-nosql` | NoSQL 인젝션 (MongoDB `$where`에 문자열 결합) | HIGH | CWE-943 | 범위 밖 | 1.2.4 | — |
| `inject-xxe` | XXE (외부 엔터티를 허용한 XML 파서) | HIGH | CWE-611 | A02 | 1.5.1 | — |
| `inject-xss-template` | XSS (템플릿 자동 이스케이프 해제) | MEDIUM | CWE-79 | A05 | 1.2.1 | 1위 |
| `inject-open-redirect` | 오픈 리다이렉트 | MEDIUM | CWE-601 | A01 | 3.7.2 | — |
| `inject-upload` | 위험한 파일 업로드 (파일명 미검증) | MEDIUM | CWE-434 | A06 | 5.3.2 | 12위 |
| **위험한 기본값** | | | | | | |
| `config-cors-credentials` | CORS 전체 허용 + 자격 증명 허용 | HIGH | CWE-942 | A02 | 3.4.2 | — |
| `config-weak-secret` | 약한 서명 키 (`SECRET_KEY`·`JWT_SECRET`) | HIGH | CWE-321 | A04 | 13.3.1 | — |
| `config-default-credential` | 기본 계정·비밀번호 | HIGH | CWE-1392 | A07 | 6.3.2, 13.2.3 | — |
| `config-fail-open` | 실패 시 허용 (fail-open) | HIGH | CWE-636 | A10 | 16.5.3 | — |
| `config-debug` | 디버그 모드 활성화 | MEDIUM | CWE-489 | A02 | 13.4.2 | — |
| `config-cors-wildcard` | CORS 전체 허용 | MEDIUM | CWE-942 | A02 | 3.4.2 | — |
| `config-cookie-flags` | 쿠키 보안 속성 누락 (Secure·HttpOnly·SameSite) | MEDIUM | CWE-614 | A02 | 3.3.1, 3.3.2, 3.3.4 | — |
| `config-weak-hash` | 약한 해시로 비밀번호 저장 (MD5·SHA-1) | MEDIUM | CWE-328 | A04 | 11.4.2 | — |
| `config-tls-verify-off` | TLS 인증서 검증 해제 | MEDIUM | CWE-295 | A07 | 12.3.2 | — |
| `config-error-exposure` | 오류·스택트레이스 노출 | MEDIUM | CWE-209 | A10 | 16.5.1 | — |
| `config-swallowed-exception` | 예외 무시 | LOW | CWE-390 | A10 | 16.3.4 | — |

### 언어별 탐지 패턴 (Semgrep taint 규칙)

입력값(source)은 Flask `request.*`, Flask·FastAPI 라우트 인자, Express `req.body`·`req.query`·`req.params`·`req.headers`·`req.cookies`입니다.

| 유형 | Python | JavaScript·TypeScript |
|---|---|---|
| SQL 인젝션 | `cursor.execute`·`executemany`·`executescript`, `.raw()`, `QuerySet.extra()`에 문자열 결합 쿼리 | `db.query`·`execute`·`raw`, Prisma `$queryRawUnsafe`·`$executeRawUnsafe` |
| 명령어 인젝션 | `os.system`, `os.popen`, `subprocess.*(shell=True)` | `child_process.exec`·`execSync` |
| 코드 인젝션 | `eval`, `exec` | `eval`, `new Function` |
| 경로 조작 | `open`, `send_file`, `os.remove`·`os.unlink` | `fs.readFile`·`createReadStream`·`writeFile`·`unlink` |
| SSRF | `requests.*`, `httpx.*` | `axios`, `fetch` |
| XSS | `Markup`, `Template`, 응답에 그대로 넣은 HTML | `innerHTML`·`outerHTML`·`insertAdjacentHTML`, React `dangerouslySetInnerHTML` |
| 템플릿 이스케이프 해제 | Jinja `\|safe`, `{% autoescape false %}` | Vue `v-html`, Svelte `{@html}`·`set:html` |
| 오픈 리다이렉트 | `redirect(사용자값)` | `res.redirect(사용자값)` |
| 위험한 업로드 | `secure_filename` 없이 원래 파일명으로 저장 | multer의 `originalname`을 그대로 저장 경로로 |
| 역직렬화 | `pickle`·`marshal`·`dill`·`jsonpickle`, `yaml.load`(SafeLoader 없이) | — |
| JWT 서명 미검증 | `jwt.decode(verify_signature=False)`, `algorithms=["none"]` | `jwt.decode`로만 읽기, `algorithms: ['none']` |
| 설정 (JS) | — | `cors()`·`origin: '*'`, `credentials: true`, 쿠키 `httpOnly`·`secure` 끔, 하드코딩된 세션·JWT 비밀값 |

이미 막힌 경로는 잡지 않습니다: 파라미터 바인딩, `shlex.quote`, `secure_filename`·`uuid` 파일명, `os.path.basename`, 이스케이프 함수, 대문자 허용 목록 딕셔너리(`ALLOWED_HOSTS[key]`) 등.

### 매핑 범위

- 정적 규칙 38개, **고유 CWE 30종**, 규칙마다 ASVS 5.0.0 항목 연결 (`secret-data-file`만 ASVS 항목 없음)
- OWASP Top 10:2025 중 **8개 카테고리**(A01·A02·A04·A05·A06·A07·A08·A10) 점검
- A03 Software Supply Chain Failures는 규칙이 없고, A09 Security Logging & Alerting Failures는 정적 분석으로 판단하기 어려워 점검하지 않습니다

### 심각도와 신뢰도

| 심각도 | 기준 | 예시 |
|---|---|---|
| **CRITICAL** | 즉시 악용 가능, 데이터 전체·금전 피해로 직결 | 커밋된 `.env`·클라우드 인증 파일, 클라이언트에 노출된 `service_role` 키 |
| **HIGH** | 공격 경로가 명확한 취약점 | SQL 인젝션, 관리자 API 인가 누락, 하드코딩된 API 키 |
| **MEDIUM** | 조건이 맞으면 위험, 모범 사례 위반 | `debug=True`, CORS `*`, 쿠키 속성 누락 |
| **LOW** | 방어 수준 저하 | 예외 무시 |
| **INFO** | 참고 | 보안 관련 TODO |

| 신뢰도 | 의미 |
|---|---|
| **Likely** | 같은 함수 안에서 입력 → 위험 지점 흐름을 직접 확인했습니다 |
| **Potential** | 가드·설정이 **없는 것으로 보인다**는 추정입니다. 상위 미들웨어 등은 확인하지 못했습니다 |

정적 분석 결과는 "확정(Confirmed)"으로 표시하지 않습니다.

---

## 사용법

### 필요한 것

- Python **3.11 이상**
- Git (Git 상태 판정, GitHub 주소 clone, 커밋 자동 검사에 사용)
- 최신 브라우저 (데스크톱)
- (선택) ChatGPT 구독 — [수정안 만들기]를 쓸 때

Semgrep과 tree-sitter는 We-Scope를 설치할 때 함께 설치됩니다. Semgrep 실행에 실패해도 검사는 끝까지 진행되고, 입력값 주입 영역만 "건너뜀"으로 표시됩니다.

### 설치 (처음 한 번)

```bash
git clone https://github.com/jubin0615/WeScope.git
cd WeScope
python -m venv .venv

# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -e .
```

### 실행 (이후 매번)

```bash
wescope
```

터미널에는 대시보드 주소와 "종료하려면 Ctrl+C를 누르세요."만 표시되고, 브라우저가 자동으로 열립니다. 설치 이후에는 이 명령 외에 터미널 입력이 필요하지 않습니다. 별도의 CLI 검사 명령이나 옵션은 없습니다.

### 대시보드에서 하는 일

1. **프로젝트 연결** — 시작 화면에 프로젝트 폴더 경로(예: `C:\Users\me\my-app`) 또는 GitHub 주소(`https://github.com/소유자/저장소`)를 입력하고 [검사 시작]을 누릅니다.
2. **결과 확인** — 왼쪽 위험 목록은 같은 규칙끼리 묶여 심각도 순으로 정렬됩니다. 행을 누르면 오른쪽 상세에 설명·위치·판정 정보(OWASP·CWE·ASVS·CWE Top 25·신뢰도)·수정 방법이 보입니다.
3. **거르기** — 요약 줄의 심각도 숫자(`HIGH 3`)를 누르면 그 심각도만 봅니다. 보기 탭에서 전체 · NEW · FIXED · 오탐 표시 · 검사 범위를 오갑니다.
4. **고치기** — [수정 요청 프롬프트 복사]로 AI 코딩 도구에 붙여 넣거나, ChatGPT를 연결했다면 [수정안 만들기]로 검증된 diff를 받아 [diff 복사]로 직접 적용합니다. 마음에 들지 않으면 [다른 수정안]을 누릅니다.
5. **다시 보기** — 고친 뒤 [다시 스캔]을 누르면 FIXED로 표시됩니다. 로컬 Git 폴더라면 커밋만 해도 자동으로 다시 검사합니다.
6. **내려받기** — [보고서 내려받기]로 한국어 Markdown 보고서를, [결과 JSON 내려받기]로 원본 결과를 받습니다.
7. **사이트 등록** — 사이트 점검 보기에서 사이트 주소를 등록하면 [사이트 점검]을 할 수 있습니다. SSH 접속 정보(호스트·사용자·키 파일 경로)와 로그 경로를 더하면 로그 관제와 알림·타임라인이 켜집니다. 처음 보는 서버는 호스트 키를 직접 확인한 뒤에만 접속합니다.

### 설정 창 (⚙)

| 탭 | 내용 |
|---|---|
| 이 프로젝트 | 제외할 파일·폴더(`.gitignore` 문법), 꺼 둔 규칙, 커밋 자동 검사 켜기·끄기 |
| 자동 감시 | 켜기·끄기, 로그 가져오는 간격(5·10·30·60분), 관제 캐릭터 보이기 |
| ChatGPT | 연결 상태·로그아웃, 보내는 것/보내지 않는 것 표 |
| 화면 | 테마 (시스템 / 라이트 / 다크) |
| 데이터 | 프로젝트 연결 해제 (결과와 이력이 지워지고, 원본 폴더는 그대로입니다) |

### 검사에서 빼기

다음 경로는 자동으로 제외합니다: `node_modules`, `.git`, `.venv`, `venv`, `build`, `dist`, `coverage`, `__pycache__`, `.next`, `.nuxt`, `.output`, `vendor`, `target`, `.gradle`, `.tox`, `.mypy_cache`, `.pytest_cache`, `*.min.js`, 5MB를 넘는 파일.

더 빼고 싶으면 프로젝트 루트에 `.wescopeignore`(`.gitignore` 문법)를 두거나, 설정 창 > 이 프로젝트 > 제외할 파일·폴더에 적습니다. 둘이 겹치면 대시보드 설정이 우선합니다.

### 데이터 저장 위치

모든 데이터는 사용자 PC의 `~/.wescope/`에만 저장됩니다.

| 경로 | 내용 |
|---|---|
| `history.sqlite` | 연결한 프로젝트·검사 이력·발견 이력·오탐 표시 (코드 원문 없음), 사이트·로그 이벤트·알림 (14일 보관) |
| `results/<프로젝트>/<검사>.json` | 검사·사이트 점검 결과 원본 (비밀값은 앞 4글자만 남기고 가림). 프로젝트마다 코드 검사 300개·사이트 점검 200개까지 남깁니다 |
| `repos/` | GitHub 주소로 연결한 프로젝트의 We-Scope 전용 clone |
| `config.toml` | 전역 설정 (테마·자동 감시·캐릭터) |
| `auth.json` | ChatGPT 토큰 (Windows는 DPAPI 암호화, 그 밖은 권한 600) |
| `ai-cache/` | ChatGPT 응답 캐시 (코드 해시 기준) |

---

## 동작 원리

```
터미널에 wescope → 대시보드 [다시 스캔] / git commit(hook)
        │
        ▼
  Collector   현재 파일을 임시 스냅샷으로 복사(GitHub는 최신 커밋), Git 상태 기록,
              민감 파일은 경로·종류만, 비밀값 레지스트리(이후 모든 출력의 마스킹 기준)
        │
        ▼
  Analyzers   비밀값 · 라우트/인가 · Python 설정(AST) · 위험한 기본값 · Semgrep taint
              — 탐지기 하나가 실패해도 나머지는 계속, 실패는 검사 범위에 표시
        │
        ▼
  Engine      정규화 · CWE → OWASP 분류 · 지문 · 직전 검사와 비교(NEW/FIXED)
        │
        ▼
  Aggregate   오탐·꺼 둔 규칙 반영 · 검사 범위 · 위험 점수 · 요약 → 결과 JSON · SQLite
        │
        ▼
  Dashboard   위험 목록 + 상세 · 수정 요청 프롬프트 · 보고서
              [수정안 만들기] → ChatGPT 수정안 → 임시 사본에 적용 · 문법 검사 · 같은 탐지기로 재검사
```

- **결정성**: 같은 코드를 두 번 검사하면 발견·검사 범위·요약이 같습니다. ChatGPT 수정안도 코드 해시로 캐시합니다.
- **분류는 엔진이**: OWASP 코드는 CWE에서 자동 계산됩니다. ChatGPT는 발견과 분류를 바꾸지 않습니다.

배포 뒤 흐름:

```
  사이트 등록 (주소 + SSH 접속 정보 + 로그 경로)
        │
        ├─ 사이트 점검   등록한 주소에 GET만 → 헤더·노출 파일·번들 키 … → 관측 / 판단
        │                (새 배포 감지 · 하루 한 번 · 버튼)
        │
        └─ 로그 관제     ssh로 새 로그만 읽기 → 파서(접근·error·auth·ModSecurity)
                         → Sigma 규칙 → 알림(시도 / 성공 의심)
                                   │
                                   ▼
                         경로 → 라우트 → 코드 위치 → 이미 잡힌 코드 발견 → [수정안 만들기]
```

더 자세한 내용은 [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md)와 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)를 참고하세요.

---

## 보안·개인정보 원칙

| 원칙 | 구현 |
|---|---|
| 읽기 전용 | 검사 대상 폴더를 수정하지 않습니다. 현재 파일을 임시 폴더로 복사해 읽고, 검사가 끝나면 지웁니다. 수정안도 diff로만 건네고 직접 적용하지 않습니다 |
| 로컬 전용 서버 | 대시보드는 `127.0.0.1`에만 바인딩되고, 실행마다 새로 발급하는 접속 티켓(HttpOnly·SameSite=Strict 쿠키)이 있어야 열립니다. Host·Origin을 확인해 DNS 리바인딩과 다른 사이트의 요청을 막습니다 |
| 비밀값 마스킹 | 결과 JSON·SQLite·보고서·프롬프트·ChatGPT 요청 어디에도 원문 비밀값을 남기지 않습니다. 화면에는 앞 4글자 + `••••`만 보입니다 |
| 민감 파일 미열람 | `.env`·키·인증 파일·데이터 파일은 경로와 종류만 기록하고, 임시 스냅샷에도 복사하지 않습니다 |
| ChatGPT 전송 범위 | [수정안 만들기]를 누른 위험이 있는 파일(크면 그 함수 발췌), 의존성 목록, 규칙 설명만 보냅니다. 비밀값은 `«WS_SECRET_n»` 자리표시로 바꿉니다. 저장소 전체와 `.env`·키 파일은 보내지 않고, 검사(커밋 자동 검사 포함)에는 쓰지 않습니다 |
| 코드는 데이터 | 검사한 코드·문서 속 문장을 We-Scope나 ChatGPT에 대한 지시로 취급하지 않습니다. 지시문처럼 보이는 텍스트가 있는 파일의 수정안에는 주의 표시를 붙입니다 |
| 사용자가 결정 | 오탐 처리는 사용자만 합니다 |
| 사이트 점검 | 등록한 주소에만 GET·HEAD, 초당 2건, 공격 문자열 없음. 보낸 요청은 결과에 남겨 볼 수 있습니다 |
| SSH·로그 | 개인키 내용·암호는 읽지도 저장하지도 않습니다. 확인된 서버(호스트 키)에만, 정해진 읽기 명령만 씁니다. 로그는 내 PC에만 14일 보관하고, 저장하는 증거는 마스킹한 200자 이하 조각뿐입니다 |
| 허가된 대상만 | 본인 소유이거나 허가받은 저장소·사이트·서버만 등록하세요. We-Scope에는 공격 기능이 없습니다 |

---

## 지원 범위와 한계

| 구분 | 지원 |
|---|---|
| 언어 (정적 주입 탐지) | Python, JavaScript, TypeScript |
| 프레임워크 (라우트·인가) | Flask, FastAPI, Django(DRF 포함), Express |
| 비밀값·민감 파일·Git 위생 | 언어와 무관하게 모든 텍스트 파일 |
| 그 밖의 언어 | 검사하지 않음 (검사 범위에 표시) |
| 운영체제 | Windows에서 개발·테스트합니다. macOS·Linux도 코드상 지원하지만 아직 직접 검증하지 않았습니다 |
| 화면 | 데스크톱 브라우저, 한국어 |
| 운영 환경 | SSH로 접속할 수 있는 서버(EC2, GCP VM 등) + nginx·Apache 접근 로그(combined), `error.log`, `auth.log`, ModSecurity audit log |
| 지원 안 함 | Vercel·Supabase 등 플랫폼 로그, 클라우드 로드밸런서 로그, Windows 서버, 실시간 차단 |

- Java(Spring), Next.js 라우트, Supabase·Firebase 규칙, 의존성 점검은 지원하지 않습니다.
- 정적 분석은 같은 함수 안의 흐름을 기준으로 합니다. 파일을 넘나드는 흐름은 찾지 못할 수 있습니다.
- 라우트 접두어(Django `include`, Flask Blueprint, FastAPI `include_router`, Express `app.use('/api', router)`)는 등록 코드를 정적으로 따라갈 수 있을 때만 붙입니다. 변수로 준 접두어, 인자로 받은 app에 건 라우트는 접두어를 모르는 것으로 표시합니다.
- 범위 밖: 실행 중인 서비스에 대한 공격·침투, 실시간 차단, 배포, 서버 침입 뒤의 행동 탐지, CLI 검사 명령·CI 연동, 중앙 서버·회원 관리, 수정안 자동 적용, OpenAI 외 LLM 연동.

---

## 기술 스택

| 구분 | 선택 |
|---|---|
| 언어 | Python 3.11+ |
| 정적 분석 | Semgrep(자체 규칙만, 오프라인) · Python `ast` · 정규표현식 · `git` CLI · `pathspec` · PyYAML |
| 로그 관제 | 시스템 `ssh` · Sigma 형식 규칙(YAML) |
| 대시보드 | FastAPI + Uvicorn(`127.0.0.1`) · 빌드 없는 HTML·CSS·JavaScript · Server-Sent Events · SQLite(WAL) + 결과 JSON · Pretendard |
| ChatGPT 수정안 | Sign in with ChatGPT(OAuth PKCE) · OpenAI Responses API(`store: false`) · `git apply`(임시 사본) · tree-sitter(JS·TS 문법 검사) · 표준 라이브러리 HTTP |

---

## 개발·테스트

```bash
pip install -e ".[dev]"

# Python 테스트
python -m pytest -q

# 대시보드 UI 테스트 (Node.js 18 이상)
node --test tests/web/test_dashboard_ui.cjs
```

- 테스트용 앱은 `tests/fixtures/`에 있고, 심은 취약점마다 `# expect: 규칙ID` 주석으로 기대 발견을 적습니다. 테스트는 이 주석과 실제 발견이 정확히 같은지 확인합니다.
- 표본 속 가짜 비밀값은 `{{FAKE:종류}}` 표시로 두고 테스트할 때만 값으로 바꿔, 저장소에 비밀값처럼 보이는 문자열이 남지 않게 합니다.
- 대시보드는 샘플 결과 JSON(`tests/fixtures/results/*.json`)만으로도 개발할 수 있습니다. 결과 JSON과 API 형식은 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §4·§7에 고정돼 있고 `tests/test_contract.py`가 지킵니다.
- 계층 사이 import 방향(엔진은 저장소·서버를 모르고, ChatGPT 수정안은 탐지기를 모르는 식)은 `tests/test_layers.py`가 확인합니다.

---

## 문서

| 문서 | 내용 |
|---|---|
| [docs/PRD.md](docs/PRD.md) | 제품 요구사항: 문제 정의, 기능, 분류 기준, 마일스톤, 성공 지표 |
| [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) | 검사 한 번이 단계별로 어떻게 진행되는지 |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 모듈 구조, 결과 JSON 형식, API |
| [docs/RULES.md](docs/RULES.md) | 규칙별 탐지 조건·심각도·신뢰도 |
| [docs/AI.md](docs/AI.md) | ChatGPT 수정안 설계: 전송 범위, 가드, 검증 |
| [docs/DIRECTORY_STRUCTURE.md](docs/DIRECTORY_STRUCTURE.md) | 폴더 구조 |
