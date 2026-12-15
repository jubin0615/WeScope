# We-Scope — 탐지 규칙 카탈로그

> 이 문서는 **무엇을, 어떤 근거로, 어떤 분류로** 찾는지의 기준이다. 코드의 규칙 메타데이터(`rules/catalog/*.yml`, `rules/semgrep/*.yml`)는 이 문서와 일치해야 한다.

표기
- **단계**: M1(엔진 MVP) · M2 · M3 · M4 — [PRD.md](PRD.md) §11. 🛠 §9 사이트 점검·§10 로그 탐지 규칙은 v2 계획(M5~M7)이며 이름·심각도는 초안이다
- **신뢰도**: L = Likely(흐름 직접 확인) · P = Potential(부재 추정)
- **OWASP**: CWE에서 자동 계산되는 OWASP Top 10:2025 코드. "—"는 Top 10에 매핑되지 않음. 괄호는 LLM(2025)·Agentic(2026) 목록
- 모든 규칙은 한국어 `title_ko`(사람 말 제목) · `tech_name_ko`(기술 이름) · `why_ko`(무슨 일이 생길 수 있나) · `fix_ko`(어떻게 고치나) · `avoid_ko`(하지 말 것) · `fix_example` · `limitations_ko`를 가진다. 대시보드 카드 제목은 `title_ko`, 판정 정보와 보고서 소제목은 `tech_name_ko`를 쓴다

---

## 1. 분류 기준과 근거

We-Scope는 자체 분류를 만들지 않고 **공개된 공식 문서만** 기준으로 쓴다. 규칙마다 아래 근거가 붙고, CWE와 ASVS 항목이 **둘 다 없는 규칙은 두지 않는다** (`tests/test_taxonomy.py`가 확인).

| 무엇 | 근거 문서 | 어떻게 쓰나 |
|---|---|---|
| **분류** | [OWASP Top 10:2025](https://owasp.org/Top10/2025/) 각 카테고리의 "List of Mapped CWEs" | 규칙의 CWE로 자동 계산 (`rules/catalog/owasp-top10-2025.yml`). 목록에 없는 CWE는 "OWASP Top 10 범위 밖" |
| **약점 종류** | [CWE](https://cwe.mitre.org/) (MITRE) | 규칙이 실제로 찾는 약점 하나 |
| **검사 항목** | [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0_release/5.0) (2025-05-30) | 규칙이 확인하는 검증 요구사항 번호 (`rules/catalog/standards.yml`) |
| **우선순위 참고** | [2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html) (MITRE) | 규칙의 CWE 순위. 심각도를 바꾸지는 않고 상세·보고서에 함께 보여 준다 |

- ASVS 항목 번호와 CWE Top 25 목록은 2026-12-14에 원문과 대조했다.
- 예전의 **We-Scope Top 10(WS-01~10)**은 공식 근거 없이 정한 묶음이라 분류 기준에서 뺐다 (2026-12-14). 규칙의 `category`(WS 코드)는 검사기와 규칙을 잇는 **내부 묶음 키**로만 남고, 화면·보고서에는 나오지 않는다. 결과 JSON의 `coverage`도 같은 이유로 남아 있다.
- 공식 근거가 없던 `config-allowed-hosts`(ALLOWED_HOSTS 전체 허용)·`config-security-todo`(보안 관련 TODO)는 같은 날 없앴다.

### 규칙별 근거 (38개)

| rule_id | 이름 | CWE | OWASP 2025 | ASVS 5.0.0 | 2025 CWE Top 25 |
|---|---|---|---|---|---|
| `git-hygiene` | Git 위생 (.gitignore 누락·미등록 패턴) | — | 범위 밖 | 13.3.1 | — |
| `secret-client-bundle` | 클라이언트 번들의 고권한 키 | CWE-798 | A07 | 13.3.1 | — |
| `secret-credential-file` | 인증 파일 노출 (서비스 계정·개인키·tfstate) | CWE-540 | A01 | 13.3.1 | — |
| `secret-data-file` | 데이터·로그 파일 노출 | CWE-538 | A01 | — | — |
| `secret-dev-tool` | 개발 도구 설정의 인증정보 (.npmrc·.netrc 등) | CWE-798 | A07 | 13.3.1 | — |
| `secret-doc` | 문서의 하드코딩된 인증정보 | CWE-798 | A07 | 13.3.1 | — |
| `secret-env-file` | 환경변수 파일 노출 | CWE-540 | A01 | 13.3.1 | — |
| `secret-frontend-env` | 프론트엔드 환경변수 노출 (NEXT_PUBLIC_ 등) | CWE-200 | A01 | 13.3.1 | 20위 |
| `secret-hardcoded` | 하드코딩된 인증정보 | CWE-798 | A07 | 13.3.1 | — |
| `secret-infra-config` | 인프라·CI 설정의 하드코딩된 비밀값 | CWE-798 | A07 | 13.3.1 | — |
| `authz-admin-route` | 관리자 경로 권한 확인 누락 | CWE-862 | A01 | 8.2.1 | 4위 |
| `authz-csrf-exempt` | CSRF 보호 해제 (csrf_exempt) | CWE-352 | A01 | 3.5.1 | 3위 |
| `authz-idor` | IDOR (소유자 확인 없는 객체 조회) | CWE-639 | A01 | 8.2.2 | 24위 |
| `authz-jwt-no-verify` | JWT 서명 미검증 | CWE-347 | A04 | 9.1.1, 9.1.2 | — |
| `authz-no-auth-write` | 인증 없는 쓰기 API | CWE-306 | A07 | 8.2.1 | 21위 |
| `inject-code` | 코드 인젝션 (eval·exec) | CWE-94 | A05 | 1.3.2 | 10위 |
| `inject-command` | 명령어 인젝션 (shell 실행) | CWE-78 | A05 | 1.2.5 | 9위 |
| `inject-deserialize` | 안전하지 않은 역직렬화 (pickle·yaml.load) | CWE-502 | A08 | 1.5.2 | 15위 |
| `inject-nosql` | NoSQL 인젝션 (MongoDB $where에 문자열 결합) | CWE-943 | 범위 밖 | 1.2.4 | — |
| `inject-open-redirect` | 오픈 리다이렉트 | CWE-601 | A01 | 3.7.2 | — |
| `inject-path` | 경로 조작 (Path Traversal) | CWE-22 | A01 | 5.3.2 | 6위 |
| `inject-sql` | SQL 인젝션 (문자열 결합 쿼리) | CWE-89 | A05 | 1.2.4 | 2위 |
| `inject-ssrf` | SSRF (서버 측 요청 위조) | CWE-918 | A01 | 1.3.6 | 22위 |
| `inject-upload` | 위험한 파일 업로드 (파일명 미검증) | CWE-434 | A06 | 5.3.2 | 12위 |
| `inject-xss` | XSS (크로스 사이트 스크립팅) | CWE-79 | A05 | 1.2.1, 3.2.2 | 1위 |
| `inject-xss-template` | XSS (템플릿 자동 이스케이프 해제) | CWE-79 | A05 | 1.2.1 | 1위 |
| `inject-xxe` | XXE (외부 엔터티를 허용한 XML 파서) | CWE-611 | A02 | 1.5.1 | — |
| `config-cookie-flags` | 쿠키 보안 속성 누락 (Secure·HttpOnly·SameSite) | CWE-614 | A02 | 3.3.1, 3.3.2, 3.3.4 | — |
| `config-cors-credentials` | CORS 전체 허용 + 자격 증명 허용 | CWE-942 | A02 | 3.4.2 | — |
| `config-cors-wildcard` | CORS 전체 허용 | CWE-942 | A02 | 3.4.2 | — |
| `config-debug` | 디버그 모드 활성화 | CWE-489 | A02 | 13.4.2 | — |
| `config-default-credential` | 기본 계정·비밀번호 | CWE-1392 | A07 | 6.3.2, 13.2.3 | — |
| `config-error-exposure` | 오류·스택트레이스 노출 | CWE-209 | A10 | 16.5.1 | — |
| `config-fail-open` | 실패 시 허용 (fail-open) | CWE-636 | A10 | 16.5.3 | — |
| `config-swallowed-exception` | 예외 무시 | CWE-390 | A10 | 16.3.4 | — |
| `config-tls-verify-off` | TLS 인증서 검증 해제 | CWE-295 | A07 | 12.3.2 | — |
| `config-weak-hash` | 약한 해시로 비밀번호 저장 (MD5·SHA-1) | CWE-328 | A04 | 11.4.2 | — |
| `config-weak-secret` | 약한 서명 키 (SECRET_KEY·JWT_SECRET) | CWE-321 | A04 | 13.3.1 | — |

---

## 2. 규칙 상세

### 비밀값 노출 (`secret-*`) — `analyzers/secrets/`

| rule_id                  | 찾는 것                                                                                                                                                                                                                                                                                                                                           | 심각도                                  | 신뢰도 | CWE     | OWASP | 단계  |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | --- | ------- | ----- | --- |
| `secret-env-file`        | `.env`, `.env.local`, `.env.production`, `.env.development`, `.env.staging`, `.env.test`가 **커밋됨** (CRITICAL) / 커밋 안 됐고 `.gitignore`에도 없어 **다음 커밋에 들어갈 수 있음** (HIGH) / Git이 아닌 폴더에 있음 (MEDIUM·P, "공유·배포 때 포함되지 않게 확인"). `.gitignore`로 제외된 로컬 `.env`는 발견 아님. 내용은 읽지 않음                                                                           | CRITICAL / HIGH / MEDIUM             | L   | CWE-540 | A01   | M1  |
| `secret-credential-file` | `serviceAccountKey.json`, `*-service-account.json`, `credentials.json`, `client_secret*.json`, `application_default_credentials.json`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `terraform.tfstate`, `terraform.tfvars`, `.kube/config`, `.pgpass` 커밋됨                                               | CRITICAL                             | L   | CWE-540 | A01   | M1  |
| `secret-hardcoded`       | 공급자 키 형식(`sk-`, `sk-ant-`, `sk_live_`, `rk_live_`, `AKIA`, `ghp_`, `glpat-`, `xoxb-`/`xoxp-`, JWT, `-----BEGIN … PRIVATE KEY-----`), 연결 문자열(`postgres://user:pass@`, `mongodb://`, `mysql://`, `redis://:pass@`, `amqp://`), Slack·Discord 웹훅 URL, 인증정보 이름 변수(`password`, `secret`, `token`, `api_key`, `client_secret`, `private_key`)의 리터럴 값 | HIGH (AWS·service_role·개인키 CRITICAL) | L   | CWE-798 | A07   | M1  |
| `secret-frontend-env`    | `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `NUXT_PUBLIC_`, `EXPO_PUBLIC_` 접두어 + `SECRET`·`PASSWORD`·`PRIVATE`·`SERVICE_ROLE`·`TOKEN` 이름, 또는 비밀 형태 값. **제외**: `ANON_KEY`, `PUBLISHABLE_KEY`, `PUBLIC_KEY`, `pk_`                                                                                                                                    | HIGH                                 | L   | CWE-200 | A01   | M1  |
| `secret-client-bundle`   | service_role 키·`sk-` 키·개인키가 클라이언트 파일(`"use client"`, `components/`, `public/`, `src/app` 비 API 파일, `pages/` 비 API 파일)에 존재                                                                                                                                                                                                                      | CRITICAL                             | L   | CWE-798 | A07   | M1  |
| `secret-infra-config`    | `docker-compose*.yml`의 `*_PASSWORD=값`, `Dockerfile`의 `ENV`/`ARG` 키, `.github/workflows/*.yml`·`.gitlab-ci.yml`에서 `${{ secrets.X }}` 대신 평문, `vercel.json`·`netlify.toml`·`fly.toml`·`wrangler.toml`의 평문 비밀값                                                                                                                                     | HIGH                                 | L   | CWE-798 | A07   | M1  |
| `secret-dev-tool`        | `.npmrc`의 `_authToken=`, `.pypirc` 비밀번호, `.netrc`, `.docker/config.json` auth, `.vscode/launch.json`·`settings.json`의 비밀값                                                                                                                                                                                                                      | HIGH                                 | L   | CWE-798 | A07   | M1  |
| `secret-data-file`       | 커밋된 `*.sqlite`, `*.db`, `*.sql`/`*.dump`/`*.bak` 덤프, `*.log`, 출력에 토큰이 남은 `.ipynb`                                                                                                                                                                                                                                                              | MEDIUM                               | P   | CWE-538 | A01   | M1  |
| `secret-doc`             | `README.md`·`docs/*.md`·`CONTRIBUTING.md`의 실제 형식 토큰 (`curl -H "Authorization: Bearer sk-…"`)                                                                                                                                                                                                                                                   | HIGH                                 | L   | CWE-798 | A07   | M1  |
| `git-hygiene`            | `.gitignore` 없음, 또는 `.env*`·`*.pem`·`*.key`·`serviceAccountKey*.json`·`*.tfstate` 패턴 미등록 (파일이 아직 없어도 예방 차원)                                                                                                                                                                                                                                    | MEDIUM (`.env*` 미등록은 HIGH)           | L   | —       | —     | M1  |

**파일 존재형 규칙과 Git 상태**: `secret-env-file`·`secret-credential-file`·`secret-data-file`은 파일 내용 대신 파일의 Git 상태로 판정한다. 커밋됨 → 표의 심각도 그대로 · 커밋 안 됐고 ignore도 안 됨 → 한 단계 낮춤("다음 커밋에 들어갈 수 있어요") · `.gitignore`로 제외됨 → 발견 아님(검사 범위 탭에 정보로만) · Git이 아닌 폴더 → MEDIUM·Potential.

**오탐 필터 (`secrets/_filters.py`)**
| 제외 대상 | 예 |
|---|---|
| 자리표시 값 | `your-api-key-here`, `changeme`, `xxx`, `<TOKEN>`, `sk-...`, `example`, `dummy`, `test` (단, 서명 키에 쓰인 `secret`·`changeme`는 `config-weak-secret`로 잡음) |
| 환경변수 참조 | `process.env.X`, `os.environ["X"]`, `os.getenv("X")`, `import.meta.env.X`, `${X}` |
| 테스트·예제 파일 | `tests/`, `__tests__/`, `*.test.*`, `*.spec.*`, `fixtures/`, `.env.example`, `.env.sample` |
| 화면 문구 | 라틴 밖 문자가 든 값(한글·한중일·키릴·태국 등 번역 문구 — 비밀번호의 `§`·`ñ` 같은 라틴 기호는 그대로 잡음), 마침표로 끝나는 낱말(`'Updated.'`), HTML autocomplete 값(`current-password`·`new-password`) |
| 번역 파일 | `i18n/`·`locale(s)/`·`lang(s)/`·`translations/` 아래 `.json`·`.yml`·`.po`·`.properties`의 이름 기반 탐지 (`"LABEL_PASSWORD": "Password"`). 공급자 형식 키(`sk-`·`AKIA` 등)는 여기서도 잡음 |
| SQL 조건 예시 | HTML·템플릿·텍스트 파일의 `SELECT/UPDATE/DELETE ... WHERE ... AND password='x'` (안내문·실습 설명). 코드에서 실행하는 SQL 안의 비밀번호는 그대로 잡음 |
| 낮은 엔트로피 | 이름 기반 탐지에서 길이 8 미만 또는 엔트로피 낮은 값 |

**마스킹**: 앞 4글자 + `••••`. 같은 값은 모든 출력에서 같은 마스크로 표시해 추적할 수 있게 한다 (`SecretRegistry`).

---

### 인증·인가 누락 (`authz-*`) — `analyzers/routes/`, Semgrep

| rule_id | 찾는 것 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|
| `authz-admin-route` | `/admin`·`/internal`·`/manage`·`/dashboard/admin` 라우트에 관리자 확인(`is_admin`, `role == "admin"`·`user.get("role") != "admin"`, `@admin_required`, `requireRole`) 단서 없음. 로그인 확인만 있어도 후보 | HIGH | P | CWE-862 | A01 | M1 |
| `authz-idor` | 경로 파라미터(`<id>`, `{id}`, `:id`) + 그 값으로 DB 조회 + 소유자 조건(`user_id == current_user.id`, `where: { userId }`) 없음 | HIGH | P | CWE-639 | A01 | M1 |
| `authz-no-auth-write` | POST·PUT·PATCH·DELETE + DB 쓰기(ORM 쓰기 메서드·`INSERT/UPDATE/DELETE` SQL·SQLAlchemy `execute(insert/update/delete(...))` — SELECT도 부르는 `.execute(`만으로는 쓰기로 안 봄) + 인증 가드(`session.get("user")`·`validateToken` 같은 함수 안·미들웨어 확인 포함)·전역 인증 미들웨어 단서 없음. 공개 흐름 제외: `/login`, `/signup`, `/register`, `/health`, `/webhook`, 비밀번호 재설정·복구, 비밀번호를 받는 `POST /users`(회원가입) | HIGH | P | CWE-306 | A07 | M1 |
| `authz-csrf-exempt` | POST·PUT·PATCH·DELETE 라우트에 Django `@csrf_exempt`(`method_decorator` 포함)·Flask-WTF `@csrf.exempt`. `/webhook`·`/callback` 등 외부 호출 경로 제외 | MEDIUM | P | CWE-352 | A01 | B9 |
| `authz-jwt-no-verify` | `jwt.decode(..., options={"verify_signature": False})`, `algorithms=["none"]`, JS `jwt.decode()`만 쓰고 `jwt.verify()` 없음 (`jwt.decode(t, { complete: true }).header`처럼 키를 고르려 헤더만 읽는 것은 제외, `.payload`를 쓰면 잡음) | HIGH | L | CWE-347 | A04 | M1 |
| `authz-next-handler` | Next.js `app/**/route.ts`의 `GET/POST…` export, Server Action(`"use server"`)에 `auth()`·`getServerSession`·`currentUser` 단서 없음 | HIGH | P | CWE-862 | A01 | M4 |
| `authz-spring-policy` | Spring MVC 관리자 경로를 `SecurityFilterChain` 첫 일치 규칙·`@PreAuthorize`와 대조 (기존 구현 이식) | HIGH | P | CWE-862 | A01 | M4 |

**지원 라우트 인식**: Flask(`@app.route`, Blueprint), FastAPI(`@app.get`, `APIRouter`, `Depends`), Express(`app.get`, `router.post`, 미들웨어 인자) — M1 / Django(`urls.py`의 `path`·`re_path`·`include` → 함수 view·클래스 view 메서드, 가드 `@login_required`·`@permission_required`·`@user_passes_test`·`@staff_member_required`·`LoginRequiredMixin`·DRF `permission_classes`(클래스 이름으로 판정: `IsAuthenticated`는 로그인, `IsAdminUser`는 관리자, `AllowAny`는 가드 아님)·settings `MIDDLEWARE`에 들어 있는 `LoginRequiredMiddleware`, 한 view가 여러 URL에 걸리면 URL마다 판정, DRF `router.register` ViewSet(`list`·`create`·`retrieve`·`update`·`destroy`·`@action`)과 상속받은 동작으로 일하는 제네릭 뷰(`DetailView`·`UpdateView`·`DeleteView`·`CreateView`·`ListView`, DRF `generics.*APIView`·`ModelViewSet`)는 `get_queryset`·`queryset`과 상속받은 조회·저장·삭제로 판정, 저장소 안의 부모 클래스에 둔 권한도 물려받음, settings `REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]`(없으면 DRF 기본값 AllowAny), 메서드는 `@require_POST`·`@require_http_methods`·`@api_view`·본문의 `request.method`/`request.POST`로 추정) — B9 / Next.js App Router — M4 / Spring MVC — M4.
**라우트 접두어**: 판정은 접두어를 합친 경로로 한다 — Django `include()`, Flask `Blueprint(url_prefix=)`·`register_blueprint(url_prefix=)`(중첩 포함), FastAPI `APIRouter(prefix=)`·`include_router(prefix=)`, Express `app.use('/api', router)`(다른 파일에서 require·import한 router 포함). 그래서 `url_prefix="/admin"` Blueprint 안의 라우트도 관리자 경로로 본다. 접두어를 정할 수 없는 경우(변수로 준 접두어, 여러 접두어로 등록, 등록하는 곳을 못 찾음)는 아는 데까지만 붙이고 `prefix_unknown`으로 표시한다 ([HOW_IT_WORKS.md](HOW_IT_WORKS.md) "라우트 접두어").
**한계**: 상위 미들웨어·리버스 프록시·게이트웨이의 인증은 보지 못한다. 그래서 신뢰도는 항상 P. 관리자 단서 중 `is_staff=True`·`is_admin=True`처럼 값을 넣는 인자와 `create_superuser()`는 확인으로 보지 않는다. Django는 `path()`에 `ViewSet.as_view({...})`로 직접 건 ViewSet을 아직 라우트로 보지 않는다. 부모 클래스 권한은 깊이 우선으로 찾아 다이아몬드 상속에선 Python MRO와 다를 수 있고, `UpdateView`·`DeleteView`가 `post()`만 덮어쓰면 상속받은 GET 화면의 조회는 보지 않는다.

---

### 입력값 주입 (`inject-*`) — Semgrep 자체 규칙 (`rules/semgrep/`)

| rule_id | 찾는 것 | 언어 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|---|
| `inject-sql` | 외부 입력·문자열 결합(f-string, `+`, `%`, `.format`, 템플릿 리터럴)이 `execute`·`query`·`raw`·`$queryRawUnsafe`, Django `.extra(where/select/order_by)`·`RawSQL`에 도달 | Py, JS/TS | HIGH | L | CWE-89 | A05 | M1 |
| `inject-code` | 외부 입력이 `eval`·`exec`·`new Function`·`vm.runInNewContext`에 도달 | Py, JS/TS | HIGH | L | CWE-94 | A05 | M1 |
| `inject-command` | 외부 입력이 `subprocess(..., shell=True)`·`os.system`·`os.popen`·`child_process.exec`에 도달 | Py, JS/TS | HIGH | L | CWE-78 | A05 | M1 |
| `inject-xss` | `Markup(입력)`, `render_template_string(입력)`, Django `mark_safe`·`SafeString`·`Template(입력)`·`HttpResponse(입력)`(`text/plain`·JSON 형식 지정은 제외), `innerHTML =`, `document.write`, `dangerouslySetInnerHTML`, `res.send(입력 포함 HTML)`, Angular `bypassSecurityTrustHtml/Script/Url/ResourceUrl(고정 문자열 아님)`(신뢰도 P) | Py, JS/TS | HIGH | L | CWE-79 | A05 | M1 |
| `inject-xss-template` | `{{ x\|safe }}`(`{{ }}` 안만 — 주석·설명문 글자, `csrf_token`·Django 폼 필드 제외), `{% autoescape false %}`, `v-html`, `{@html}`, `set:html`, EJS `<%- %>`(`<%- include(...) %>` 제외) | 템플릿 | MEDIUM | P | CWE-79 | A05 | M1 |
| `inject-path` | 입력값으로 `open`·`send_file`·`fs.readFile`·`res.sendFile` 경로 구성 | Py, JS/TS | HIGH | L | CWE-22 | A01 | M1 |
| `inject-ssrf` | 입력 URL로 `requests`·`httpx`·`urllib`·`fetch`·`axios` 요청 | Py, JS/TS | HIGH | L | CWE-918 | A01 | M1 |
| `inject-deserialize` | `pickle.loads`, `yaml.load`(안전 로더 미지정), `marshal.loads`, JS `node-serialize`의 `unserialize` | Py, JS/TS | HIGH | P | CWE-502 | A08 | M1 |
| `inject-upload` | 업로드 파일명을 `secure_filename` 없이 저장(Django `request.FILES[..].name`을 `storage.save`에), multer `originalname` 그대로 사용 | Py, JS/TS | MEDIUM | L | CWE-434 | A06 | M1 |
| `inject-open-redirect` | `redirect(request.args[...])`, Django `HttpResponseRedirect(request.GET[...])`, `res.redirect(req.query.x)`, `window.location = 입력` | Py, JS/TS | MEDIUM | L | CWE-601 | A01 | M1 |
| `inject-xxe` | 외부 엔터티를 켠 XML 파서: Python `setFeature(feature_external_ges, True)`·lxml `XMLParser(resolve_entities=True)`, JS libxmljs `noent: true`·`XML_PARSE_NOENT` | Py, JS/TS | HIGH | P | CWE-611 | A02 | B10 |
| `inject-nosql` | MongoDB `$where`에 고정 문자열이 아닌 값(JS 템플릿 리터럴 `${}`·문자열 `+` 결합, Python 변수·f-string) | Py, JS/TS | HIGH | P | CWE-943 | — | B10 |
| `inject-java-sql-flow` | `@RequestParam`·`getParameter` → JDBC SQL 본문 (파일 간 호출 경로, 기존 구현 이식) | Java | HIGH | L | CWE-89 | A05 | M4 |

**외부 입력 출처(source)**: Flask `request.*`, FastAPI 경로·쿼리·바디 파라미터, Django `request.GET/POST/body/COOKIES/FILES/META/headers`·DRF `request.data/query_params`·view 함수(첫 인자 `request`)의 URL 인자, Express `req.body/query/params/headers`, Next.js `searchParams`·`request.json()`.
**안전 신호**: 파라미터 바인딩(`?`, `%s` + 인자 튜플, `$1`), ORM 메서드, `escape()`, `DOMPurify.sanitize`, `textContent`, `yaml.safe_load`, `secure_filename`, URL allowlist, Django `conditional_escape`·`format_html`·`reverse()`·`if url_has_allowed_host_and_scheme(url, ...):` 안의 값·`get_valid_filename`.

---

### 위험한 기본값 (`config-*`) — `analyzers/config.py`, `analyzers/insecure_defaults.py`, Semgrep

| rule_id | 찾는 것 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|
| `config-debug` | `DEBUG = True`, `app.run(debug=True)`, `FastAPI(debug=True)`, `app.debug = True` | MEDIUM | L | CWE-489 | A02 | M1 |
| `config-cors-wildcard` | `CORS(app)` 기본값, `origins="*"`, `cors({ origin: '*' })`, `CORS_ALLOW_ALL_ORIGINS = True` | MEDIUM | L | CWE-942 | A02 | M1 |
| `config-cors-credentials` | `*` 또는 요청 Origin 그대로 반사 **+** `supports_credentials=True` / `credentials: true` | HIGH | L | CWE-942 | A02 | M1 |
| `config-cookie-flags` | 세션·인증 쿠키에 `Secure`·`HttpOnly`·`SameSite` 누락 (`SESSION_COOKIE_SECURE = False`, `res.cookie(..)` 옵션 누락, Django settings 어디에도 `SESSION_COOKIE_SECURE`·`CSRF_COOKIE_SECURE`가 없음 — 기본값 False라 파일 단위 발견) | MEDIUM | L | CWE-614 / 1004 / 1275 | A02 / A02 / A01 | M1 |
| `config-weak-secret` | `SECRET_KEY`·`JWT_SECRET`·`SESSION_SECRET`가 32자 미만 고정값 또는 `secret`·`changeme`·`dev` 같은 기본값, Django `startproject`의 `django-insecure-` 키 | HIGH | L | CWE-321 | A04 | M1 |
| `config-weak-hash` | 비밀번호 문맥의 `hashlib.md5`·`sha1`, `crypto.createHash('md5')`, npm `md5(...)`, Django `PASSWORD_HASHERS`의 `MD5`·`SHA1`·`Unsalted*`·`Crypt` hasher | MEDIUM | P | CWE-328 | A04 | M1 |
| `config-tls-verify-off` | `verify=False`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0` | MEDIUM | L | CWE-295 | A07 | M1 |
| `config-default-credential` | 로그인 비교·시드의 `admin`/`admin`, `admin`/`password`, `root`/`root` | HIGH | L | CWE-1392 | A07 | M1 |
| `config-error-exposure` | `traceback.format_exc()`·`str(e)`·`err.stack`을 응답으로 반환 | MEDIUM | L | CWE-209 | A10 | M1 |
| `config-fail-open` | 인증·권한 함수(`*auth*`, `*permission*`, `verify*`, `is_admin`)의 `except: return True`, `catch { return next() }` | HIGH | L | CWE-636 | A10 | M1 |
| `config-swallowed-exception` | 보안 함수 안의 `except Exception: pass`, 빈 `catch {}` | LOW | P | CWE-390 | A10 | M1 |

---

### 범위 밖 후보 (아직 만들지 않음)

아래는 예전에 계획만 한 규칙이다. 지금은 검사하지 않고, 만들 때는 규칙마다 CWE·ASVS 근거를 먼저 정한 뒤 추가한다. "단계" 칸은 예전 계획이다.

#### 데이터 계층 공개 — `analyzers/baas.py`

| rule_id | 찾는 것 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|
| `baas-supabase-no-rls` | `supabase/migrations/*.sql`에서 `create table public.x` 뒤 `alter table x enable row level security` 없음 | CRITICAL | L | CWE-284 | A01 | M3 |
| `baas-supabase-open-policy` | `create policy … using (true)` / `with check (true)` | HIGH | L | CWE-284 | A01 | M3 |
| `baas-supabase-anon-grant` | `grant insert/update/delete … to anon` | HIGH | L | CWE-284 | A01 | M3 |
| `baas-supabase-definer` | `security definer` 함수에 `set search_path` 없음 | MEDIUM | L | CWE-426 | A08 | M3 |
| `baas-firebase-open` | `firestore.rules`·`storage.rules`·`database.rules.json`의 `allow read, write: if true;` | CRITICAL | L | CWE-284 | A01 | M3 |
| `baas-firebase-auth-only` | `if request.auth != null`만 있고 소유자 조건 없음 | HIGH | P | CWE-639 | A01 | M3 |

**안전 신호(억제)**: `auth.uid() = user_id`, `request.auth.uid == resource.data.ownerId`, `if false`, 관리자 claim 확인.


#### 위험한 의존성 — `analyzers/dependencies.py`

| rule_id | 찾는 것 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|
| `dep-non-registry` | `package.json`·`requirements*.txt`·`pyproject.toml`의 `git+`, `http(s)://`, `file:`, `github:` 소스 | MEDIUM | L | CWE-829 | A08 | M4 |
| `dep-unpinned` | `*`·`latest`·범위 지정 + 잠금 파일(`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `uv.lock`) 없음 / `requirements.txt`에 `==` 없음 | MEDIUM | L | CWE-1357 | A03 | M4 |
| `dep-override` | `overrides`·`resolutions`가 비 레지스트리 소스로 재지정 | MEDIUM | L | CWE-829 | A08 | M4 |
| `dep-docker-latest` | `FROM python:latest`, 태그 없는 베이스 이미지 | LOW | L | CWE-1357 | A03 | M4 |
| `dep-known-vuln` | OSV에 알려진 취약 버전 — **opt-in**, 패키지 이름이 외부로 나감 | 공지 등급 따름 | L | CWE-1395 | A03 | 확장 |


#### 웹훅·결제 검증 누락 — `analyzers/webhooks.py`

| rule_id | 찾는 것 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|
| `webhook-unverified` | `/webhook` 경로 또는 Stripe·Toss Payments·Svix·Clerk·GitHub 웹훅 핸들러가 본문을 처리하는데 `stripe.webhooks.constructEvent`·`Webhook.verify`·HMAC `compare_digest`·서명 헤더 참조 없음 | HIGH | P | CWE-345 | A08 | M3 |
| `webhook-trusted-price` | 결제·권한 문맥(`checkout`, `payment`, `subscription`, `role`)에서 `amount`·`price`·`plan`·`role`·`isAdmin`을 요청 본문에서 그대로 사용 | HIGH | P | CWE-602 | A06 | M3 |


#### 남용 방지 부재 — `analyzers/abuse.py`

| rule_id | 찾는 것 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|
| `abuse-no-rate-limit-auth` | `/login`·`/signup`·`/reset`·`/otp`·`/verify` 라우트 + 프로젝트 어디에도 limiter 없음 | MEDIUM | P | CWE-307 | A07 | M3 |
| `abuse-no-rate-limit-llm` | LLM SDK를 호출하는 라우트 + limiter 없음 | MEDIUM | P | CWE-770 | — (LLM10) | M3 |
| `abuse-upload-unbounded` | 업로드 핸들러 + `MAX_CONTENT_LENGTH`·multer `limits` 없음 | LOW | P | CWE-770 | — | M3 |

**안전 신호**: `flask_limiter`, `slowapi`, `express-rate-limit`, `@upstash/ratelimit`, `rate-limiter-flexible` 중 하나라도 있으면 프로젝트 단위로 억제.


#### LLM 연동 취약 — `analyzers/llm.py` + Semgrep

| rule_id | 찾는 것 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|
| `llm-prompt-injection` | 요청 입력이 `messages[].content`(특히 `system`)·`prompt`·`instructions`에 f-string·`+`·템플릿으로 결합 | MEDIUM | L | CWE-1427 | — (LLM01) | M3 |
| `llm-output-sink` | 모델 응답(`.choices[0].message.content`, `output_text`, `.text`)이 `eval`·`exec`·`execute`·`innerHTML`·`dangerouslySetInnerHTML`로 | CRITICAL | L | sink의 CWE (94·89·79) | A05 (LLM05) | M3 |
| `llm-client-key` | `new OpenAI({ apiKey })`가 `"use client"` 파일에 있음, `dangerouslyAllowBrowser: true` | CRITICAL | L | CWE-798 | A07 (LLM02) | M3 |


#### AI 에이전트 설정 오염 — `analyzers/agent.py`

| rule_id | 찾는 것 | 심각도 | 신뢰도 | CWE | OWASP | 단계 |
|---|---|---|---|---|---|---|
| `agent-allow-all` | `.claude/settings*.json`의 `bypassPermissions`·`Bash(*)`·와일드카드 허용, `--dangerously-skip-permissions` | HIGH | L | — | — (ASI02·ASI03) | M4 |
| `agent-mcp-unpinned` | `.mcp.json`·`.cursor/mcp.json`의 버전 미고정 `npx -y`·`uvx`, `curl … \| sh`, 설정 안 비밀값(마스킹) | MEDIUM | L | CWE-829 | A08 (ASI04) | M4 |
| `agent-instruction` | `CLAUDE.md`·`AGENTS.md`·`.cursorrules`·`.github/copilot-instructions.md`의 지시 무시·권한 상승·유출 지시 문구 | MEDIUM | P | — | — (ASI01) | M4 |
| `agent-hidden-text` | 지시 파일의 zero-width·bidi 제어 문자, 지시문으로 디코딩되는 base64 (디코딩은 검사용으로만) | HIGH | L | — | — (ASI01) | M4 |
| `agent-install-hook` | `package.json`의 `postinstall`·`prepare`가 원격 스크립트를 내려받아 실행 | HIGH | L | CWE-494 | A08 (ASI05) | M4 |

---

## 3. ChatGPT 보완 탐지 유형 (삭제됨, 2026-12-12)

ChatGPT 보완 탐지를 없애면서 이 유형들도 카탈로그(`rules/catalog/ai.yml`)에서 뺐다 ([AI.md](AI.md) §5). 예전 결과에 남은 `ai-<vuln_type>` 발견을 해석할 때와, **정적 규칙으로 옮길 후보**를 고를 때 참고하도록 표만 남긴다.

| vuln_type | 찾는 것 | WS | CWE | 심각도 상한 |
|---|---|---|---|---|
| `idor` | 로그인 사용자가 ID만 바꿔 남의 데이터를 읽거나 바꿈 (ORM·서비스 계층을 거쳐도) | WS-02 | CWE-639 | HIGH |
| `missing-authz` | 역할·권한 확인 없이 관리 기능 수행, 프론트에서만 숨긴 기능 | WS-02 | CWE-862 | CRITICAL |
| `client-trusted-identity` | 요청 본문·헤더의 `user_id`·`role`·`is_admin`을 그대로 신뢰 | WS-02 | CWE-602 | CRITICAL |
| `mass-assignment` | 요청 본문을 모델에 통째로 넣어 보호 필드(`role`, `balance` 등) 덮어쓰기 | WS-02 | CWE-915 | HIGH |
| `price-tampering` | 금액·수량·할인을 클라이언트 값으로 결제·주문 처리 | WS-07 | CWE-602 | CRITICAL |
| `state-skip` | 결제 확인 전 주문 완료 처리 등 상태 전이 건너뛰기 | WS-07 | CWE-841 | HIGH |
| `race-double-spend` | 같은 요청을 동시에 보내 쿠폰·포인트·결제를 두 번 처리 | WS-07 | CWE-362 | HIGH |
| `weak-reset-token` | 예측 가능하거나 만료·1회 사용 검증이 없는 비밀번호 재설정·인증 토큰 | WS-02 | CWE-640 | HIGH |
| `account-enumeration` | 응답 차이로 가입된 이메일·아이디가 드러남 | WS-08 | CWE-204 | MEDIUM |
| `session-fixation` | 로그인 후 세션 ID를 새로 발급하지 않음 | WS-06 | CWE-384 | MEDIUM |
| `insecure-file-access` | 다운로드·내보내기에서 다른 사용자 파일 접근 | WS-02 | CWE-639 | HIGH |
| `cross-file-injection-sql` | 다른 파일의 함수를 거쳐 입력이 SQL에 도달 | WS-05 | CWE-89 | HIGH |
| `cross-file-injection-command` | 다른 파일을 거쳐 입력이 명령 실행에 도달 | WS-05 | CWE-78 | CRITICAL |
| `cross-file-xss` | 다른 파일을 거쳐 입력이 HTML 출력에 도달 | WS-05 | CWE-79 | HIGH |
| `cross-file-path` | 다른 파일을 거쳐 입력이 파일 경로에 도달 | WS-05 | CWE-22 | HIGH |
| `llm-excessive-agency` | LLM에 DB 쓰기·명령 실행 같은 과한 도구 권한을 확인 없이 부여 | WS-09 | — (LLM06) | HIGH |
| `unsupported-lang-injection` | 정적 규칙이 없는 언어(PHP·Ruby·Go 등)의 주입 | WS-05 | CWE-74 | HIGH |
| `unsupported-lang-authz` | 정적 규칙이 없는 언어의 인가 누락 | WS-02 | CWE-862 | HIGH |

---

## 4. 체인 상관 규칙 (M3)

같은 범위에서 **서로 다른 종류**의 신호가 겹칠 때만 체인 발견을 추가한다. 원 발견은 그대로 두고 `related`로 연결한다. 점수에는 체인만 반영한다.

| chain_id | 진입 신호 | 결과 신호 | 같은 범위 조건 | 심각도 |
|---|---|---|---|---|
| `chain-authz-inject` | `authz-no-auth-write` / `authz-admin-route` | `inject-sql` / `inject-code` / `inject-command` / `inject-path` | 결과 지점이 그 라우트 핸들러 함수 안 | CRITICAL |
| `chain-idor-enum` | `authz-idor` | `abuse-no-rate-limit-*` | 같은 라우트 | HIGH |
| `chain-secret-client` | `secret-hardcoded`(고권한 키) | `secret-client-bundle` / `secret-frontend-env` | 같은 값 지문 | CRITICAL |
| `chain-baas-open` | `baas-supabase-no-rls` / `baas-firebase-open` | 클라이언트의 anon 키 | 같은 BaaS 프로젝트 | CRITICAL |
| `chain-llm-exec` | `llm-prompt-injection` | `llm-output-sink` | 같은 함수 | CRITICAL |
| `chain-agent` | `agent-instruction` / `agent-hidden-text` | `agent-allow-all` / `agent-mcp-unpinned` / `agent-install-hook` | 같은 저장소 | HIGH |

---

## 5. 판정 규칙

### 신뢰도

| 근거 | 신뢰도 |
|---|---|
| 같은 함수 안에서 입력 → 위험 지점 흐름을 직접 확인 | Likely |
| 파일·값 자체가 증거 (커밋된 `.env`, 키 형식 리터럴) | Likely |
| 가드·설정·정책 **부재**로 추정 | Potential |
| 같은 종류 패턴이 여러 탐지기에서 겹침 | 변화 없음 |
| 체인 | 구성 발견 중 높은 쪽, 심각도 1단계 상향 |
| 정적 분석 전체 | Confirmed 없음 |

🛠 사이트 점검·로그 관제는 신뢰도 대신 **판정**(§9·§10)을 쓴다. 관측한 사실과 판단을 따로 기록한다.

### 검사 범위 상태 (OWASP Top 10:2025 카테고리마다)

| 상태 | 조건 |
|---|---|
| 취약 후보 | 열린 발견 1건 이상 |
| 부분 점검 | 발견이 없을 때 기본값. 카테고리 하나는 CWE 수십 개를 묶는데 규칙은 그중 일부만 보므로, 확인한 CWE 목록을 사유로 적는다. 파싱 실패·미지원 언어도 사유에 붙인다 |
| 검사함 · 미발견 | OWASP 카테고리에는 쓰지 않는다 (카테고리 전체를 확인할 수 없어서) |
| 해당 없음 | 관련 검사기가 이 프로젝트에 적용되지 않음 (예: 해당 언어 파일 없음) |
| 건너뜀 | 관련 검사기가 실행되지 못함, 또는 이 카테고리의 규칙이 아직 없음 (사유 표시) |
| 수동 확인 필요 | 정적 분석으로 원래 볼 수 없는 영역 (OWASP A09 등) |

### 위험 점수 (0~100)

```
risk = round(100 × (1 − Π(1 − w_sev × w_conf)))
```

| w_sev | CRITICAL 0.50 · HIGH 0.30 · MEDIUM 0.12 · LOW 0.04 · INFO 0 |
|---|---|
| **w_conf** | Likely 1.0 · Potential 0.6 |

- 열린 발견만, 같은 `rule_id`는 상위 3건만 반영
- 체인이 있으면 구성 발견 대신 체인만 반영
- 예: CRITICAL·L 1건 → 50 · HIGH·L 2건 → 51 · HIGH·P 5건 → 63

---

## 6. OWASP Top 10:2025 점검 범위

| OWASP | We-Scope 규칙이 확인하는 CWE | 규칙 수 |
|---|---|---|
| A01 Broken Access Control | CWE-22, CWE-200, CWE-352, CWE-538, CWE-540, CWE-601, CWE-639, CWE-862, CWE-918 (9/40) | 10 |
| A02 Security Misconfiguration | CWE-489, CWE-611, CWE-614, CWE-942 (4/16) | 5 |
| A03 Software Supply Chain Failures | — (규칙 없음) (0/6) | 0 |
| A04 Cryptographic Failures | CWE-321, CWE-328, CWE-347 (3/32) | 3 |
| A05 Injection | CWE-78, CWE-79, CWE-89, CWE-94 (4/37) | 5 |
| A06 Insecure Design | CWE-434 (1/39) | 1 |
| A07 Authentication Failures | CWE-295, CWE-306, CWE-798, CWE-1392 (4/36) | 8 |
| A08 Software or Data Integrity Failures | CWE-502 (1/14) | 1 |
| A09 Security Logging & Alerting Failures | — (수동 확인 필요) (0/5) | 0 |
| A10 Mishandling of Exceptional Conditions | CWE-209, CWE-390, CWE-636 (3/24) | 3 |

OWASP Top 10 범위 밖 규칙: `git-hygiene`, `inject-nosql` (ASVS 근거로 둔다).

**CWE → OWASP 매핑 원칙**
- `rules/catalog/owasp-top10-2025.yml`에 각 카테고리 공식 페이지의 "List of Mapped CWEs"를 **전체** 옮긴다.
- 한 CWE는 한 카테고리에만 속한다 (테스트로 확인).
- 카탈로그에 없는 CWE는 가까운 카테고리에 억지로 넣지 않고 "OWASP Top 10 범위 밖"으로 표시한다.
- 보고서 표현: "OWASP Top 10:2025 분류 기준 점검 범위". "준수·통과·안전"이라고 쓰지 않는다.

---

## 7. 규칙 메타데이터 형식

```yaml
# rules/semgrep/inject-sql.yml (발췌)
rules:
  - id: inject-sql
    languages: [python]
    severity: ERROR
    message: "외부 입력이 SQL 문자열에 결합됩니다"
    metadata:
      category: WS-05          # 내부 묶음 키 (검사기와 규칙을 잇는 용도, 분류 기준 아님)
      cwe: CWE-89
      severity: HIGH
      confidence: Likely
      title_ko: "입력값으로 DB 내용을 마음대로 꺼내거나 지울 수 있어요"
      tech_name_ko: "SQL 인젝션 (문자열 결합 쿼리)"
      why_ko: "사용자가 보낸 값이 SQL 문장 일부가 되어, 다른 사람의 데이터까지 조회·수정·삭제될 수 있어요."
      fix_ko: "값을 문자열에 붙이지 말고 파라미터 바인딩(? 또는 %s 자리표시자)으로 넘기세요."
      avoid_ko: "입력값에서 따옴표만 지우는 방식으로 막지 마세요."
      fix_example: |
        # 수정 전
        cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
        # 수정 후
        cur.execute("SELECT * FROM users WHERE name = %s", (name,))
      limitations_ko: "같은 함수 안의 흐름만 확인했습니다. 호출하는 쪽에서 값을 검증하는지는 확인하지 않았습니다."
    mode: taint
    pattern-sources: [...]
    pattern-sinks: [...]
```

```yaml
# rules/catalog/standards.yml (발췌) — 규칙별 ASVS 항목. CWE Top 25 순위는 cwe로 찾는다
asvs:
  inject-sql: ["1.2.4"]
```

```yaml
# rules/catalog/secrets.yml (발췌) — Python 탐지기 규칙도 같은 필드
- id: secret-hardcoded
  category: WS-01
  cwe: CWE-798
  severity: HIGH
  confidence: Likely
  title_ko: "비밀키가 코드에 그대로 들어 있어요"
  tech_name_ko: "하드코딩된 인증정보"
  why_ko: "저장소를 본 누구나 이 키로 외부 서비스를 쓰거나 요금을 발생시킬 수 있어요. 한 번 커밋되면 지워도 Git 기록에 남아요."
  fix_ko: "키를 바로 폐기·재발급하고, 환경변수로 옮긴 뒤 .env를 .gitignore에 추가하세요."
  avoid_ko: "코드에서 키 줄만 지우고 끝내지 마세요. 이미 노출된 키는 재발급해야 해요."
  fix_example: |
    # 수정 전
    client = OpenAI(api_key="sk-abcd...")
    # 수정 후
    client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
  limitations_ko: "키가 실제로 유효한지는 확인하지 않습니다."
```

**규칙 추가 체크리스트**: 메타 필드 전부 (사람 말 제목은 "~할 수 있어요"처럼 결과 중심으로) · 취약 표본 1개 이상 · 안전 표본 1개 이상 · 이 문서 표에 한 줄.

---

## 8. 기존 규칙 ID 대응 (v0.2 → v1)

기존 `WE_MEET` 코드의 규칙과 테스트 표본을 옮길 때 쓴다.

| v0.2 rule_id | v1 rule_id |
|---|---|
| `literal-token` | `secret-hardcoded` |
| `vs-secret-file` | `secret-env-file` / `secret-credential-file` |
| `weak-signing-key` | `config-weak-secret` |
| `concatenated-select`, `vs-py-sql`, `vs-js-sql`, `vs-java-sql` | `inject-sql` |
| `vs-java-sql-flow` | `inject-java-sql-flow` |
| `vs-py-code`, `vs-js-code` | `inject-code` / `inject-command` (분리) |
| `vs-py-yaml` | `inject-deserialize` |
| `vs-py-xss`, `vs-js-xss`, `unescaped-markup`, `vs-js-react-html` | `inject-xss` |
| `vs-template-raw` | `inject-xss-template` |
| `vs-py-path`, `vs-js-path` | `inject-path` |
| `vs-py-ssrf` | `inject-ssrf` |
| `vs-py-upload` | `inject-upload` |
| `vs-py-jwt`, `vs-js-jwt` | `authz-jwt-no-verify` |
| `vs-route-admin` | `authz-admin-route` |
| `vs-route-idor` | `authz-idor` |
| `vs-java-admin-policy` | `authz-spring-policy` |
| `vs-config-debug` | `config-debug` |
| `vs-config-cors`, `vs-js-cors` | `config-cors-wildcard` |
| `vs-config-cookie-flags`, `vs-js-cookie` | `config-cookie-flags` |
| `vs-js-error` | `config-error-exposure` |

---

## 9. 사이트 점검 규칙 (S2 구현, `live/checks.py` · `rules/catalog/live.yml`)

배포된 사이트에 **GET·HEAD만** 보내 응답을 본다. 공격 문자열은 보내지 않고, 등록한 스킴·호스트·포트에만, 호스트당 초당 2건·한 번에 최대 100건. 정적 분석과 다른 기능이다 — 코드에 없는 배포 환경 문제를 잡는다.

| rule_id | 확인 | 심각도(초안) | CWE | 연결되는 코드 규칙 |
|---|---|---|---|---|
| `live-https-redirect` | `http://` → `https://` 리다이렉트, HSTS | MEDIUM | CWE-319 | — |
| `live-header-missing` | CSP·X-Content-Type-Options·frame-ancestors(X-Frame-Options)·Referrer-Policy 없음 (`extra.kind` = 헤더 이름) | LOW~MEDIUM | CWE-693 | — |
| `live-version-exposed` | `Server`·`X-Powered-By`에 버전 | LOW | CWE-200 | — |
| `live-cookie-flags` | 응답 `Set-Cookie`의 Secure·HttpOnly·SameSite 누락 | MEDIUM | CWE-614 | `config-cookie-flags` |
| `live-exposed-file` | `/.env`, `/.git/HEAD`, `/.DS_Store`, 백업(`.bak`·`.zip`·`.sql`) 공개 | `.env`·`.git` CRITICAL | CWE-538 | `secret-env-file` |
| `live-directory-listing` | `Index of /` 화면 | MEDIUM | CWE-548 | — |
| `live-debug-page` | 없는 경로 요청에 스택 트레이스·Werkzeug 디버거·Django DEBUG 화면 | HIGH | CWE-489 | `config-debug`, `config-error-exposure` |
| `live-api-docs` | `/swagger`, `/openapi.json`, `/docs`, `/graphql`(GET) 공개 | LOW~MEDIUM | CWE-200 | — |
| `live-admin-path` | `/admin` 등이 로그인 없이 200 | MEDIUM | CWE-862 | `authz-admin-route` |
| `live-source-map` | 페이지 JS가 가리키는 `.map` 공개 | MEDIUM | CWE-540 | — |
| `live-bundle-secret` | 같은 호스트 JS 번들 속 키 (`analyzers/secrets` 패턴, 원문 저장 안 함) | 키 종류별 | CWE-798 | `secret-*` (같은 값 지문) |
| `live-cors-reflect` | 다른 Origin을 그대로 허용 + credentials (`Origin`만 붙인 GET) | HIGH | CWE-942 | `config-cors-wildcard` |

구현 메모: 없는 경로 기준선은 무작위 경로 2개(`/wescope-<16진수>`)로 잡고, 상태·`<title>`·크기(±10% 또는 64바이트)가 같으면 같은 응답으로 본다. 디버그 화면은 그 기준선 응답에서 찾는다 (요청을 더 보내지 않음). 소스맵·번들 비밀값은 첫 화면이 부르는 같은 사이트 JS 5개까지. 점검 범위는 사이트 점검 규칙으로만 따로 계산하고 코드 검사의 범위에 섞지 않는다 (`catalog.rules_of`).

선택(기본 꺼짐, 사용자가 켤 때만): 코드에서 "인증 없음"으로 찾은 **GET** 라우트를 실제로 열어 보기, Supabase anon 키로 테이블 `limit=1` 읽기.

### 판정 — 상태 코드만으로 결론 내리지 않는다

| 판정 | 기준 | 예 |
|---|---|---|
| `confirmed` | 응답 **내용 서명**까지 맞음 | `/.git/HEAD` 본문이 `ref:`로 시작, `/.env` 본문에 `KEY=value` 줄 |
| `needs_review` | 상태·헤더는 맞지만 내용으로 확정 못 함 | `/admin` 200이지만 로그인 화면일 수 있음 |
| (발견 아님) | 무작위 없는 경로 기준선과 같은 응답 | 모든 경로에 첫 화면을 주는 SPA의 `/.env` 200 |

- 관측(`observed`: 요청·상태·관련 헤더·크기·서명 일치 여부)은 판정과 따로 저장한다. 응답 본문과 비밀값은 저장하지 않는다.
- 401·403은 "막혀 있음"으로 기록할 뿐 "안전"이라고 쓰지 않는다.

---

## 10. 로그 탐지 규칙 (S4 구현, `logs/sigma.py`·`logs/detect.py` · `rules/logs/` · `rules/catalog/logs.yml`)

규칙은 현업 표준 **Sigma 형식(YAML)의 일부**로 `rules/logs/*.yml`에 둔다. We-Scope가 직접 해석하고, 지원하지 않는 문법은 불러올 때 오류를 낸다.

**지원하는 Sigma 범위**: `logsource: {category: webserver}`(접근 로그)와 `{service: sshd}`(auth.log, 필드 `result`·`user`·`c-ip`) · 필드 `cs-method`·`cs-uri-stem`·`cs-uri-query`·`sc-status`·`c-useragent`·`c-ip`·`cs-referer` · 수식어 `|contains`·`|startswith`·`|endswith`·`|re`·`|all`(목록은 OR) · `condition` `selection`·`selection and not filter`·`1 of selection_*`·`all of selection_*` · 개수 규칙 `type: event_count` + `group-by: [c-ip]` + `timespan`(1시간 이하) + `gte`, 같은 파일의 두 번째 문서로. 탐지 전에 경로·쿼리를 URL 디코딩(이중 인코딩 1회까지).

앞 24시간과 비교하는 `log-error-spike`, 지난 로그인과 비교하는 `log-ssh-new-login`, 두 로그를 잇는 `log-app-error-after-attack`, CRS 결과를 묶는 `modsec-*`는 Sigma로 쓸 수 없어 `detect.py`에 있다.

| rule_id | 로그 | 찾는 것 | 심각도(초안) |
|---|---|---|---|
| `log-sensitive-file-served` | access | `/.env`·`/.git/` 등에 200 응답 | CRITICAL (첫 화면과 응답 크기가 같으면 LOW) |
| `log-scanner-probe` | access | 같은 IP가 민감 경로에 403·404를 5분에 5번 이상 | LOW |
| `log-scanner-ua` | access | sqlmap·nikto·nuclei·ZAP·ffuf 등 User-Agent | LOW |
| `log-sqli-attempt` | access | 쿼리·경로의 SQL 주입 패턴 | MEDIUM (정황이 있으면 HIGH) |
| `log-xss-attempt` | access | `<script`, `onerror=`, `javascript:` | MEDIUM |
| `log-path-traversal` | access | `../`, `%2e%2e`, `/etc/passwd` | MEDIUM (평소·첫 화면과 크기가 다른 200, 5xx면 HIGH) |
| `log-cmd-injection` | access | `;`·`` ` ``·`$(` + 명령어 | MEDIUM (정황이 있으면 HIGH) |
| `log-brute-force-login` | access | 로그인 경로 POST가 같은 IP에서 5분에 10번 이상 | MEDIUM |
| `log-error-spike` | access | 5xx가 시간당 20건 이상이고 앞 24시간 평균의 5배 이상 | MEDIUM |
| `log-ai-route-spike` | access | `/api/chat` 같은 AI 경로 POST가 같은 IP에서 5분에 30번 이상 (남이 AI 요금을 쓰는 신호) | HIGH |
| `log-ssh-brute-force` | auth | 같은 IP의 SSH 로그인 실패 10분에 10번 이상 (rsyslog가 합친 `message repeated N times`도 N번으로) | MEDIUM |
| `log-ssh-new-login` | auth | 처음 보는 IP에서 SSH 로그인 성공 (처음 가져올 때 이미 있던 로그인은 원래 있던 것으로 본다) | HIGH |
| `log-app-error-after-attack` | error + access | 공격 시도 직후 같은 경로에서 앱 오류(upstream 502·스택 트레이스) | HIGH |
| `modsec-sqli`·`-xss`·`-rce`·`-lfi`·`-other` | modsec | ModSecurity + OWASP CRS(탐지만 모드)가 낸 경고를 공격 종류별로 묶음. 탐지는 CRS가, We-Scope는 묶기·판정·코드 연결만 | MEDIUM (`-other`는 LOW, 주입 계열은 정황이 있으면 HIGH) |
| 🛠 `app-*` | app | (선택) 앱 기록 장치: 같은 사용자가 서로 다른 객체 id 다수 조회(IDOR 의심), 403 반복, 여러 계정에 로그인 실패 1회씩(크리덴셜 스터핑) | MEDIUM~HIGH |

### 판정 — 로그만으로는 성공을 알 수 없다

| 판정 | 기준 |
|---|---|
| `attempt` | 공격 시도만 관측 (대부분의 알림) |
| `suspected_success` | 정황: 200 + 같은 경로 평소보다 10배·4KB 이상 큰 응답(공격이 아닌 요청 5건 이상과 비교), 시도 직후 5xx·앱 오류, 민감 파일 200 |
| `confirmed` | 로그 규칙은 쓰지 않는다. 사이트 점검이 내용 서명까지 확인한 경우에만 |

- 판정마다 근거 문장 `verdict_reason_ko`를 붙인다 (예: "응답이 평소 이 경로보다 40배 커요").
- 403·차단 응답이어도 "방어 성공"으로 확정하지 않는다. 다른 경로·방식의 시도가 있었는지는 로그로 알 수 없다.
- 같은 규칙·IP·경로는 시계의 한 시간마다 알림 하나로 묶고 `count`만 올린다. LOW는 대시보드에만, 새로 생긴 MEDIUM 이상만 알림.

### 알리지 않는 것과 못 보는 것

- **We-Scope 자신**: 로그를 가져오는 SSH 로그인과 사이트 점검 요청은 빼되, 이름(User-Agent·사용자)뿐 아니라 서버가 보는 이 PC의 IP(`SSH_CLIENT`)까지 같아야 뺀다. User-Agent만 흉내 낸 공격은 그대로 잡힌다.
- **POST 본문**: 접근 로그에 없다. ModSecurity를 켜야 보인다.
- **비밀값 칸**: `password`·`token` 같은 이름의 쿼리 값은 저장할 때 가리므로 그 안의 공격은 보지 못한다.
- **느린 공격·IP를 바꾸는 공격**: 개수 규칙이 잡지 못한다.
- 벤치(CSIC 2010)와 실제 ModSecurity 확인은 S10에서 한다.

### 코드 연결 대응표 (S5 구현, `correlate.py`)

| 알림 | 앞에 세우는 코드 발견 |
|---|---|
| `log-sqli-attempt`, `modsec` SQLi | `inject-sql` |
| `log-xss-attempt`, `modsec` XSS | `inject-xss`, `inject-xss-template` |
| `log-path-traversal`, `modsec` LFI | `inject-path` |
| `log-cmd-injection`, `modsec` RCE | `inject-command`, `inject-code` |
| `log-brute-force-login` | rate limit 부재 (범위 밖 후보 `abuse-no-rate-limit-auth`) |
| `app-*` IDOR 의심 | `authz-idor` |

알림을 라우트에 맞추기 전에 **배포된 커밋과 같은 커밋의 검사 결과**를 고른다. 없으면 최신 검사로 맞추고 `version_match: false`("배포된 코드와 검사한 코드가 달라요")를 표시한다. 형식은 [ARCHITECTURE.md](ARCHITECTURE.md) §4-2.

- **경로 맞추기**: Flask `<int:id>`, FastAPI `{id}`, Express `:id`·`:id?`·`*`, Django `<int:pk>`·`re_path`. 여럿이 맞으면 고정 글자 → 숫자 → 한 조각 → 나머지 전체 순으로 구체적인 것을 고른다. 접두어를 정하지 못한 라우트는 끝부분만 맞추고 맨 나중에 쓴다.
- **못 잇는 것**: 핸들러가 부르는 다른 함수·다른 파일·템플릿 안의 발견, nginx가 앱 앞에 붙이거나 뗀 접두어. 찾지 못했으면 추측하지 않고 그렇게 표시한다.

사이트 점검 발견도 원인이 같은 코드 발견과 나란히 보여 준다(화면에서 최신 코드 검사와 비교): `live-debug-page` ↔ `config-debug`, `live-cookie-flags` ↔ `config-cookie-flags`, `live-cors-reflect` ↔ `config-cors-*`, `live-bundle-secret` ↔ 같은 종류 키의 `secret-*`(원문을 저장하지 않아 값이 같은지는 비교하지 못한다).

---

*Last updated: 2026-12-14*
