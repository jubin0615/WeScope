# We-Scope 검증 보고서: OWASP VWAD 공개 취약 앱 10개

일부러 취약하게 만든 공개 앱에 We-Scope **정적 검사**(ChatGPT 분석 없이)를 돌리고, 각 앱이 직접 공개한 취약점 목록으로 만든 정답지와 비교했다.
앱별 표: [results/](results/) · 한눈에 보는 표: [results/SUMMARY.md](results/SUMMARY.md) · 처음 두 앱의 자세한 분석: [reports/2026-11-27-juice-shop-pygoat.md](reports/2026-11-27-juice-shop-pygoat.md)

## 1. 대상과 고른 기준

[OWASP VWAD](https://vwad.owasp.org/)(Vulnerable Web Applications Directory)에 등록된 앱 중 다음을 모두 만족하는 것.

1. **We-Scope가 지원하는 스택** — Python(Flask·FastAPI·Django) 또는 JS/TS(Express). VWAD 앱의 절반 이상은 PHP·Java·.NET 등이라 탐지율 대상에서 뺐다.
2. **앱이 직접 취약점 목록을 공개** — 정답지를 우리가 임의로 정하지 않기 위해서. 정답지 항목마다 근거 문서(README 목록, 챌린지 문서, 해설 문서, 코드의 `# VULN` 표시)를 적었다.
3. 지원하지 않는 언어 앱 하나(DVWA, PHP)는 탐지율이 아니라 **검사 범위를 정직하게 표시하는지**만 확인했다.

뺀 후보: DSVW(저장소에 목록 없음), Damn Vulnerable RESTaurant·NodeGoat(목록이 외부 사이트·실행 중인 앱 안에만), DjanGoat(Python 2.7).

| 앱 | 스택 | 정답지 근거 |
|---|---|---|
| Juice Shop | Express · TypeScript · Angular | `data/static/challenges.yml` 챌린지 118개 |
| PyGoat | Django + Flask | 실습 24개 (`populate_labs.py`) |
| VAmPI | Flask (connexion) | README "List of Vulnerabilities" 9개 |
| vulnerable-python | Flask | README 라우트별 취약점 표 |
| FaultShop | Flask | README "Included vulnerabilities" 18개 + `# VULN` 주석 |
| Tiredful API | Django REST Framework | README 6개 범주 |
| vuln-node.js-express.js-app | Express | README 목록 + 라우트 `@summary` |
| dvws-node | Express + SOAP·XML-RPC·GraphQL · Svelte | `CHALLENGES.md` 59개 |
| DVNA | Express · EJS | `docs/solution/*.md` |
| DVWA | PHP | (검사 범위 확인용) |

커밋은 [apps.yml](apps.yml)에 고정했다. 앱은 받기만 하고 실행하지 않았다.

## 2. 결과

| 앱 | 파일 | 시간(초) | 정적 탐지 가능 | 찾음 | 탐지율 | 발견 | 오탐 | 정밀도 |
|---|---|---|---|---|---|---|---|---|
| Juice Shop | 1,491 | 35.3 | 42 | 21 | 50% | 80 | 7 | 86% |
| PyGoat | 459 | 11.4 | 33 | 26 | 79% | 120 | 4 | 97% |
| VAmPI | 22 | 5.7 | 6 | 1 | 17% | 4 | 0 | 100% |
| vulnerable-python | 48 | 6.5 | 28 | 17 | 61% | 32 | 6 | 81% |
| FaultShop | 37 | 5.8 | 18 | 16 | 89% | 24 | 0 | 100% |
| Tiredful API | 123 | 10.3 | 3 | 2 | 67% | 9 | 1 | 89% |
| vuln-node-express | 90 | 6.7 | 24 | 17 | 71% | 37 | 1 | 97% |
| dvws-node | 132 | 7.3 | 31 | 10 | 32% | 42 | 1 | 98% |
| DVNA | 149 | 7.5 | 13 | 10 | 77% | 17 | 0 | 100% |
| **합계** | 2,551 | 96.5 | **198** | **120** | **61%** | 365 | 20 | **94%** |

> 2026-12-14: PR #19(비밀값 정규식 속도)·#20(XXE·NoSQL 규칙, node-serialize·Angular·EJS·md5)·#21·#23(근거 없는 규칙 2개 삭제) 뒤의 main으로 앱 9개를 다시 검사했다. 새 발견 42개를 하나씩 코드를 보고 판정했다: 정답지 일치 27(새로 찾은 정답지 항목 21개), 정답지 밖 실제 문제 2(로그인의 md5 비교), 실행되지 않는 Juice Shop 코딩 챌린지 예제 9, 오탐 4(§4). 사라진 발견은 없다. 탐지 99 → 120, 오탐 16 → 20, 정밀도 95% → 94%, 전체 시간 125.7 → 96.5초(Tiredful API 41.1 → 10.3초, §5).

처음 잰 값(오탐을 고치기 전, PR #18 전)은 발견 400·오탐 89·정밀도 76%였다. PR #18에서 탐지(99)는 그대로 두고 오탐 70개를 없앴고, PR #20에서 탐지를 120으로 늘렸다 — §4·§6.

- 정답지 310개 중 198개가 '정적 탐지 가능', 나머지는 업무 로직(ChatGPT 보완 탐지 대상)·런타임·지원 범위 밖(의존성 SCA 등).
- **DVWA(PHP 169파일)**: 검사 범위 WS·OWASP 어느 영역도 '검사함 · 미발견'으로 나오지 않았다 — 전부 '부분 점검(규칙이 없는 언어: php)'·'건너뜀'·'수동 확인'. 지원하지 않는 코드를 안전하다고 말하지 않는다. ✓
- PRD 목표(탐지율 90%, 정밀도·오탐 0)에는 둘 다 못 미친다. Python 앱(PyGoat·FaultShop)은 79~89%로 가깝고, JS 앱은 DVNA 77%·express 71%까지 올랐지만 Juice Shop·dvws와 특이한 라우팅(connexion·GraphQL) 앱이 낮다.

## 3. 놓친 78개의 원인 (여러 앱에 걸친 것부터)

| 원인 | 놓친 수 | 앱 | 예 |
|---|---|---|---|
| **라우트·핸들러를 잇지 못함** | 11 | VAmPI·dvws·DVNA·Juice Shop·FaultShop·PyGoat | connexion(OpenAPI 명세) 라우트 3, 다른 파일 컨트롤러(`router.get(path, mw, ctrl.fn)`) 3, GraphQL resolver, finale-rest, `/metrics`·`/api/users` 같은 인증 없는 조회 |
| **JS sink 목록에 없음** | 7 | Juice Shop·dvws | js-yaml `load` 2, `vm.runInContext`·`needle.get`·pug compile·`res.render(…, {...req.body})`, 따로 정의한 해시 함수 안의 `md5` |
| **보안 헤더 검사 없음** | 5 | 5개 앱 | helmet 없음, `X-Frame-Options: ALLOWALL`, `X-Powered-By` |
| **입력(source)을 못 알아봄** | 5 | VAmPI·Juice Shop·dvws | 함수 인자로 넘어온 경로 인자, `({ query }: Request)` 구조 분해, zip 항목 이름, `req.files`(express-fileupload), JWT 헤더 |
| **로그 관련 규칙 없음** | 4 | vulnerable-python·express·dvws | 입력을 그대로 로그에(CRLF), 비밀값·세션을 로그에 |
| **비밀값 판정이 놓침** | 4 | Juice Shop·PyGoat | 비교문 `== "P@$$w0rd"`, `createHmac` 인자, Hashids salt, 값에 Testing |
| **XXE: 파서 옵션이 아닌 것** | 3 | vulnerable-python·dvws | 표준 ElementTree(외부 엔터티를 받지 않는데 README가 취약점으로 둠), dvws가 직접 만든 엔터티 확장 함수 2 (XXE·XML Bomb) |
| **SSTI 규칙 없음** | 3 | vulnerable-python·express·PyGoat | jinja2 `from_string(입력)`, `nunjucks.renderString(입력)` |
| **ReDoS 규칙 없음** | 3 | VAmPI·vulnerable-python·express | 중첩 반복 정규식, 입력을 패턴으로 |
| **JWT 세부** | 3 | dvws·Juice Shop | `algorithms`에 `'none'`, `jku` URL에서 키 받기, 알고리즘 고정 없음 |
| NoSQL 조건 객체 | 1 | Juice Shop | `update({ _id: req.body.id }, …)` — `inject-nosql`은 `$where`만 본다 |
| 그 밖에 규칙 없음 | 29 | | 디렉터리 목록(serve-index) 3, 신뢰할 수 없는 X-Forwarded-For 2, 예측 가능한 난수·세션 id 2, `<script>` 안 `{{ }}` 2, CSV·format·import·ctypes·redis eval 5, XPath·LDAP·XML 주입 3, 프로토타입 오염·CORS Origin 반사·GraphQL introspection·WebSocket Origin·`postMessage(token, '*')` 5, JSONP·`errorhandler()`·traceback 응답 3, express-session 쿠키 옵션·GET 쿼리 비밀번호·.ejs 안 `innerHTML`·Pillow `ImageMath.eval` 4 |

## 4. 오탐: 89개 → 19개 → 16개 → 20개

처음 잰 오탐 89개 중 70개를 PR #18에서 고쳤다. 사라진 발견 70개는 하나씩 대조해 모두 오탐으로 판정한 것이었고, 진짜 발견은 빠지지 않았다.

| 고친 패턴 | 없앤 오탐 | 어떻게 |
|---|---|---|
| 번역·화면 문구를 비밀값으로 (`"LABEL_PASSWORD": "Password"` 51개 등) | 54 | 번역 폴더(i18n·locale)의 이름 기반 탐지 끔(공급자 형식 키는 그대로), 라틴 밖 문자·마침표 낱말·autocomplete 값, HTML 안내문의 SQL 조건 예시 |
| 템플릿 `\|safe` 오판 (HTML 주석·설명문·`csrf_token`·Django 폼 필드) | 7 | `{{ }}` 안의 `\|safe`만 |
| 공개 흐름·함수 안 인증 확인 | 8 | 재설정·복구·회원가입 경로, `session.get("user")`·`user.get("role") != "admin"`·`validateToken`, SELECT만 하는 `.execute(`는 쓰기 아님 |
| 키를 고르려 JWT 헤더만 읽는 `decode` | 1 | `jwt.decode(...).header`만 제외 |

남은 19개 (이 중 라이브러리 TODO 3개는 2026-12-14에 `config-security-todo` 규칙을 없애며 사라져 지금은 16개):

| 패턴 | 오탐 수 | 예 |
|---|---|---|
| **막는 코드를 못 알아봄** | 7 | 허용 목록(dict 조회·호스트 목록) 뒤의 `open`·`urlopen`, 존재하는 키만 통과하는 파일 읽기 3, 같은 사이트 경로 리다이렉트, 식별자만 허용하는 JSONP callback |
| 사용자 개념이 없는 실습 앱의 쓰기 라우트 | 3 | PyGoat 단일 실습 앱 (`authz-no-auth-write`) |
| ~~라이브러리 TODO~~ (규칙 삭제) | 3 | Juice Shop의 three.js·타입 정의 |
| 검증 오류 고정 문구 | 3 | `/safe/*`의 파서 오류 문구 (`config-error-exposure`) |
| 그 밖에 | 3 | 인증에 쓰지 않는 `jwt.decode`(iat만 읽음), 고정 문구 `{{ error\|safe }}`, 공개 도서 조회 IDOR |

PR #20의 새 규칙(Angular·NoSQL)이 오탐 4개를 더했다 (2026-12-14 다시 검사해 하나씩 코드를 보고 판정):

| 패턴 | 오탐 수 | 예 |
|---|---|---|
| Angular `bypassSecurityTrustHtml`에 서버가 만든 값 | 2 | Juice Shop의 CAPTCHA SVG, 앱 고정 데이터인 챌린지 설명 |
| `$where`에 숫자로 바꾼 값 | 1 | Juice Shop 챗봇 도구의 `Number(id)` |
| 쿼리가 아닌 `{"$where": …}` 사전 | 1 | vulnerable-python `/adapter/mongo`의 응답 JSON |

## 5. 검증 중 발견한 We-Scope 자체 버그

1. **PEM 개인키 본문이 가려지지 않음** (Juice Shop에서 발견) — PR #16에서 고침.
2. **비밀값 정규식이 아주 긴 한 줄에서 수십 초** — Tiredful API의 `static/rest_framework/js/coreapi-0.1.0.js` 2,040번째 줄(9만 4천 자)에서 `secrets/patterns.py`의 `ASSIGN_QUOTED` 한 번이 **40초**, 그 파일 하나에 63초가 걸렸다 (앱 전체 77.7초 중). 역추적 폭주로 보인다. 번들·벤더 JS가 있는 앱은 모두 영향을 받을 수 있어 "파일 1,000개 60초" 목표를 깨는 원인이 된다. → PR #19에서 고쳤다 (Tiredful API 41.1 → 10.3초).

## 6. 고칠 순서 (효과 큰 것부터, 이번 정답지 기준 추정)

| # | 개선 | 효과 |
|---|---|---|
| 1 | `ASSIGN_QUOTED` 역추적 고치기 (또는 한 줄 길이 상한) | 번들 JS 있는 앱 검사 시간 수십 초 단축 |
| 2 | JS sink 묶음: `node-serialize`, `md5()`, `vm.runInContext`, js-yaml `load`, `needle`, Angular `bypassSecurityTrust*`, EJS `<%- %>` | +20 |
| 3 | XXE 규칙 (Python·JS 파서 옵션) | +7 (6개 앱) |
| 4 | NoSQL `$where`·조건 객체 주입 | +5 |
| 5 | 보안 헤더 검사 (helmet·X-Frame-Options·X-Powered-By, 파일 단위) | +5 |
| 6 | 다른 파일 컨트롤러 핸들러를 라우트에 잇기 | +3 (connexion은 그다음) |

1은 PR #19, 2~4는 PR #20에서 했다. 다시 돌려 보니 탐지 99 → 120(50% → 61%)이다. 2에서 Angular 6·node-serialize 3·md5 2·EJS 2 = 13개, 3에서 4개, 4에서 4개를 더 찾았다 (예상 +32 중 +21: js-yaml·vm·needle·pug·res.render, 파서 옵션이 아닌 XXE, NoSQL 조건 객체는 아직이다). 오탐 줄이기(화면 문구·인증 판정)는 PR #18에서 끝났다.

## 7. 한계

- **정답지는 앱 문서를 근거로 Claude가 만들고, 'static·logic·runtime' 구분도 판단이 들어갔다.** 항목마다 근거 위치를 적어 두었으니 다르게 보면 `truth/<앱>.yml`을 고치고 다시 돌리면 된다. 사람이 한 번 검토하는 것이 좋다.
- 일치 판정은 같은 파일 + 줄 범위 ±3줄(FaultShop은 HTML 주석 줄을 가리려고 0줄) + 미리 정한 rule_id. 원인은 같아도 위치가 다르면 일치로 치지 않는다.
- '정답지 밖 실제 문제'는 규칙·파일 단위로 묶어 판정한 것이 많다.
- 앱마다 한 번씩만 돌렸고, 시간은 캐시·PC 상태에 따라 다르다.
- ChatGPT 보완 탐지는 켜지 않았다. 업무 로직 항목(이번 정답지에 70여 개)이 그 대상이라, 켜고 다시 재면 "AI가 무엇을 더 찾는가"를 숫자로 볼 수 있다.

## 다시 돌리기

```powershell
python -I -X utf8 bench/all.py C:\wescope-bench-apps --fetch
```

앱 폴더는 이 저장소 **밖**에 둔다 (스크립트가 막는다). `--fetch`는 없는 앱을 받고 [apps.yml](apps.yml)의 커밋으로 맞춘다. Windows에서는 Juice Shop 경로가 길어 짧은 폴더를 쓴다.
결과가 틀리지 않게 두 가지를 막는다: 앱 폴더에 고정 커밋과 다른 파일(수정·추가·ignore된 파일)이 있으면 멈추고, 탐지기가 끝까지 돌지 못하면(Semgrep 없음·예외 — `skipped`·`failed`) 그 앱의 결과를 쓰지 않는다.
결과: `results/<앱>.json`(rule_id·위치·심각도·검사 범위), `<앱>.compare.md`, `SUMMARY.md`. 전체 결과 `<앱>.full.json`은 대상 앱의 비밀값이 들어 있을 수 있어 gitignore.
한 앱만: `python -I bench/run.py <앱 폴더> <이름>` 다음 `python -I -X utf8 bench/compare.py <이름> [앱 폴더]`.
