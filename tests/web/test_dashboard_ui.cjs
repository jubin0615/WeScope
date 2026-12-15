// 대시보드 순수 로직 테스트 (Node 내장 node:test, 의존성 없음): node --test tests/web/test_dashboard_ui.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const { pathToFileURL } = require("node:url");
const path = require("node:path");

const load = (file) => import(pathToFileURL(path.join(__dirname, "../../src/wescope/web", file)).href);

test("시작 화면: 폴더 경로와 GitHub 주소 중 하나만", async () => {
  const { target } = await load("components/start.js");
  assert.deepEqual(target("  C:\app ", "", "dev"), { body: { path: "C:\app" } });          // 폴더면 브랜치 무시
  assert.deepEqual(target("", "https://github.com/o/r", ""), { body: { github: "https://github.com/o/r" } });
  assert.deepEqual(target("", "https://github.com/o/r", " dev "), { body: { github: "https://github.com/o/r", branch: "dev" } });
  assert.equal(target("C:\app", "https://github.com/o/r", "").body, undefined);
  assert.match(target("C:\app", "https://github.com/o/r", "").error, /하나만/);
  assert.deepEqual(target(" ", "", ""), { error: null });
});

const fixture = (name) => require(path.join(__dirname, "../fixtures/results", name));

test("목록: 같은 rule_id 묶기와 엔진 순서", async () => {
  const { groups } = await load("components/list.js");
  const result = fixture("first-scan.json");
  const list = groups(result.findings, "all");
  assert.equal(list.length, new Set(result.findings.map((f) => f.rule_id)).size);
  assert.equal(list[0].rule_id, result.findings[0].rule_id);
  assert.equal(list.find((g) => g.rule_id === "secret-hardcoded").findings.length, 2);
  const order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  const sevs = list.map((g) => order.indexOf(g.severity));
  assert.deepEqual(sevs, [...sevs].sort((a, b) => a - b));               // 심각도 순서 유지
});

test("목록: 묶음 심각도는 가장 높은 것, 심각도 거르기는 발견 단위", async () => {
  const { groups } = await load("components/list.js");
  const { findings } = fixture("secrets-git.json");
  const env = groups(findings, "all").find((g) => g.rule_id === "secret-env-file");
  assert.equal(env.severity, "CRITICAL");
  assert.equal(env.findings.length, 2);
  const high = groups(findings, "all", "HIGH").find((g) => g.rule_id === "secret-env-file");
  assert.deepEqual(high.findings.map((f) => f.location.file), [".env.local"]);
});

test("탭: FIXED·오탐은 전체에서 빠지고 각 탭에만", async () => {
  const { groups, tabCounts } = await load("components/list.js");
  const result = fixture("rescan-new-fixed-dismissed.json");
  const ids = (tab) => groups(result.findings, tab).flatMap((g) => g.findings.map((f) => f.id));
  assert.deepEqual(ids("fixed"), ["F-024"]);
  assert.deepEqual(ids("dismissed").sort(), ["F-006", "F-023"]);
  assert.deepEqual(ids("new"), ["F-016"]);
  for (const id of ["F-024", "F-006", "F-023"]) assert.ok(!ids("all").includes(id), id);
  assert.deepEqual(Object.keys(tabCounts(result.findings)), ["all", "new", "fixed", "dismissed"]);
});

test("요약 숫자와 전체 탭이 같은 발견을 센다 (샘플 6개)", async () => {
  const { groups } = await load("components/list.js");
  for (const name of ["clean.json", "first-scan.json", "rescan-new-fixed-dismissed.json", "secrets-git.json", "semgrep-skipped.json", "with-fix.json"]) {
    const result = fixture(name);
    for (const [sev, count] of Object.entries(result.summary.severity)) {
      const shown = groups(result.findings, "all", sev).reduce((n, g) => n + g.findings.length, 0);
      assert.equal(shown, count, `${name} ${sev}`);
    }
  }
});

test("선택 유지: 같은 rule_id가 있으면 그대로, 없으면 첫 묶음", async () => {
  const { groups, keepSelection } = await load("components/list.js");
  const list = groups(fixture("first-scan.json").findings, "all");
  assert.equal(keepSelection(list, "inject-sql"), "inject-sql");
  assert.equal(keepSelection(list, "gone"), list[0].rule_id);
  assert.equal(keepSelection([], "inject-sql"), null);
});

test("위치 표기: 라우트 > 파일:줄 > 파일", async () => {
  const { where } = await load("components/list.js");
  assert.equal(where({ location: { file: "app.py", line: 41, route: "GET /orders/<id>" } }), "GET /orders/<id>");
  assert.equal(where({ location: { file: "app.py", line: 36, route: null } }), "app.py:36");
  assert.equal(where({ location: { file: ".env", line: 0, route: null } }), ".env");
});

test("상세 위치에서 같은 줄의 세션 쿠키 경고는 설정 이름으로 구분한다", async () => {
  const { place } = await load("components/prompt.js");
  const finding = { rule_id: "config-cookie-flags", location: { file: "app.py", line: 8 } };
  for (const kind of ["SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY"]) {
    assert.equal(place({ ...finding, extra: { kind } }), `app.py:8 · ${kind}`);
  }
  assert.equal(place(finding), "app.py:8");
  assert.equal(place({ ...finding, extra: { kind: "<임의의 값>" } }), "app.py:8");
  assert.equal(place({ ...finding, rule_id: "another-rule", extra: { kind: "SESSION_COOKIE_SECURE" } }), "app.py:8");
  assert.equal(place({ ...finding, location: { file: "settings.py", line: 0 }, extra: { kind: "SESSION_COOKIE_SECURE" } }), "settings.py");
});

test("상태 문장 시각: 방금 · n분 전 · n시간 전 · 날짜", async () => {
  const { relTime } = await load("components/topbar.js");
  const now = new Date(2026, 10, 25, 15, 0).getTime();
  const ago = (ms) => new Date(now - ms).toISOString();
  assert.equal(relTime(ago(30e3), now), "방금");
  assert.equal(relTime(ago(3 * 60e3), now), "3분 전");
  assert.equal(relTime(ago(5 * 3600e3), now), "5시간 전");
  assert.equal(relTime(new Date(2026, 10, 20, 9, 5).toISOString(), now), "11월 20일 09:05");
});

test("프롬프트: 근거 코드(비밀값 조각)를 넣지 않는다 — canary 0건", async () => {
  const { groups } = await load("components/list.js");
  const { buildPrompt } = await load("components/prompt.js");
  const result = structuredClone(fixture("secrets-git.json"));
  result.findings.forEach((f, i) => { f.evidence = `KEY="sk_live_CANARY${i}"`; });
  const repo = { name: "landing-page", branch: "main" };
  for (const group of groups(result.findings, "all")) {
    const text = buildPrompt({ repo, result, group });
    assert.doesNotMatch(text, /CANARY/, group.rule_id);
    assert.match(text, /발급처에서 폐기·재발급/);                          // WS-01 묶음
  }
});

test("프롬프트: 형식 — 프로젝트·문제·위치(10곳까지)·수정 방법", async () => {
  const { groups } = await load("components/list.js");
  const { buildPrompt } = await load("components/prompt.js");
  const result = structuredClone(fixture("first-scan.json"));
  const sql = groups(result.findings, "all").find((g) => g.rule_id === "inject-sql");
  const text = buildPrompt({ repo: { name: "shop", branch: null }, result, group: sql });
  assert.match(text, /^\[We-Scope 보안 수정 요청\]\n프로젝트: shop\n문제: SQL 인젝션.* — HIGH · CWE-89 · OWASP A05:2025\n위치: app\.py:36\n/);
  assert.match(text, /수정 예시:\n```\n/);
  assert.doesNotMatch(text, /발급처/);                                    // WS-01이 아니면 없음
  const many = { ...sql, findings: Array.from({ length: 12 }, (_, i) => ({ ...sql.findings[0], location: { file: "a.py", line: i + 1, route: null } })) };
  assert.match(buildPrompt({ repo: { name: "shop" }, result, group: many }), /위치: a\.py:1, .*a\.py:10 외 2곳\n/);
});

test("프롬프트: 수정안이 있으면 검증 상태와 diff·코드 밖에서 할 일", async () => {
  const { groups } = await load("components/list.js");
  const { buildPrompt } = await load("components/prompt.js");
  const result = fixture("with-fix.json");
  const list = groups(result.findings, "all");
  const weak = list.find((g) => g.rule_id === "config-weak-secret");
  const text = buildPrompt({ repo: { name: "shop" }, result, group: weak });
  assert.match(text, /\n제안 수정 \(We-Scope 검증됨: 적용·문법·재검사 통과\):\n```diff\n--- a\/app\.py\n/);
  assert.doesNotMatch(text, /수정 방법:/);
  assert.match(text, /\n코드 밖에서 할 일: .+ \/ .+\n확인: /);
  const failed = buildPrompt({ repo: { name: "shop" }, result, group: list.find((g) => g.rule_id === "inject-command") });
  assert.match(failed, /제안 수정 \(검증 안 됨: 참고용\):/);
  assert.doesNotMatch(failed, /코드 밖에서 할 일/);                      // follow_ups가 비면 줄째 생략
  const none = buildPrompt({ repo: { name: "shop" }, result, group: list.find((g) => g.rule_id === "inject-sql") });
  assert.match(none, /\n수정 방법: /);
});

test("목록: 수정안 검증 상태, 예전 결과의 AI 발견 태그", async () => {
  const { groups, groupFix, VERIFY, tags } = await load("components/list.js");
  const { findings } = fixture("with-fix.json");
  const all = groups(findings, "all");
  assert.equal(VERIFY[groupFix(all.find((g) => g.rule_id === "config-weak-secret")).verification][0], "✓ 검증됨");
  assert.equal(groupFix(all.find((g) => g.rule_id === "inject-sql")), null);
  assert.deepEqual(tags(all[0], "all", true), ["AI"]);   // with-fix.json에 남긴 예전 ChatGPT 보완 탐지 발견
});

test("진행 표시: 검사 단계와 수정안 단계", async () => {
  const { progressLabel, STAGES, FIX_STAGES } = await load("components/topbar.js");
  assert.deepEqual(STAGES.map(([k]) => k), ["collect", "analyze", "organize", "save"]);
  assert.deepEqual(FIX_STAGES.map(([k]) => k), ["fix", "save"]);
  assert.equal(progressLabel({ status: "queued", stage: null }), "대기 중…");
  assert.equal(progressLabel({ status: "running", stage: "analyze" }), "정적 분석 중…");
  assert.equal(progressLabel({ status: "running", stage: "fix", rule_id: "inject-sql" }), "ChatGPT 수정안 중…");
  assert.equal(progressLabel({ status: "running", stage: "save", rule_id: "inject-sql" }), "저장 중…");
});

test("diff 줄 색과 설정 창 제외 패턴 정리", async () => {
  const { diffClass } = await load("components/detail.js");
  assert.deepEqual(["--- a/app.py", "+++ b/app.py", "@@ -1 +1 @@", "-old", "+new", " same"].map(diffClass),
    ["diff-file", "diff-file", "diff-hunk", "diff-remove", "diff-add", ""]);
  const { parseLines } = await load("components/settings.js");
  assert.deepEqual(parseLines(" dist/ \r\n\n*.min.js\n  "), ["dist/", "*.min.js"]);
});

test("수정안: 심각도 거르기로 대표 발견이 빠져도 규칙의 수정안을 찾는다", async () => {
  const { groups, groupFix } = await load("components/list.js");
  const result = structuredClone(fixture("secrets-git.json"));
  const env = result.findings.filter((f) => f.rule_id === "secret-env-file");
  assert.deepEqual(env.map((f) => f.severity), ["CRITICAL", "HIGH"]);
  env[0].fix = { verification: "verified", diff: "--- a/x\n+++ b/x\n" };            // 서버는 대표(첫) 발견에 붙인다
  const high = groups(result.findings, "all", "HIGH").find((g) => g.rule_id === "secret-env-file");
  assert.deepEqual(high.findings.map((f) => f.severity), ["HIGH"]);                  // 보이는 위치는 거른 그대로
  assert.equal(groupFix(high)?.verification, "verified");
});

test("사이트 점검: 위치는 요청으로, 진행은 점검 단계로", async () => {
  const { place } = await load("components/prompt.js");
  const { progressLabel } = await load("components/topbar.js");
  const { findings } = fixture("live-check.json");
  const env = findings.find((f) => f.location.file === "/.env");
  assert.equal(place(env), "GET /.env");
  const header = findings.find((f) => f.rule_id === "live-header-missing");
  assert.equal(place(header), `GET / · ${header.extra.kind}`);
  assert.equal(progressLabel({ status: "running", stage: "check", kind: "live" }), "사이트 점검 중…");
  assert.equal(progressLabel({ status: "running", stage: "collect" }), "파일 수집 중…");
});

test("서버 로그: 'kind 경로' 줄 읽기, 마지막 가져오기 문장, 진행 단계", async () => {
  const { parseLogLines, pullSummary } = await load("components/site.js");
  assert.deepEqual(parseLogLines(" access /var/log/nginx/access.log\r\n\nauth   /var/log/auth.log\n/var/log/x.log"), [
    { kind: "access", path: "/var/log/nginx/access.log" }, { kind: "auth", path: "/var/log/auth.log" },
    { kind: "access", path: "/var/log/x.log" }]);
  assert.equal(pullSummary(null), "아직 가져온 적 없어요");
  assert.equal(pullSummary({ error: "시간 초과" }), "가져오지 못함 (시간 초과)");
  const recent = new Date().toISOString();
  assert.equal(pullSummary({ pulled_at: recent, new: 9, broken: 2, deploy_changed: true }),
    "마지막 가져오기 방금 · 새 이벤트 9건 · 형식이 다른 줄 2 · 새 배포 감지 → 사이트 점검");
  const { progressLabel } = await load("components/topbar.js");
  assert.equal(progressLabel({ status: "running", stage: "pull", kind: "logs" }), "로그 가져오기 중…");
});

test("공격 알림: 볼 것은 열린 MEDIUM 이상을 심한 순으로, 가벼운 것·무시한 것은 따로", async () => {
  const { alertGroups } = await load("components/alerts.js");
  const alert = (id, severity, status = "open") => ({ id, severity, status });
  const { main, low, dismissed } = alertGroups([alert("a", "MEDIUM"), alert("b", "LOW"), alert("c", "CRITICAL"),
    alert("d", "HIGH", "dismissed"), alert("e", "MEDIUM")]);
  assert.deepEqual([main, low, dismissed].map((list) => list.map((a) => a.id)), [["c", "a", "e"], ["b"], ["d"]]);
  const { progressLabel } = await load("components/topbar.js");
  assert.equal(progressLabel({ status: "running", stage: "detect", kind: "logs" }), "공격 시도 찾기 중…");
});

test("알림과 코드 연결: 배포된 코드와 같다는 말은 확인했을 때만, 타임라인 문장", async () => {
  const { versionNote, timelineText } = await load("components/alerts.js");
  const alert = { deploy_commit: "a".repeat(40), scan_commit: "b".repeat(40) };
  assert.match(versionNote({ ...alert, version_match: true }), /배포된 커밋 aaaaaaa/);
  assert.match(versionNote({ ...alert, version_match: false }), /aaaaaaa.*bbbbbbb.*달라요/);
  assert.match(versionNote({ ...alert, version_match: null }), /알 수 없어요/);
  assert.match(versionNote({ ...alert, deploy_commit: null, version_match: null }), /커밋을 몰라/);
  assert.equal(timelineText({ kind: "scan", first: false, new: 1, fixed: 2, commit: "c".repeat(40), severity: { HIGH: 3, LOW: 0 } }),
    "HIGH 3 · NEW 1 · FIXED 2 · 커밋 ccccccc");
  assert.equal(timelineText({ kind: "attack", ip: null, titles: ["가", "나"] }), "여러 IP · 가 · 나");
});

test("사이트 점검 발견 ↔ 코드 발견: 열려 있는 같은 원인만, 번들 키는 같은 종류만", async () => {
  const { codeCauses } = await load("components/site.js");
  const f = (rule_id, extra = {}) => ({ rule_id, status: "open", change: "existing", evidence: "", ...extra });
  const code = [f("config-debug"), f("config-debug", { change: "fixed" }), f("config-debug", { status: "dismissed" }),
    f("secret-hardcoded", { evidence: 'KEY = "sk-p••••"' }), f("secret-hardcoded", { evidence: 'KEY = "AKIA••••"' })];
  assert.deepEqual(codeCauses(f("live-debug-page"), code), [code[0]]);
  assert.deepEqual(codeCauses(f("live-bundle-secret", { extra: { kind: "openai:sk-p••••" } }), code), [code[3]]);
  assert.deepEqual(codeCauses(f("live-header-missing"), code), []);
});

test("관제 캐릭터: 성공 의심 → 관제 실패 → 시도 순으로 하나만, 닫은 실패는 다시 말하지 않는다", async () => {
  const { pickNews, newsKey, moodOf, speech } = await load("components/watch.js");
  const alert = (verdict, ids, extra = {}) => ({ kind: "alert", repo_id: "r", verdict, severity: "HIGH", title_ko: "SQL 주입을 시도했어요", path: "/search", count: 12, ids, ...extra });
  const down = { kind: "pull_failed", repo_id: "r", error: "시간 초과" };
  const tried = alert("attempt", ["a"]);
  const news = [tried, down, alert("suspected_success", ["b"])];
  assert.equal(pickNews(news, new Set()).ids[0], "b");
  assert.equal(pickNews(news.slice(0, 2), new Set()), down);
  assert.equal(pickNews(news.slice(0, 2), new Set([newsKey(down)])), tried);
  assert.equal(pickNews([], new Set()), null);
  assert.equal(newsKey(tried), newsKey({ ...tried, count: 99 }));                  // 횟수가 늘어난 것은 새 말이 아니다
  assert.notEqual(newsKey(tried), newsKey({ ...tried, verdict: "suspected_success" }));   // 판정·심각도가 오르면 새 말
  assert.notEqual(newsKey(tried), newsKey({ ...tried, severity: "CRITICAL" }));
  const on = { auto_watch: true };
  assert.deepEqual([moodOf(null, on), moodOf(tried, on), moodOf(news[2], on), moodOf(down, on), moodOf(null, { auto_watch: false }),
    moodOf(null, { ...on, offline: true }), moodOf(null, { ...on, failing: true }), moodOf(tried, { ...on, failing: true })],
  ["calm", "attempt", "suspected", "stopped", "stopped", "stopped", "stopped", "attempt"]);
  assert.deepEqual(speech(alert("attempt", ["a", "c", "d"])),
    { title: "SQL 주입을 시도했어요.", detail: "로그에 성공한 흔적은 보이지 않아요. /search · 12회 · 외 새 알림 2건" });
  assert.equal(speech(down).detail, "시간 초과");
});

test("자동 감시 상태 문장: 꺼짐·SSH 없음·마지막 가져온 때", async () => {
  const { watchText } = await load("components/watch.js");
  const on = { auto_watch: true, watch_minutes: 10 };
  assert.match(watchText({ auto_watch: false }, {}), /꺼짐/);
  assert.match(watchText(on, { ssh: null }), /SSH를 등록하면, 사이트 점검 하루 한 번\. PC나/);
  assert.match(watchText(on, { ssh: {}, last_pull: { pulled_at: new Date().toISOString() } }), /로그 10분마다.*마지막으로 가져온 때 방금\. PC나/);
  assert.match(watchText(on, { ssh: {}, last_pull: { error: "시간 초과", pulled_at: new Date().toISOString() } }), /가져오지 못함, 마지막 시도 방금/);
});
