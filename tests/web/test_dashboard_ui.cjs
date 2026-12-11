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
  assert.equal(tabCounts(result.findings).ai, 0);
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
  for (const kind of ["SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY", "SESSION_COOKIE_SAMESITE"]) {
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

test("목록: 수정안 검증 상태와 AI 탭 (ChatGPT가 찾음 · 확인함)", async () => {
  const { groups, groupFix, VERIFY, tags } = await load("components/list.js");
  const { findings } = fixture("with-fix.json");
  const all = groups(findings, "all");
  assert.equal(VERIFY[groupFix(all.find((g) => g.rule_id === "config-weak-secret")).verification][0], "✓ 검증됨");
  assert.equal(groupFix(all.find((g) => g.rule_id === "inject-sql")), null);
  assert.deepEqual(groups(findings, "ai").map((g) => g.rule_id), ["ai-price-tampering", "authz-idor"]);
  assert.deepEqual(tags(all[0], "all", true), ["AI"]);
});

test("진행 표시: ChatGPT 단계와 진행 수", async () => {
  const { progressLabel, STAGES } = await load("components/topbar.js");
  assert.deepEqual(STAGES.map(([k]) => k), ["collect", "analyze", "organize", "ai", "save"]);
  assert.equal(progressLabel({ status: "queued", stage: null }), "대기 중…");
  assert.equal(progressLabel({ status: "running", stage: "analyze", ai_progress: null }), "정적 분석 중…");
  assert.equal(progressLabel({ status: "running", stage: "ai", ai_progress: { task: "fix", done: 3, total: 5 } }), "ChatGPT 분석 중… 수정안 3/5");
  assert.equal(progressLabel({ status: "running", stage: "ai", ai_progress: null }), "ChatGPT 분석 중…");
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

test("수정 대상은 화면에 보이는 열린 경고만 포함하고 새 검사에서 선택을 초기화한다", async () => {
  const { chosenFindings, createFixDrafts, sameFixSelection } = await load("components/fix-selection.js");
  const draftsFor = createFixDrafts();
  const finding = (fingerprint, change = "new", status = "open") => ({ fingerprint, change, status });
  const group = { findings: [finding("8"), finding("9"), finding("10"), finding("x", "unknown"),
    finding("d", "new", "dismissed"), finding("f", "fixed"), finding("ignored")] };
  const ignored = { ignored: {} };
  const current = draftsFor("repo", "scan1", "cookie");
  const chosen = (g, draft) => chosenFindings(g, ignored, draft).map((f) => f.fingerprint);
  assert.deepEqual(chosen(group, current), ["8", "9", "10"]);
  current.set("9", false);
  assert.deepEqual(chosen(group, draftsFor("repo", "scan1", "cookie")), ["8", "10"]);
  assert.deepEqual(chosen({ ...group, findings: group.findings.slice(1) }, current), ["10"]);
  assert.deepEqual(chosen(group, draftsFor("repo", "scan1", "debug")), ["8", "9", "10"]);
  const saved = { ...group, fix: { selected_fingerprints: ["10", "8"] } };
  assert.ok(sameFixSelection(saved.fix, chosenFindings(group, ignored, current)));
  assert.equal(sameFixSelection(saved.fix, [finding("9")]), false);
  assert.deepEqual(chosen(saved, draftsFor("other", "scan1", "cookie")), ["8", "10"]);
  assert.deepEqual(chosen(group, draftsFor("repo", "scan2", "cookie")), ["8", "9", "10"]);
});

test("위치 탭에서 두 곳을 선택해 요청하고 사본의 선택 밖 변경을 확인한다", async (t) => {
  const { renderDetail } = await load("components/detail.js");
  // detail.js가 쓰는 DOM 메서드와 이벤트만 제공해 실제 버튼/체크박스에 연결된 동작을 실행한다.
  class Element extends EventTarget {
    constructor(tag) { super(); this.tag = tag; this.children = []; this.dataset = {}; }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    all() { return [this, ...this.children.flatMap((c) => c instanceof Element ? c.all() : [])]; }
    click() { if (!this.disabled) this.dispatchEvent(new Event("click")); }
  }
  const original = global.document;
  t.after(() => { if (original === undefined) delete global.document; else global.document = original; });
  global.document = { createElement: (tag) => new Element(tag) };
  const pane = new Element("section");
  const findings = [[8, "HTTPONLY"], [9, "SAMESITE"], [10, "SECURE"]].map(([line, flag]) => ({
    fingerprint: `fp-${line}`, rule_id: "config-cookie-flags", severity: "MEDIUM", status: "open", change: "new",
    location: { file: "app.py", line }, extra: { kind: `SESSION_COOKIE_${flag}` }, evidence: flag,
  }));
  const group = { rule_id: "config-cookie-flags", severity: "MEDIUM", findings };
  const calls = [];
  const props = { group, tab: "all", firstScan: true, names: {}, repo: { id: "demo" },
    result: { scan_id: "demo-scan", findings }, actions: { makeFix: (...args) => calls.push(args) } };
  const button = (label) => pane.all().find((el) => el.tag === "button" && el.textContent === label);
  const boxes = () => pane.all().filter((el) => el.type === "checkbox");
  const toggle = (el, value) => { el.checked = value; el.onchange({ target: el }); };
  renderDetail(pane, props);
  button("위치 선택").click();
  assert.deepEqual(boxes().map((b) => b.checked), [true, true, true]);
  boxes().forEach((b) => toggle(b, false));
  assert.ok(button("선택 0곳 · 수정안 만들기").disabled);
  assert.ok(button("수정 요청 프롬프트 복사").disabled);
  toggle(boxes()[0], true);
  toggle(boxes()[2], true);
  renderDetail(pane, props);
  assert.deepEqual(boxes().map((b) => b.checked), [true, false, true]);
  button("선택 2곳 · 수정안 만들기").click();
  assert.deepEqual(calls, [["config-cookie-flags", false, ["fp-8", "fp-10"], "demo-scan"]]);

  group.fix = { selected_fingerprints: ["fp-8", "fp-10"], verification: "partial", diff: "demo diff",
    checks: { reasons: ["9행의 값도 바뀌었어요"], selection: findings.map((f) => ({
      file: f.location.file, line: f.location.line, kind: f.extra.kind, selected: f.location.line !== 9,
      status: f.location.line === 9 ? "changed" : "resolved",
    })) } };
  renderDetail(pane, props);
  const text = pane.all().map((el) => el.textContent).filter(Boolean);
  assert.ok(text.includes("이 수정안을 요청한 위치"));
  assert.ok(text.includes("9행의 값도 바뀌었어요"));
  assert.ok(text.includes("검토 필요 · 선택하지 않은 경고도 변경됐어요"));
  assert.ok(text.includes("선택 안 함 · app.py:9 · SESSION_COOKIE_SAMESITE — 선택 밖 변경"));
  assert.ok(text.includes("선택 · app.py:10 · SESSION_COOKIE_SECURE — 경고 해결"));
  button("선택 2곳 · 다른 수정안").click();
  assert.deepEqual(calls[1], ["config-cookie-flags", true, ["fp-8", "fp-10"], "demo-scan"]);
});

test("선택 범위를 벗어난 diff를 수정 요청 프롬프트에 다시 넣지 않는다", async () => {
  const { buildPrompt } = await load("components/prompt.js");
  const [f] = fixture("first-scan.json").findings;
  const group = { severity: "MEDIUM", findings: Array.from({ length: 11 }, (_, i) => ({
    ...f, location: { file: "conf.py", line: i + 1 } })),
    fix: { diff: "outside-scope-diff", verification: "partial",
      checks: { selection: [{ selected: false, status: "changed" }] } } };
  const text = buildPrompt({ repo: { name: "demo" }, result: {}, group, selectedOnly: true });
  assert.match(text, /선택하지 않은 경고도 바뀌었어요/);
  assert.match(text, /conf\.py:11/);
  assert.doesNotMatch(text, /outside-scope-diff/);
});
