// 상태·API·SSE·화면 조립. 화면은 ScanResult JSON과 ARCHITECTURE.md §7-1 API만 쓴다.
import { h, SEVERITIES } from "./dom.js";
import { renderStart } from "./components/start.js";
import { renderTopbar, renderProgress } from "./components/topbar.js";
import { renderSummary } from "./components/summary.js";
import { renderTabs } from "./components/tabs.js";
import { TABS, groups, tabCounts, keepSelection, renderList } from "./components/list.js";
import { renderDetail, showFixTab } from "./components/detail.js";
import { renderCoverage } from "./components/coverage.js";
import { openSettings } from "./components/settings.js";
import { VIEWS, codeCauses, openLogs, renderViewSwitch, renderSitePanel } from "./components/site.js";
import { openAlert } from "./components/alerts.js";
import { announce, character, moodOf, newsKey, pickNews, renderBubble } from "./components/watch.js";

const root = document.getElementById("app");
const OFFLINE = "서버와 연결이 끊겼어요. 터미널에서 wescope를 다시 실행하세요.";
const EMPTY = {
  new: "직전 검사보다 새로 생긴 위험 후보가 없어요",
  fixed: "직전 검사 뒤에 사라진 위험 후보가 없어요",
  ai: "ChatGPT가 찾거나 확인한 위험 후보가 없어요",
  dismissed: "오탐으로 표시한 항목이 없어요",
  all: "이 심각도의 위험 후보가 없어요",
};

const state = {
  repos: [], repoId: null, result: null, live: null, site: null, alerts: [], timeline: [], liveFailed: null, jobs: {}, failed: null, offline: false, selected: null, latestScan: null, auth: null,
  names: { owasp: {}, rules: {}, basis: {}, standards: null },   // GET /api/catalog: 코드값 → 이름. 못 받으면 코드만 보인다
  ignores: {},      // 이 프로젝트의 오탐 표시: 지문 → {reason, created_at} (GET /api/repos/{id}/ignores)
  settings: { theme: "system", auto_watch: true, watch_minutes: 10, character: true },   // GET /api/settings
  news: [], hushed: new Set(), said: null, pulls: null,   // 관제 캐릭터: 말할 것, 닫은 관제 실패, 마지막으로 읽어 준 것
  typing: null,   // 마지막으로 입력한 칸. 화면에 있는 동안은 자동으로 가져온 로그 때문에 다시 그리지 않는다 (적던 내용이 지워진다)
  ...loadView(),
};
const parts = {};     // 다시 그릴 때 유지하는 영역 (목록 스크롤 위치 보존)
const sources = {};   // 프로젝트별로 지켜보는 검사의 SSE. 다른 프로젝트 검사를 시작해도 앞선 검사를 놓치지 않는다

// 실패하면 서버의 {"detail"} 문장을 그대로 던진다. 서버에 닿지 못하면 offline 표시를 붙인다.
export async function api(path, { method = "GET", body } = {}) {
  let response;
  try {
    response = await fetch(path, {
      method,
      headers: body ? { "Content-Type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw Object.assign(new Error(OFFLINE), { offline: true });
  }
  const data = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) throw new Error(data?.detail || `요청이 실패했어요 (${response.status})`);
  return data;
}

// 고른 탭·심각도는 새로고침해도 유지. shortcut: 브라우저 localStorage, 전역 설정 API가 생기면 옮긴다 (DASHBOARD.md §8-2)
function loadView() {
  try {
    const saved = JSON.parse(localStorage.getItem("wescope.view")) || {};
    return { tab: [...TABS, "coverage"].includes(saved.tab) ? saved.tab : "all", severity: SEVERITIES.includes(saved.severity) ? saved.severity : null,
      view: VIEWS.some(([key]) => key === saved.view) ? saved.view : "code" };
  } catch {
    return { tab: "all", severity: null, view: "code" };
  }
}
function saveView() {
  try { localStorage.setItem("wescope.view", JSON.stringify({ tab: state.tab, severity: state.severity, view: state.view })); } catch { /* 저장 못 해도 화면은 동작 */ }
}

const repo = () => state.repos.find((r) => r.id === state.repoId);
const isTyping = () => Boolean(state.typing?.isConnected);   // 취소해서 폼이 사라졌으면 입력 중이 아니다
const jobHere = () => state.jobs[state.repoId] ?? null;
const visibleTabs = (result) => [
  ...TABS.filter((t) => ((t !== "new" && t !== "fixed") || result.baseline_scan)),
  "coverage"];

// ---------- 그리기 ----------

function render() {
  if (!state.repos.length) { announce(state.said = null); return renderStart(root, { api, onStarted: (data) => guard(() => started(data)) }); }
  parts.top = h("header", { className: "topbar" });
  renderTop();
  const views = h("nav", { className: "view-switch", role: "tablist", ariaLabel: "보기" });
  renderViewSwitch(views, { view: state.view, onView: (view) => { state.view = view; saveView(); render(); } });
  const body = state.view === "live" ? liveView() : state.result ? dashboard(state.result) : firstScan();
  parts.bubble = h("div", { ariaLive: "off" });
  renderNews();
  root.replaceChildren(parts.top, h("div", { className: "view-row" }, views, parts.bubble), ...body);
}

const currentNews = () => (state.offline ? null : pickNews(state.news, state.hushed));

// 관제 캐릭터의 말풍선만 다시 그린다 (목록·상세는 그대로)
function renderNews() {
  const item = currentNews();
  renderBubble(parts.bubble, { item, showRepo: state.repos.length > 1, tail: state.settings.character,
    onOpen: () => guard(() => openNews(item)), onClose: () => guard(async () => { await closeNews(item); renderTop(); renderNews(); }) });
  const key = item && newsKey(item);
  if (key !== state.said) { state.said = key; announce(item); }
}

async function closeNews(item) {
  if (item.kind === "alert") await api("/api/alerts/told", { method: "POST", body: { ids: item.ids } });
  else state.hushed.add(newsKey(item));
  state.news = state.news.filter((n) => n.kind !== "alert" || newsKey(n) !== newsKey(item));
}

async function openNews(item) {
  await closeNews(item);
  if (item.kind === "alert") openAlert(item.ids[0]);
  if (item.kind === "pull_failed") openLogs();
  Object.assign(state, { view: "live", repoId: item.repo_id, failed: null, liveFailed: null, selected: null });
  saveView();
  await loadResult();
  render();
  const row = item.kind === "alert" && root.querySelector(`[data-key="${item.ids[0]}"] > summary`);
  if (row) { row.scrollIntoView({ block: "nearest" }); row.focus(); }
}

// 사이트 점검: 주소·[다시 점검] 줄 아래에 코드 검사와 같은 요약·목록·상세 (결과 형식이 같다)
function liveView() {
  const job = jobHere();
  const siteJob = job?.kind === "live" || job?.kind === "logs" ? job : null;
  const pane = h("div", { className: "site-pane" });
  renderSitePanel(pane, { api, repo: repo(), site: state.site, result: state.live, job: siteJob, failed: state.liveFailed,
    logsFailed: state.logsFailed, busy: Boolean(job || state.offline), onCheck: () => guard(checkSite),
    onPull: pullLogs,   // 패널이 오류를 그 자리에 보인다
    alerts: state.alerts, setAlert: async (id, dismissed) => {
      const repoId = state.repoId;
      await api(`/api/alerts/${id}/dismiss`, { method: dismissed ? "POST" : "DELETE" });
      const [, alerts, timeline] = await loadSite(repoId);
      if (state.repoId === repoId) { Object.assign(state, { alerts, timeline }); render(); }
    },
    timeline: state.timeline, openCode, settings: state.settings, openSettings: settings,
    inLatest: (fingerprint) => openFindings().some((f) => f.fingerprint === fingerprint),
    onSaved: (saved, check, quiet) => guard(async () => {   // quiet: 연결 확인 결과를 지우지 않게 다시 그리지 않는다
      state.site = saved;
      state.typing = null;
      state.repos = await api("/api/repos");
      if (check) await checkSite(); else if (!quiet) render();
    }) });
  return [pane, ...(state.live && job?.kind !== "live" ? dashboard(state.live) : [])];
}

const openFindings = () => (state.result?.findings ?? []).filter((f) => f.status === "open" && f.change !== "fixed");

// 알림·사이트 점검 발견 → 코드 검사의 그 위험 (수정안 탭)
function openCode(ruleId) {
  Object.assign(state, { view: "code", tab: "all", severity: null, selected: ruleId });
  showFixTab();
  saveView();
  render();
}

async function pullLogs() {
  const repoId = state.repoId;
  const { scan_id } = await api(`/api/repos/${repoId}/site/pull`, { method: "POST" });
  if (state.repoId === repoId) state.logsFailed = null;
  watch({ scan_id, repo_id: repoId, status: "queued", stage: null, kind: "logs" });
  render();
}

async function checkSite() {
  const repoId = state.repoId;
  const { scan_id } = await api(`/api/repos/${repoId}/site/check`, { method: "POST" });
  if (state.repoId === repoId) state.liveFailed = null;
  watch({ scan_id, repo_id: repoId, status: "queued", stage: null, kind: "live" });
  render();
}

function renderTop() {
  if (parts.top?.querySelector("details[open]")) return;   // 프로젝트 메뉴를 보는 중이면 닫지 않는다
  renderTopbar(parts.top,
    { repos: state.repos, repo: repo(), result: state.result, job: jobHere(), failed: state.failed, offline: state.offline,
      auth: state.auth,
      character: state.settings.character && state.repos.some((r) => r.site) && character(moodOf(currentNews(),
        { ...state.settings, offline: state.offline, failing: state.news.some((n) => n.kind !== "alert") })) },
    { selectRepo: (id) => guard(() => selectRepo(id)), addRepo, rescan: () => guard(rescan), openCoverage: () => setTab("coverage"),
      connectChatGPT, openSettings: settings });
}

// 새 탭은 누르는 순간 열어야 팝업 차단을 피한다. 승인 주소를 받은 뒤 그 탭을 보낸다 (OpenAI 쪽이 이 창을 건드리지 못하게 opener를 끊는다)
function connectChatGPT() {
  const tab = window.open("", "_blank");
  if (tab) tab.opener = null;
  guard(async () => {
    try {
      const { url } = await api("/api/auth/login", { method: "POST" });
      if (tab) tab.location = url; else window.location.assign(url);
    } catch (err) {
      tab?.close();
      throw err;
    }
  });
}

async function refreshAuth() {
  const auth = await api("/api/auth").catch(() => null);
  if (JSON.stringify(auth) === JSON.stringify(state.auth)) return false;
  state.auth = auth;
  return true;
}

function settings(tab) {
  openSettings({ api, tab, repo: repo(), auth: state.auth, settings: state.settings, rules: state.names.rules, connectChatGPT,
    onRepo: (changed) => { state.repos = state.repos.map((r) => (r.id === changed.id ? changed : r)); },
    onSettings: (saved) => { state.settings = saved; if (isTyping()) { renderTop(); renderNews(); } else render(); },
    onAuth: async () => { await refreshAuth(); renderTop(); return state.auth; },
    onRemoved: () => guard(async () => {
      state.repos = await api("/api/repos");
      Object.assign(state, { repoId: state.repos[0]?.id ?? null, result: null, failed: null, selected: null });
      await loadResult();
      render();
    }) });
}

function firstScan() {
  const job = jobHere();
  if (job) {
    return [h("section", { className: "center panel" }, renderProgress(job),
      h("p", { className: "muted", textContent: "처음 검사는 프로젝트 크기에 따라 수십 초 걸릴 수 있어요" }))];
  }
  const retry = h("button", { type: "button", className: "btn btn-primary", textContent: "검사 시작", disabled: state.offline });
  retry.addEventListener("click", () => guard(rescan));
  return [h("section", { className: "center panel" },
    h("p", { className: state.failed ? "status-bad" : "", textContent: state.failed ? `검사하지 못했어요: ${state.failed}` : "아직 검사 결과가 없어요" }),
    retry)];
}

function dashboard(result) {
  const visible = visibleTabs(result);
  const tab = visible.includes(state.tab) ? state.tab : "all";
  // 저장된 거르기가 이 결과에 없는 심각도면 무시 (0인 버튼은 꺼져 있어 풀 수 없으므로)
  const severity = result.summary.severity[state.severity] ? state.severity : null;
  const summary = h("div", { className: "summary" });
  renderSummary(summary, { result, severity, showChanges: Boolean(result.baseline_scan),
    onSeverity: (s) => { state.severity = s; if (state.tab === "coverage") state.tab = "all"; saveView(); render(); },
    onTab: setTab });
  const tabs = h("nav", { className: "tabs", role: "tablist" });
  renderTabs(tabs, { tab, counts: tabCounts(result.findings), visible, onTab: setTab });
  if (tab === "coverage") {
    const pane = h("section", { className: "coverage-pane panel" });
    renderCoverage(pane, { result, names: state.names });
    return [summary, tabs, pane];
  }

  const list = groups(result.findings, tab, severity);
  if (tab === "all" && !severity && !list.length) {
    return [summary, tabs, h("section", { className: "center panel tint-green" },
      h("p", { className: "big", textContent: "✓ 이번 검사에서 찾은 위험 후보가 없어요" }),
      h("button", { type: "button", className: "link", textContent: "검사하지 못한 영역은 검사 범위 탭에서 확인하세요 →",
        onclick: () => setTab("coverage") }))];
  }
  parts.list = h("aside", { className: "list-pane panel", ariaLabel: "위험 목록" });
  parts.detail = h("section", { className: "detail-pane panel", ariaLabel: "상세" });
  renderPanes(list, tab, result);
  return [summary, tabs, h("div", { className: "panes" }, parts.list, parts.detail)];
}

// state.selected는 사용자가 고른 묶음. 지금 목록에 없으면 첫 묶음을 보여 주되 고른 것은 기억해 둔다 (탭을 돌아오면 다시 보임)
function renderPanes(list, tab, result) {
  const shown = keepSelection(list, state.selected);
  if (!list.length) {
    parts.list.replaceChildren(h("p", { className: "empty muted", textContent: EMPTY[tab] }));
    parts.detail.replaceChildren();
    return;
  }
  renderList(parts.list, { list, tab, selected: shown, firstScan: !result.baseline_scan,
    onSelect: (ruleId) => { state.selected = ruleId; renderPanes(list, tab, result); } });
  const group = list.find((g) => g.rule_id === shown);
  const causes = result.kind === "live" ? [...new Set(group.findings.flatMap((f) => codeCauses(f, openFindings())))] : [];
  renderDetail(parts.detail, { group, causes, tab, firstScan: !result.baseline_scan,
    names: state.names, repo: repo(), result, ignores: state.ignores, busy: Boolean(jobHere() || state.offline),
    actions: { makeFix, ignore, unignore, openCode } });
}

function setTab(tab) {
  state.tab = tab;
  saveView();
  render();
}

// ---------- 동작 ----------

async function guard(action) {
  try {
    await action();
  } catch (err) {
    if (err.offline) return goOffline();
    state.failed = err.message;
    render();
  }
}

async function loadResult() {
  const id = state.repoId;
  const last = repo()?.last_scan;
  const check = repo()?.last_check;
  const [result, ignores, live, [site, alerts, timeline]] = await Promise.all([last ? api(`/api/scans/${last.id}`) : null, id ? loadIgnores(id) : {},
    check ? api(`/api/scans/${check.id}`) : null, id ? loadSite(id) : [null, [], []]]);
  if (state.repoId === id) Object.assign(state, { result, ignores, live, site, alerts, timeline });   // 기다리는 사이 다른 프로젝트를 골랐으면 버린다
}

async function loadSite(repoId) {
  const site = await api(`/api/repos/${repoId}/site`);
  return [site, ...(site ? await Promise.all([api(`/api/repos/${repoId}/site/alerts`), api(`/api/repos/${repoId}/site/timeline`)]) : [[], []])];
}

const loadIgnores = async (repoId) =>
  Object.fromEntries((await api(`/api/repos/${repoId}/ignores`)).map(({ fingerprint, ...rest }) => [fingerprint, rest]));

// [오탐이에요]·[오탐 해제]: 다음 검사부터 결과에 반영된다. 지금은 표시 여부만 다시 읽어 상세에 보인다
const ignore = (fingerprints, reason) => eachIgnore(fingerprints, (repoId, fingerprint) =>
  api(`/api/repos/${repoId}/ignores`, { method: "POST", body: { fingerprint, reason } }));
const unignore = (fingerprints) => eachIgnore(fingerprints, (repoId, fingerprint) =>
  api(`/api/repos/${repoId}/ignores/${fingerprint}`, { method: "DELETE" }));

// API는 지문 하나씩 받는다. 중간에 실패해도 이미 바뀐 것은 상태에 반영하고, 오류는 상세가 그 자리에 보인다
// (실패했을 때 다시 그리면 그 오류 문장이 사라지므로 성공했을 때만 그린다)
async function eachIgnore(fingerprints, request) {
  const repoId = state.repoId;
  let failure = null;
  for (const fingerprint of fingerprints) {
    try { await request(repoId, fingerprint); } catch (err) { failure = err; break; }
  }
  const ignores = await loadIgnores(repoId).catch(() => null);
  if (ignores && state.repoId === repoId) state.ignores = ignores;
  if (failure) throw failure;
  render();
}

// [수정안 만들기]·[다른 수정안]: 같은 scan_id의 SSE로 진행을 보고, 끝나면 결과를 다시 읽는다
async function makeFix(ruleId, retry) {
  const repoId = state.repoId;
  const { scan_id } = await api(`/api/scans/${state.result.scan_id}/groups/${encodeURIComponent(ruleId)}/fix`,
    { method: "POST", body: { retry } });
  watch({ scan_id, repo_id: repoId, status: "queued", stage: null, rule_id: ruleId });
  render();
}

async function selectRepo(id) {
  Object.assign(state, { repoId: id, failed: null, liveFailed: null, selected: null });
  await loadResult();
  render();
}

function addRepo() {
  const dialog = h("dialog", { className: "dialog" });
  const body = h("div");
  const close = h("button", { type: "button", className: "dialog-close", ariaLabel: "닫기", textContent: "✕",
    onclick: () => dialog.close() });
  dialog.append(close, body);
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  renderStart(body, { api, onStarted: (data) => { dialog.close(); guard(() => started(data)); } });
  dialog.showModal();
}

async function started({ repo: added, scan_id }) {
  state.repos = await api("/api/repos");
  Object.assign(state, { repoId: added.id, result: null, failed: null, selected: null });
  watch({ scan_id, repo_id: added.id, status: "queued", stage: null });
  render();
}

async function rescan() {
  const repoId = state.repoId;   // 기다리는 사이 프로젝트를 바꿔도 요청한 프로젝트에 붙인다
  const { scan_id } = await api("/api/scans", { method: "POST", body: { repo_id: repoId } });
  if (state.repoId === repoId) state.failed = null;
  watch({ scan_id, repo_id: repoId, status: "queued", stage: null });
  render();
}

// 진행은 상단 바만 다시 그리고, 끝나면 조용히 전체를 다시 그린다 (토스트·알림 없음, 선택 유지)
function watch(job) {
  sources[job.repo_id]?.close();
  state.jobs[job.repo_id] = job;
  const source = sources[job.repo_id] = new EventSource(`/api/scans/${job.scan_id}/events`);
  const stop = () => { source.close(); if (sources[job.repo_id] === source) delete sources[job.repo_id]; };
  source.addEventListener("progress", ({ data }) => {
    const now = state.jobs[job.repo_id] = JSON.parse(data);
    if (job.repo_id !== state.repoId) return;
    state.result && !(state.view === "live" && ["live", "logs"].includes(now.kind)) ? renderTop() : render();
  });
  const finish = (failed) => ({ data }) => guard(async () => {
    stop();
    delete state.jobs[job.repo_id];
    state.repos = await api("/api/repos");
    const mine = job.repo_id === state.repoId;   // 목록을 받는 사이 프로젝트를 바꿨을 수 있어 받은 뒤에 본다
    const slot = { live: "liveFailed", logs: "logsFailed" }[job.kind] ?? "failed";   // 사이트 점검·로그 실패는 사이트 점검 보기에만
    if (mine && failed) state[slot] = JSON.parse(data).error || "알 수 없는 오류";
    if (mine && !failed) { state[slot] = null; await loadResult(); }
    render();
  });
  source.addEventListener("done", finish(false));
  source.addEventListener("failed", finish(true));
  // 연결이 끊기면 서버가 살아 있는지 보고 같은 검사를 다시 지켜본다 (이미 끝났으면 서버가 done을 바로 보냄)
  source.onerror = () => { stop(); setTimeout(() => resume(job), 2000); };
}

async function resume(job) {
  try {
    await api("/api/state");   // 서버가 살아 있고 이 브라우저를 아직 알아보는지 (티켓이 바뀌었으면 그 문장을 보인다)
  } catch (err) {
    if (err.offline) return goOffline();
    delete state.jobs[job.repo_id];
    state.failed = err.message;
    return render();
  }
  if (state.jobs[job.repo_id]?.scan_id === job.scan_id && !sources[job.repo_id]) watch(state.jobs[job.repo_id]);
}

async function checkServer() {
  try {
    await fetch("/healthz");
    await boot();
  } catch {
    goOffline();
  }
}

function goOffline() {
  state.offline = true;
  for (const repoId of Object.keys(sources)) { sources[repoId].close(); delete sources[repoId]; }
  state.jobs = {};
  render();
  setTimeout(checkServer, 10000);
}

async function boot() {
  try {
    const info = await api("/api/state");
    state.offline = false;
    Object.assign(state, { latestScan: info.latest_scan, pulls: info.pulls, news: info.news });
    await refreshAuth();   // GET /api/auth: 상단 바 ChatGPT 상태
    const saved = await api("/api/settings").catch(() => null);
    if (saved) { state.settings = saved; window.setTheme(saved.theme); }
    const names = await api("/api/catalog").catch(() => null);
    if (names) state.names = { owasp: Object.fromEntries(names.owasp.map((o) => [o.code, `${o.name_ko} (${o.name})`])),
      rules: Object.fromEntries(names.rules.map((r) => [r.id, r.tech_name_ko])),
      basis: Object.fromEntries(names.rules.map((r) => [r.id, r])), standards: names.standards };
    state.repos = info.repos ? await api("/api/repos") : [];
    const running = isQuiet(info.running) ? null : info.running;
    state.repoId = running?.repo_id ?? info.last_repo ?? state.repos[0]?.id ?? null;
    await loadResult();
    if (running) watch(running);
    render();
  } catch (err) {
    if (err.offline) return goOffline();
    root.replaceChildren(h("section", { className: "center panel" }, h("p", { className: "status-bad", textContent: err.message })));
  }
}

// 자동 감시가 넣은 작업. 10분마다 진행 표시로 화면을 가리거나 버튼을 끄지 않고, 끝난 결과만 반영한다
const isQuiet = (job) => ["schedule", "deploy"].includes(job?.trigger);

// 다시 그려도 보던 자리를 지킨다 (사용자가 누른 것이 아닐 때만 필요)
function renderInPlace() {
  const panes = ".alerts-panel, .list-pane, .detail-pane, .coverage-pane";
  const before = [root, ...root.querySelectorAll(panes)].map((el) => el.scrollTop);
  root.ariaLive = "off";            // 자동으로 다시 그릴 때마다 화면 전체를 읽지 않게
  render();
  [root, ...root.querySelectorAll(panes)].forEach((el, i) => { el.scrollTop = before[i] ?? 0; });
  setTimeout(() => { root.ariaLive = "polite"; }, 1000);
}

// 다른 곳(커밋 자동 검사·자동 감시)에서 시작·끝난 작업을 조용히 반영한다. 말은 관제 캐릭터만 한다 (PRD P6)
async function poll() {
  if (state.offline) return;
  try {
    const info = await api("/api/state");
    if (info.running && !isQuiet(info.running) && !state.jobs[info.running.repo_id]) watch(info.running);
    const authChanged = await refreshAuth();   // 다른 탭에서 ChatGPT 연결을 마쳤으면
    const newsChanged = JSON.stringify(info.news) !== JSON.stringify(state.news);
    state.news = info.news;
    const keys = new Set(info.news.map(newsKey));
    for (const key of state.hushed) if (!keys.has(key)) state.hushed.delete(key);   // 복구됐다가 다시 실패하면 다시 말한다
    if ((authChanged || newsChanged) && parts.top) renderTop();
    if (newsChanged && parts.bubble) renderNews();
    const scanned = info.latest_scan !== state.latestScan;
    if ((!scanned && info.pulls === state.pulls) || isTyping()) return;   // 입력 중이면 다음에 다시 본다
    Object.assign(state, { latestScan: info.latest_scan, pulls: info.pulls });
    state.repos = await api("/api/repos");
    await loadResult();
    if (isTyping()) return;
    if (scanned || state.view === "live") renderInPlace();   // 로그만 가져왔으면 코드 검사 보기는 바뀔 것이 없다
  } catch (err) {
    if (err.offline) goOffline();
  }
}

root.addEventListener("input", ({ target }) => { state.typing = target; });
setInterval(poll, 5000);
setInterval(() => state.result && !jobHere() && renderTop(), 60000);   // "n분 전" 갱신
document.addEventListener("click", (event) => {   // 펼친 메뉴(프로젝트·보고서) 바깥을 누르면 닫는다
  for (const menu of document.querySelectorAll("details.popover[open]")) if (!menu.contains(event.target)) menu.open = false;
});
boot();
