// 공격 알림 목록 (ARCHITECTURE §4-2 Alert): 관측한 요청, 판정과 근거, 코드 위치, 무엇·왜·어떻게. 아래에 타임라인
import { h, SEVERITIES, sevClass } from "../dom.js";
import { relTime } from "./topbar.js";

const VERDICT = { attempt: ["시도만 봄", ""], suspected_success: ["성공했을 수 있음", "tag-warn"], confirmed: ["내용까지 확인", "tag-good"] };
const opened = new Set();                 // 다시 그려도 펼친 알림을 유지한다

// 볼 것(열림·MEDIUM 이상, 심한 순) / 가벼운 것(열림·LOW 이하) / 무시한 것. 묶음 안은 서버 순서(최근 것부터) 그대로
export function alertGroups(alerts) {
  const open = alerts.filter((a) => a.status === "open");
  const rank = (a) => SEVERITIES.indexOf(a.severity);
  const medium = SEVERITIES.indexOf("MEDIUM");
  return { main: open.filter((a) => rank(a) <= medium).sort((a, b) => rank(a) - rank(b)),
    low: open.filter((a) => rank(a) > medium), dismissed: alerts.filter((a) => a.status === "dismissed") };
}

export const openAlert = (id) => opened.add(id);   // 관제 캐릭터의 [알림 보기]

function fold(key, className, summary, ...body) {
  const el = h("details", { className, open: opened.has(key) }, h("summary", {}, ...summary), ...body);
  el.dataset.key = key;
  el.addEventListener("toggle", () => (el.open ? opened.add(key) : opened.delete(key)));
  return el;
}

const short = (commit) => commit?.slice(0, 7);

// 어떤 검사 결과와 이었는지. 배포된 코드와 같다고 말할 수 있는 것은 version_match가 true일 때뿐이다
export function versionNote(alert) {
  if (alert.version_match) return `배포된 커밋 ${short(alert.deploy_commit)}을 검사한 결과와 이었어요`;
  if (alert.version_match === false) {
    return `배포된 코드(${short(alert.deploy_commit)})와 검사한 코드(${short(alert.scan_commit)})가 달라요. 줄 번호가 다를 수 있어요`;
  }
  return alert.deploy_commit ? "커밋에 없는 변경이나 코드 파일까지 함께 검사한 결과라, 배포된 코드와 같은지 알 수 없어요"
    : "공격 때 배포된 커밋을 몰라 최신 검사와 이었어요. 줄 번호가 다를 수 있어요";
}

// 코드 위치: 경로 → 라우트 → 그 함수에서 코드 검사가 이미 찾은 위험 → [수정안 보기]
function codeLink(alert, { inLatest, openCode }) {
  if (!alert.path) return null;
  const title = h("strong", { textContent: "코드 위치 " });
  if (!alert.scan_id) return h("p", {}, title, "코드를 다시 스캔하면 이 경로를 처리하는 코드를 찾아 드려요");
  const { route, related } = alert;
  if (!route) return h("p", {}, title, h("span", { className: "muted", textContent: "이 요청을 처리하는 코드를 하나로 정하지 못했어요 (정적 파일·없는 주소이거나, 앱이 받지 않는 방식(GET·POST 등)의 요청일 수 있어요)" }));
  return h("div", { className: "alert-code" },
    h("p", {}, title, h("span", { className: "mono", textContent: `${route.file}:${route.line} ${route.function}` }),
      h("span", { className: "muted", textContent: ` · ${route.label}${route.prefix_unknown ? " (앞부분 주소를 정하지 못해 끝부분만 맞춰 봤어요)" : ""}` })),
    related.length ? h("ul", { className: "alert-related" }, ...related.map((f) => h("li", {},
      h("span", { className: sevClass(f.severity), textContent: f.severity }), " ", h("strong", { textContent: f.title_ko }),
      h("span", { className: "muted", textContent: ` · ${f.file}:${f.line}${f.same_kind ? " · 이 공격과 같은 종류" : ""} ` }),
      inLatest(f.fingerprint)
        ? h("button", { type: "button", className: "btn btn-small", textContent: "수정안 보기", onclick: () => openCode(f.rule_id) })
        : h("span", { className: "muted", textContent: "최신 코드 검사에는 없어요" }))))
      : h("p", { className: "muted", textContent: "이 함수 안에서 코드 검사가 찾은 위험은 없어요. 안전하다는 뜻은 아니에요 (함수가 부르는 다른 코드는 보지 않아요)" }),
    h("p", { className: `small ${alert.version_match ? "muted" : "icon-warn"}`, textContent: versionNote(alert) }));
}

export const eventsTable = (events) => h("table", { className: "coverage" }, h("tbody", {}, ...events.map((e) => h("tr", {},
  h("td", { className: "mono", textContent: new Date(e.ts).toLocaleString("ko-KR") }), h("td", { textContent: e.kind }),
  h("td", { className: "mono", textContent: e.ip ?? "" }),
  h("td", { className: "mono", textContent: e.kind === "auth" ? `${e.extra.result} ${e.extra.user}`
    : `${e.method ?? ""} ${e.path ?? ""}${e.query ? `?${e.query}` : ""}`.trim() }),
  h("td", { textContent: e.status ?? e.extra.level ?? "" }), h("td", { textContent: e.bytes == null ? "" : `${e.bytes.toLocaleString()}바이트` })))));

// [이 알림의 요청 전체 보기]: 펼칠 때 불러온다. 다시 그려 이미 펼쳐진 상태로 생겨도 toggle이 한 번 온다
function allEvents(alert, api) {
  const el = fold(`events-${alert.id}`, "logs-events", ["이 알림의 요청 전체 보기"]);
  let loaded = false;
  el.addEventListener("toggle", async () => {
    if (!el.open || loaded) return;
    loaded = true;
    try {
      const { total, events } = await api(`/api/alerts/${alert.id}/events`);
      const note = !total ? "로그 줄이 남아 있지 않아요 (14일이 지나면 지워요)"
        : total > events.length ? `모두 ${total}줄 중 앞의 ${events.length}줄` : `모두 ${total}줄`;
      el.replaceChildren(el.firstChild, h("p", { className: "muted small", textContent: note }), eventsTable(events));
    } catch (err) {
      loaded = false;
      el.replaceChildren(el.firstChild, h("p", { className: "error", textContent: err.message }));
    }
  });
  return el;
}

function alertRow(alert, { api, setStatus, inLatest, openCode }) {
  const { rule, observed } = alert;
  const [verdict, tone] = VERDICT[alert.verdict];
  const dismissed = alert.status === "dismissed";
  const error = h("p", { className: "error", hidden: true });
  const toggle = h("button", { type: "button", className: "btn btn-ghost btn-small", textContent: dismissed ? "다시 열기" : "무시",
    onclick: async () => {
      toggle.disabled = true;
      try { await setStatus(alert.id, !dismissed); } catch (err) { error.textContent = err.message; error.hidden = false; toggle.disabled = false; }
    } });
  return fold(alert.id, "alert", [
    h("span", { className: sevClass(alert.severity), textContent: alert.severity }), " ",
    h("strong", { textContent: rule.title_ko }), " ", h("span", { className: `tag ${tone}`, textContent: verdict }),
    h("span", { className: "muted", title: new Date(alert.last_seen).toLocaleString("ko-KR"),
      textContent: ` · ${[alert.ip, alert.route ? `${alert.path} → ${alert.route.file}:${alert.route.line}` : alert.path, `${alert.count}회`, relTime(alert.last_seen)].filter(Boolean).join(" · ")}` })],
  h("p", { textContent: alert.verdict_reason_ko }),
  h("ul", { className: "alert-samples mono" }, ...observed.samples.map((s) =>
    h("li", { textContent: `${new Date(s.ts).toLocaleTimeString("ko-KR")}  ${s.line}` }))),
  codeLink(alert, { inLatest, openCode }),
  allEvents(alert, api),
  h("p", {}, h("strong", { textContent: "왜 " }), rule.why_ko),
  h("p", {}, h("strong", { textContent: "어떻게 " }), rule.fix_ko),
  h("pre", { className: "code", textContent: rule.fix_example.trimEnd() }),
  h("p", { className: "muted small", textContent: `하지 말 것: ${rule.avoid_ko}` }),
  h("p", { className: "muted small", textContent: `한계: ${rule.limitations_ko}` }),
  toggle, error);
}

// ---------- 타임라인: 코드 검사 → 배포 → 사이트 점검 → 공격 → 수정 ----------

const TIMELINE = { scan: "코드 검사", check: "사이트 점검", deploy: "배포", attack: "공격" };

export function timelineText(item) {
  const commit = item.commit ? ` · 커밋 ${short(item.commit)}` : "";
  if (item.kind === "deploy") return (item.first ? "배포된 버전을 처음 확인했어요" : "새 배포를 알아챘어요") + commit;
  if (item.kind === "attack") return `${item.ip ?? "여러 IP"} · ${item.titles.join(" · ")}`;
  const counts = SEVERITIES.filter((s) => item.severity[s]).map((s) => `${s} ${item.severity[s]}`).join(" ") || "찾은 위험 없음";
  const change = item.first ? "" : ` · NEW ${item.new} · FIXED ${item.fixed}`;
  return `${counts}${change}${item.kind === "scan" ? commit : ""}`;
}

export function timelinePanel(items) {
  return h("section", { className: "alerts-panel panel", ariaLabel: "타임라인" }, fold("timeline", "alert-more timeline", [
    h("strong", { textContent: "타임라인" }), h("span", { className: "muted", textContent: ` · 검사·배포·점검·공격 최근 ${items.length}개` })],
  h("ol", {}, ...items.map((item) => h("li", { className: `timeline-${item.kind}` },
    h("time", { className: "muted", dateTime: item.ts, textContent: new Date(item.ts).toLocaleString("ko-KR") }),
    h("strong", { className: item.kind === "attack" ? sevClass(item.severity) : "", textContent: TIMELINE[item.kind] }),
    h("span", { textContent: timelineText(item) }))))));
}

export function alertsPanel({ alerts, ...actions }) {
  const { main, low, dismissed } = alertGroups(alerts);
  const rows = (list) => list.map((a) => alertRow(a, actions));
  const more = (key, label, list) => list.length && fold(key, "alert-more", [h("span", { className: "muted", textContent: `${label} ${list.length}건` })], ...rows(list));
  return h("section", { className: "alerts-panel panel", ariaLabel: "공격 알림" },
    h("p", {}, h("strong", { textContent: "공격 알림" }), h("span", { className: "muted",
      textContent: main.length ? ` · 볼 것 ${main.length}건 (최근 14일)` : " · 지금 볼 알림이 없어요. 로그에 남지 않는 공격은 보이지 않아요" })),
    ...rows(main), more("low", "가벼운 알림", low) || null, more("dismissed", "무시한 알림", dismissed) || null);
}
