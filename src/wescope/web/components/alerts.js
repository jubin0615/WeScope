// 공격 알림 목록 (ARCHITECTURE §4-2 Alert): 관측한 요청, 판정과 근거, 무엇·왜·어떻게. 코드 연결과 타임라인은 S5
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

function fold(key, className, summary, ...body) {
  const el = h("details", { className, open: opened.has(key) }, h("summary", {}, ...summary), ...body);
  el.addEventListener("toggle", () => (el.open ? opened.add(key) : opened.delete(key)));
  return el;
}

function alertRow(alert, setStatus) {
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
      textContent: ` · ${[alert.ip, alert.path, `${alert.count}회`, relTime(alert.last_seen)].filter(Boolean).join(" · ")}` })],
  h("p", { textContent: alert.verdict_reason_ko }),
  h("ul", { className: "alert-samples mono" }, ...observed.samples.map((s) =>
    h("li", { textContent: `${new Date(s.ts).toLocaleTimeString("ko-KR")}  ${s.line}` }))),
  h("p", {}, h("strong", { textContent: "왜 " }), rule.why_ko),
  h("p", {}, h("strong", { textContent: "어떻게 " }), rule.fix_ko),
  h("pre", { className: "code", textContent: rule.fix_example.trimEnd() }),
  h("p", { className: "muted small", textContent: `하지 말 것: ${rule.avoid_ko}` }),
  h("p", { className: "muted small", textContent: `한계: ${rule.limitations_ko}` }),
  toggle, error);
}

export function alertsPanel({ alerts, setStatus }) {
  const { main, low, dismissed } = alertGroups(alerts);
  const rows = (list) => list.map((a) => alertRow(a, setStatus));
  const more = (key, label, list) => list.length && fold(key, "alert-more", [h("span", { className: "muted", textContent: `${label} ${list.length}건` })], ...rows(list));
  return h("section", { className: "alerts-panel panel", ariaLabel: "공격 알림" },
    h("p", {}, h("strong", { textContent: "공격 알림" }), h("span", { className: "muted",
      textContent: main.length ? ` · 볼 것 ${main.length}건 (최근 14일)` : " · 지금 볼 알림이 없어요. 로그에 남지 않는 공격은 보이지 않아요" })),
    ...rows(main), more("low", "가벼운 알림", low) || null, more("dismissed", "무시한 알림", dismissed) || null);
}
