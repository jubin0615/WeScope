// 관제 캐릭터와 말풍선 (PRD §4-8). 말하는 것: 새 MEDIUM 이상 알림, 관제 실패. "아무 일 없어요"는 말하지 않는다.
// 표정은 판정, 심각도는 배지로 나타낸다. 그림은 장식(aria-hidden)이고 뜻은 모두 문장에 있다.
import { h, sevClass } from "../dom.js";
import { relTime } from "./topbar.js";

const MOOD = { attempt: "attempt", suspected_success: "suspected", confirmed: "confirmed" };
const AFTER = { attempt: "로그에 성공한 흔적은 보이지 않아요.", suspected_success: "성공했을 수 있으니 먼저 확인하세요.",
  confirmed: "성공한 것을 확인했어요. 지금 확인하세요." };
export const LIMIT = "PC나 We-Scope가 꺼져 있는 동안은 실시간 알림이 없어요. 켜면 그동안의 로그를 한꺼번에 봐요.";

// 같은 말을 다시 하지 않기 위한 열쇠. 횟수가 늘어난 것은 새 말이 아니지만, 같은 알림의 판정·심각도가 오르면 새 말이다
export const newsKey = (item) => [item.kind, item.repo_id, ...(item.error ? [item.error] : [item.verdict, item.severity, ...item.ids])].join("|");

// 지금 말할 것 하나: 성공 확인·의심 → 관제 실패 → 시도. hushed는 사용자가 닫은 관제 실패 (복구되면 잊는다)
export function pickNews(news, hushed) {
  const rank = (n) => (n.kind === "alert" ? { confirmed: 0, suspected_success: 1, attempt: 3 }[n.verdict] : 2);
  return news.filter((n) => !hushed.has(newsKey(n))).sort((a, b) => rank(a) - rank(b))[0] ?? null;
}

// failing: 말풍선을 닫았어도 관제 실패가 이어지면 평상시 얼굴로 돌아가지 않는다
export function moodOf(item, { auto_watch: on, offline, failing }) {
  if (item?.kind === "alert" && !offline) return MOOD[item.verdict];
  return on && !offline && !item && !failing ? "calm" : "stopped";
}

export function speech(item) {
  if (item.kind === "pull_failed") return { title: "서버 로그를 읽지 못하고 있어요.", detail: item.error };
  if (item.kind === "check_failed") return { title: "사이트를 점검하지 못했어요.", detail: item.error };
  const more = item.ids.length > 1 ? `외 새 알림 ${item.ids.length - 1}건` : null;
  return { title: `${item.title_ko}.`, detail: `${AFTER[item.verdict]} ${[item.path, `${item.count}회`, more].filter(Boolean).join(" · ")}` };
}

// 자동 감시 상태 한 줄 (사이트 점검 보기). 마지막 가져온 시각은 여기 한 곳에서도 늘 보인다
export function watchText(settings, site) {
  if (!settings.auto_watch) return "자동 감시 꺼짐 · 직접 누를 때만 로그를 가져오고 점검해요.";
  const logs = site.ssh ? `로그 ${settings.watch_minutes}분마다` : "로그는 SSH를 등록하면";
  const last = site.ssh && site.last_pull ? ` · ${site.last_pull.error ? "가져오지 못함, 마지막 시도" : "마지막으로 가져온 때"} ${relTime(site.last_pull.pulled_at)}` : "";
  return `자동 감시 켜짐 · ${logs}, 사이트 점검 하루 한 번${last}. ${LIMIT}`;
}

function svg(tag, attrs, ...children) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
  el.append(...children);
  return el;
}

// We-Scope 로고의 조준 렌즈에 얼굴을 넣은 자체 캐릭터
const RING = "M39.31 8.09A25 25 0 0 1 55.91 24.69M55.91 39.31A25 25 0 0 1 39.31 55.91M24.69 55.91A25 25 0 0 1 8.09 39.31"
  + "M8.09 24.69A25 25 0 0 1 24.69 8.09M32 3.5v8M32 52.5v8M3.5 32h8M52.5 32h8";
const eye = (x, y, r) => svg("circle", { class: "eye", cx: x, cy: y, r });
const line = (d) => svg("path", { class: "line", d });
const FACES = {
  calm: () => [eye(25, 30, 2.6), eye(39, 30, 2.6), line("M26.5 37.5q5.5 4.5 11 0")],
  attempt: () => [line("M21 23.5h7M36 21.5l7-1.5"), eye(27, 30, 3), eye(41, 30, 3), line("M29 39.5h7")],   // 옆을 살핀다
  suspected: () => [line("M20.5 25l7-3.5M43.5 25l-7-3.5"), eye(25, 31, 3.2), eye(39, 31, 3.2), line("M26 41q3-3.5 6 0t6 0")],
  confirmed: () => [line("M19.5 24l7-4.5M44.5 24l-7-4.5"), eye(25, 30.5, 3.8), eye(39, 30.5, 3.8),
    svg("ellipse", { class: "eye", cx: 32, cy: 41, rx: 4, ry: 4.6 })],
  stopped: () => [line("M21.5 30q3.5 3 7 0M35.5 30q3.5 3 7 0"), line("M29.5 39.5h5")],   // 눈을 감고 있다
};

export function character(mood) {
  return svg("svg", { class: `character mood-${mood}`, viewBox: "0 0 64 64", width: 44, height: 44, "aria-hidden": "true", focusable: "false" },
    svg("circle", { class: "lens", cx: 32, cy: 32, r: 21 }), svg("path", { class: "ring", d: RING }), ...FACES[mood]());
}

// 말풍선. 화면 읽기 프로그램에는 index.html의 #say·#say-now가 한 번만 읽어 주므로 여기서는 읽지 않게 한다 (aria-live off)
export function renderBubble(el, { item, showRepo, tail, onOpen, onClose }) {
  el.className = "bubble";
  el.replaceChildren();
  el.hidden = !item;
  if (!item) return;
  const { title, detail } = speech(item);
  if (tail) el.classList.add("bubble-tail");
  el.append(h("p", {},
    item.severity && h("span", { className: sevClass(item.severity), textContent: item.severity }), item.severity && " ",
    showRepo && h("span", { className: "muted", textContent: `${item.repo} · ` }),
    h("strong", { textContent: title }), " ", h("span", { textContent: detail })),
  h("button", { type: "button", className: "btn btn-small", textContent: item.kind === "alert" ? "알림 보기" : "확인하기", onclick: onOpen }),
  h("button", { type: "button", className: "bubble-close", ariaLabel: "말풍선 닫기", textContent: "✕", onclick: onClose }));
}

// 성공이 확인된 CRITICAL만 하던 말을 끊고 읽는다(role=alert). 나머지는 차례를 기다린다(role=status)
export function announce(item) {
  const urgent = item?.verdict === "confirmed" && item.severity === "CRITICAL";
  const text = item ? [item.severity, item.repo, ...Object.values(speech(item))].filter(Boolean).join(" ") : "";
  document.getElementById("say").textContent = urgent ? "" : text;
  document.getElementById("say-now").textContent = urgent ? text : "";
}
