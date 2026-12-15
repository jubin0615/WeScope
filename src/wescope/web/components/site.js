// 사이트 점검 보기: 코드 검사 ↔ 사이트 점검 전환, 사이트 주소 등록, 점검 시작, 서버 로그(SSH) 설정·가져오기 (ARCHITECTURE §4-2·§7-1)
// 점검 결과는 코드 검사와 같은 ScanResult라 요약·목록·상세·검사 범위 화면을 그대로 쓴다.
import { h } from "../dom.js";
import { alertsPanel, eventsTable, timelinePanel } from "./alerts.js";
import { relTime, renderProgress } from "./topbar.js";
import { watchText } from "./watch.js";

export const VIEWS = [["code", "코드 검사"], ["live", "사이트 점검"]];
const SAFETY = "GET·HEAD 요청만 보내요. 공격 문자열은 보내지 않고, 등록한 주소의 호스트·포트에만 초당 2건, 한 번에 최대 100건까지예요. "
  + "내가 운영하는 사이트만 등록하세요.";

export function renderViewSwitch(el, { view, onView }) {
  el.replaceChildren(...VIEWS.map(([key, label]) => {
    const button = h("button", { type: "button", role: "tab", className: "tab", ariaSelected: String(key === view), textContent: label });
    button.addEventListener("click", () => onView(key));
    return button;
  }));
}

// 주소 입력 (처음 등록·바꾸기). 저장할 때 ssh·로그·배포 설정은 그대로 둔다 (서버 로그 칸에서 바꾼다)
function urlForm({ api, repo, site, onSaved, onCancel }) {
  const input = h("input", { type: "url", required: true, placeholder: "https://my-app.com", value: site?.url ?? "",
    ariaLabel: "점검할 사이트 주소", className: "input" });
  const error = h("p", { className: "error", hidden: true });
  const submit = h("button", { type: "submit", className: "btn btn-primary", textContent: site ? "저장하고 점검" : "등록하고 점검" });
  const form = h("form", { className: "site-form" },
    h("label", { className: "field" }, h("span", { textContent: "사이트 주소" }), input),
    h("p", { className: "muted small", textContent: SAFETY }),
    h("div", { className: "form-actions" }, submit,
      onCancel && h("button", { type: "button", className: "btn btn-ghost", textContent: "취소", onclick: onCancel }),
      site && h("button", { type: "button", className: "btn btn-ghost", textContent: "등록 해제", onclick: async () => {
        if (!window.confirm("사이트 등록을 해제할까요? 지난 점검 결과는 남아요.")) return;
        try { await api(`/api/repos/${repo.id}/site`, { method: "DELETE" }); onSaved(null); } catch (err) { show(err); }
      } })),
    error);
  const show = (err) => { error.textContent = err.message; error.hidden = false; submit.disabled = false; };
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    error.hidden = true;
    try {
      const saved = await api(`/api/repos/${repo.id}/site`, { method: "POST", body: {
        url: input.value.trim(), ssh: site?.ssh ?? null, logs: site?.logs ?? [], deploy: site?.deploy ?? null } });
      onSaved(saved, true);
    } catch (err) {
      show(err);
    }
  });
  return form;
}

// 결과 위 한 줄: 주소 · 마지막 점검 · [다시 점검] [주소 바꾸기]. 결과가 없으면 가운데 판
export function renderSitePanel(el, props) {
  const { api, repo, site, result, job, failed, busy, onCheck, onSaved, onPull, logsFailed, alerts, setAlert, timeline, inLatest, openCode, settings, openSettings } = props;
  const edit = () => el.replaceChildren(h("section", { className: "center panel" },
    urlForm({ api, repo, site, onSaved, onCancel: () => renderSitePanel(el, props) })));
  if (!site) {
    el.replaceChildren(h("section", { className: "center panel" },
      h("p", { className: "big", textContent: "배포된 사이트를 점검해 보세요" }),
      h("p", { className: "muted", textContent: "코드에 없는 배포 환경 문제(공개된 .env·디버그 화면·보안 헤더·쿠키 설정 등)를 찾아요." }),
      urlForm({ api, repo, site: null, onSaved })));
    return;
  }
  const check = h("button", { type: "button", className: "btn btn-primary", textContent: job?.kind === "live" ? "점검 중…" : "다시 점검",
    disabled: busy, onclick: onCheck });
  const bar = h("div", { className: "site-bar" },
    h("span", { className: "mono", textContent: site.url }),
    result && h("span", { className: "muted", title: new Date(result.scanned_at).toLocaleString("ko-KR"),
      textContent: ` · 마지막 점검 ${relTime(result.scanned_at)} · 요청 ${result.source.requests?.length ?? 0}건` }),
    h("span", { className: "spacer" }),
    h("button", { type: "button", className: "btn btn-ghost", textContent: "주소 바꾸기", disabled: Boolean(job), onclick: edit }),
    check);
  const watching = h("p", { className: "site-watch muted small" }, watchText(settings, site), " ",
    h("button", { type: "button", className: "link", textContent: "자동 감시 설정", onclick: () => openSettings("watch") }));
  const logs = [watching, logsPanel({ api, repo, site, job, busy, onSaved, onPull, logsFailed }),
    ...(site.last_pull ? [alertsPanel({ alerts, api, setStatus: setAlert, inLatest, openCode })] : []),
    ...(timeline.length ? [timelinePanel(timeline)] : [])];
  if (job?.kind === "logs") {
    el.replaceChildren(bar, ...logs);
  } else if (job) {
    el.replaceChildren(bar, h("section", { className: "center panel" }, renderProgress(job)));
  } else if (!result) {
    check.textContent = "점검 시작";
    el.replaceChildren(bar, ...logs, h("section", { className: "center panel" },
      h("p", { className: failed ? "status-bad" : "", textContent: failed ? `점검하지 못했어요: ${failed}` : "아직 점검 결과가 없어요" }),
      h("p", { className: "muted small", textContent: SAFETY })));
  } else {
    el.replaceChildren(bar, ...logs, ...(failed ? [h("p", { className: "status-bad", textContent: `점검하지 못했어요: ${failed}` })] : []));
  }
}

// ---------- 서버 로그 (SSH) ----------

const SSH_NOTE = "PC의 ssh 프로그램으로 접속해 로그를 읽기만 해요. 개인키는 경로만 저장하고 내용은 읽지 않아요 (비우면 ssh-agent·기본 키). "
  + "처음 보는 서버는 믿지 않으니 먼저 터미널에서 한 번 접속해 호스트 키를 저장하세요.";
const KINDS = ["access", "error", "auth", "modsec"];
let logsOpen = false;                     // 다시 그려도 펼친 상태를 유지한다
export const openLogs = () => { logsOpen = true; };

// 'kind 경로' 한 줄씩 → [{kind, path}]. 형식이 틀린 줄은 서버가 이유를 알려 준다
export function parseLogLines(text) {
  return text.split("\n").map((line) => line.trim()).filter(Boolean).map((line) => {
    const [kind, ...rest] = line.split(/\s+/);
    return KINDS.includes(kind) ? { kind, path: rest.join(" ") } : { kind: "access", path: line };
  });
}

export function pullSummary(last) {
  if (!last) return "아직 가져온 적 없어요";
  if (last.error) return `가져오지 못함 (${last.error})`;
  const deploy = last.deploy_changed ? " · 새 배포 감지 → 사이트 점검" : "";
  const alerts = last.alerts ? ` · 새 알림 ${last.alerts}건` : "";
  return `마지막 가져오기 ${relTime(last.pulled_at)} · 새 이벤트 ${last.new}건${alerts}${last.broken ? ` · 형식이 다른 줄 ${last.broken}` : ""}${deploy}`;
}

function logsPanel({ api, repo, site, job, busy, onSaved, onPull, logsFailed }) {
  const ssh = site.ssh ?? {};
  const field = (label, attrs) => h("label", { className: "field" }, h("span", { textContent: label }), h("input", { className: "input", ...attrs }));
  const host = field("서버 주소", { value: ssh.host ?? "", placeholder: "192.168.0.10", required: true });
  const port = field("포트", { type: "number", min: 1, max: 65535, value: ssh.port ?? 22 });
  const user = field("사용자", { value: ssh.user ?? "", placeholder: "ubuntu", required: true });
  const key = field("개인키 경로 (선택)", { value: ssh.key_path ?? "", placeholder: "C:\\Users\\나\\.ssh\\id_ed25519" });
  const logLines = h("textarea", { className: "input mono", rows: 4, ariaLabel: "로그 경로",
    value: (site.logs ?? []).map((l) => `${l.kind} ${l.path}`).join("\n"),
    placeholder: "access /var/log/nginx/access.log\nerror /var/log/nginx/error.log\nauth /var/log/auth.log" });
  const deploySource = h("select", { className: "input", ariaLabel: "배포 커밋 읽는 방법" },
    ...[["", "읽지 않음"], ["git", "git 폴더 (git rev-parse HEAD)"], ["file", "커밋이 적힌 파일 (첫 줄)"]]
      .map(([value, label]) => h("option", { value, textContent: label, selected: (site.deploy?.source ?? "") === value })));
  const deployPath = h("input", { className: "input mono", ariaLabel: "배포 경로", value: site.deploy?.path ?? "", placeholder: "/srv/app" });
  const out = h("div", { className: "logs-out" });
  const error = h("p", { className: "error", hidden: true });
  const show = (err) => { error.textContent = err.message; error.hidden = false; };
  const save = async () => {
    error.hidden = true;
    const body = { url: site.url, logs: parseLogLines(logLines.value),
      ssh: host.lastChild.value.trim() ? { host: host.lastChild.value.trim(), port: Number(port.lastChild.value) || 22,
        user: user.lastChild.value.trim(), key_path: key.lastChild.value.trim() || null } : null,
      deploy: deploySource.value ? { source: deploySource.value, path: deployPath.value.trim() } : null };
    return api(`/api/repos/${repo.id}/site`, { method: "POST", body });
  };
  const button = (label, primary, run) => h("button", { type: "button", className: `btn ${primary ? "btn-primary" : "btn-ghost"}`,
    textContent: label, disabled: busy, onclick: async (event) => {
      event.target.disabled = true;
      try { await run(); } catch (err) { show(err); } finally { event.target.disabled = busy; }
    } });
  const test = button("저장하고 연결 확인", false, async () => {
    const saved = await save();
    out.replaceChildren(h("p", { className: "muted", textContent: "접속하는 중…" }));
    const { results } = await api(`/api/repos/${repo.id}/site/ssh-test`, { method: "POST" });
    out.replaceChildren(h("ul", { className: "logs-test" }, ...results.map((r) => h("li", {},
      h("span", { className: `tag ${r.ok ? "tag-good" : "tag-warn"}`, textContent: r.ok ? "확인" : "문제" }),
      h("span", { className: "mono", textContent: ` ${r.target} ` }), r.message))));
    onSaved(saved, false, true);
  });
  const pull = button("저장하고 로그 가져오기", true, async () => { onSaved(await save(), false, true); await onPull(); });
  const events = h("details", { className: "logs-events" }, h("summary", { textContent: "가져온 이벤트 보기 (최근 50건, 14일 보관)" }));
  events.addEventListener("toggle", () => events.open && api(`/api/repos/${repo.id}/site/events?limit=50`).then(({ total, events: rows }) =>
    events.replaceChildren(events.firstChild, h("p", { className: "muted small", textContent: `모두 ${total}건` }), eventsTable(rows))).catch(show));
  const panel = h("details", { className: "logs-panel panel", open: logsOpen || job?.kind === "logs" },
    h("summary", {}, h("strong", { textContent: "서버 로그" }), " ",
      h("span", { className: site.last_pull?.error || logsFailed ? "status-bad" : "muted",
        textContent: logsFailed ? `가져오지 못함 (${logsFailed})` : site.ssh ? pullSummary(site.last_pull) : "SSH로 서버 로그를 읽어 공격 시도를 찾아요 (선택)" })),
    job?.kind === "logs" ? renderProgress(job) : h("div", {},
      h("p", { className: "muted small", textContent: SSH_NOTE }),
      h("div", { className: "logs-grid" }, host, port, user, key),
      h("label", { className: "field" }, h("span", { textContent: "로그 파일 (한 줄에 '종류 경로', 종류는 access·error·auth·modsec)" }), logLines),
      h("label", { className: "field" }, h("span", { textContent: "배포 커밋 (바뀌면 새 배포로 보고 사이트를 다시 점검해요)" }),
        h("div", { className: "logs-deploy" }, deploySource, deployPath)),
      h("div", { className: "form-actions" }, pull, test),
      error, out,
      ...(site.last_pull?.files ?? []).filter((f) => f.error || f.notes.length).map((f) =>
        h("p", { className: f.error ? "status-bad small" : "muted small", textContent: `${f.path}: ${f.error ?? f.notes.join(" · ")}` })),
      events));
  panel.addEventListener("toggle", () => { logsOpen = panel.open; });
  return panel;
}

// 사이트 점검 발견과 원인이 같은 코드 발견 (최신 코드 검사에서 열려 있는 것). 번들 속 키는 가린 값(앞 4글자 = 키 종류)이 같을 때만
const SAME_CAUSE = {
  "live-debug-page": ["config-debug"],
  "live-cookie-flags": ["config-cookie-flags"],
  "live-cors-reflect": ["config-cors-wildcard", "config-cors-credentials"],
};
export function codeCauses(live, codeFindings) {
  const open = codeFindings.filter((f) => f.status === "open" && f.change !== "fixed");
  if (live.rule_id === "live-bundle-secret") {
    const masked = live.extra.kind.slice(live.extra.kind.indexOf(":") + 1);
    return open.filter((f) => f.rule_id.startsWith("secret-") && f.evidence.includes(masked));
  }
  return open.filter((f) => SAME_CAUSE[live.rule_id]?.includes(f.rule_id));
}

// 상세 '위치' 탭: 보낸 요청과 받은 응답(관측), 그래서 내린 판단을 나눠 보인다
export function observedView(f) {
  const o = f.extra?.observed ?? {};
  const verdict = f.extra?.verdict === "confirmed" ? ["내용까지 확인", "tag-good"] : ["직접 확인 필요", "tag-warn"];
  const headers = Object.entries(o.headers ?? {});
  return h("div", { className: "observed" },
    h("p", {}, h("span", { className: `tag ${verdict[1]}`, textContent: verdict[0] }), ` ${f.extra?.verdict_reason_ko ?? ""}`),
    h("dl", { className: "meta" },
      h("dt", { textContent: "요청" }), h("dd", { className: "mono", textContent: `${o.method ?? "GET"} ${o.url ?? f.location.file}` }),
      h("dt", { textContent: "응답" }), h("dd", { textContent: `${o.status} · ${o.size ?? 0}바이트` }),
      ...headers.flatMap(([k, v]) => [h("dt", { textContent: k }), h("dd", { className: "mono", textContent: v })]),
      h("dt", { textContent: "증거" }), h("dd", { textContent: f.evidence })));
}
