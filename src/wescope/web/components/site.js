// 사이트 점검 보기: 코드 검사 ↔ 사이트 점검 전환, 사이트 주소 등록, 점검 시작 (ARCHITECTURE §4-2·§7-1)
// 점검 결과는 코드 검사와 같은 ScanResult라 요약·목록·상세·검사 범위 화면을 그대로 쓴다.
import { h } from "../dom.js";
import { relTime, renderProgress } from "./topbar.js";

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

// 주소 입력 (처음 등록·바꾸기). 저장할 때 ssh·로그·배포 설정은 그대로 둔다 (S3에서 쓴다)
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
  const { api, repo, site, result, job, failed, busy, onCheck, onSaved } = props;
  const edit = () => el.replaceChildren(h("section", { className: "center panel" },
    urlForm({ api, repo, site, onSaved, onCancel: () => renderSitePanel(el, props) })));
  if (!site) {
    el.replaceChildren(h("section", { className: "center panel" },
      h("p", { className: "big", textContent: "배포된 사이트를 점검해 보세요" }),
      h("p", { className: "muted", textContent: "코드에 없는 배포 환경 문제(공개된 .env·디버그 화면·보안 헤더·쿠키 설정 등)를 찾아요." }),
      urlForm({ api, repo, site: null, onSaved })));
    return;
  }
  const check = h("button", { type: "button", className: "btn btn-primary", textContent: job ? "점검 중…" : "다시 점검",
    disabled: busy, onclick: onCheck });
  const bar = h("div", { className: "site-bar" },
    h("span", { className: "mono", textContent: site.url }),
    result && h("span", { className: "muted", title: new Date(result.scanned_at).toLocaleString("ko-KR"),
      textContent: ` · 마지막 점검 ${relTime(result.scanned_at)} · 요청 ${result.source.requests?.length ?? 0}건` }),
    h("span", { className: "spacer" }),
    h("button", { type: "button", className: "btn btn-ghost", textContent: "주소 바꾸기", disabled: Boolean(job), onclick: edit }),
    check);
  if (job) {
    el.replaceChildren(bar, h("section", { className: "center panel" }, renderProgress(job)));
  } else if (!result) {
    check.textContent = "점검 시작";
    el.replaceChildren(bar, h("section", { className: "center panel" },
      h("p", { className: failed ? "status-bad" : "", textContent: failed ? `점검하지 못했어요: ${failed}` : "아직 점검 결과가 없어요" }),
      h("p", { className: "muted small", textContent: SAFETY })));
  } else {
    el.replaceChildren(bar, ...(failed ? [h("p", { className: "status-bad", textContent: `점검하지 못했어요: ${failed}` })] : []));
  }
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
