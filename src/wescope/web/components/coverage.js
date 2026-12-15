// 검사 범위 탭: OWASP Top 10:2025 · 검사 도구 상태 (DASHBOARD.md §3-7)
import { h } from "../dom.js";
import { STATE_KO, ANALYZER_STATUS_KO, OWASP_SCOPE_TITLE, NOT_A_GUARANTEE, LIMITS } from "../wording.js";

const ICON = {
  vulnerable: ["⚠", "icon-bad"], clean: ["✓", "icon-good"], partial: ["◐", "icon-warn"],
  skipped: ["✕", "icon-muted"], not_applicable: ["–", "icon-muted"], manual: ["?", "icon-info"],
};

function table(rows, names, withNotes) {
  const head = ["카테고리", "상태", "발견", withNotes && "사유"].filter(Boolean);
  return h("table", { className: "coverage" },
    h("thead", {}, h("tr", {}, ...head.map((t) => h("th", { textContent: t })))),
    h("tbody", {}, ...rows.map((r) => {
      const [icon, tone] = ICON[r.state] ?? ["", ""];
      return h("tr", {},
        h("td", {}, h("span", { className: "mono", textContent: r.code }), ` ${names[r.code] ?? ""}`),
        h("td", {}, h("span", { className: `state-icon ${tone}`, ariaHidden: "true", textContent: icon }), STATE_KO[r.state] ?? r.state),
        h("td", { className: "num", textContent: r.findings ? String(r.findings) : "–" }),
        withNotes && h("td", { className: "muted", textContent: r.notes.join("; ") }));
    })));
}

const LIVE_NOTICE = "배포된 사이트에 GET·HEAD 요청만 보내 찾은 위험 후보예요. 공격 문자열은 보내지 않았고, 로그인 뒤 화면과 흔한 경로 밖은 보지 않았어요. 안전을 보증하지 않아요.";

function renderLiveCoverage(el, { result, names }) {
  el.replaceChildren(
    h("p", { className: "notice-blue", textContent: LIVE_NOTICE }),
    h("h3", { textContent: OWASP_SCOPE_TITLE }), table(result.owasp_coverage, names.owasp, true),
    h("details", { className: "tools", open: true },
      h("summary", { textContent: "점검 항목" }),
      h("ul", {}, ...result.analyzers.map((a) => h("li", {},
        h("span", { className: "mono", textContent: a.id }), ` ${names.rules?.[a.id] ?? ""} — `,
        `${ANALYZER_STATUS_KO[a.status] ?? a.status}${a.note ? ` (${a.note})` : ""}`))),
      h("p", { textContent: `보낸 요청 ${result.source.requests?.length ?? 0}건` })));
}

export function renderCoverage(el, { result, names }) {
  if (result.kind === "live") return renderLiveCoverage(el, { result, names });
  const langs = Object.keys(result.profile.languages ?? {}).join(", ") || "없음";
  const frameworks = (result.profile.frameworks ?? []).join(", ") || "없음";
  el.replaceChildren(
    h("p", { className: "notice-blue", textContent: NOT_A_GUARANTEE }),
    h("h3", { textContent: OWASP_SCOPE_TITLE }), table(result.owasp_coverage, names.owasp, true),
    names.standards && h("p", { className: "muted", textContent:
      `분류는 규칙의 CWE를 OWASP Top 10:2025 공식 CWE 목록과 대조해 정해요. 검사 항목 근거는 OWASP ASVS ${names.standards.asvs_version}, ` +
      `우선순위 참고는 ${names.standards.top25_year} CWE Top 25예요.` }),
    h("p", { className: "muted", textContent: "업무 로직 인가·결제·파일 간 흐름은 정적 분석으로 찾기 어려워 직접 확인이 필요해요." }),
    h("details", { className: "tools" },
      h("summary", { textContent: "검사 도구 상태" }),
      h("ul", {}, ...result.analyzers.map((a) => h("li", {},
        h("span", { className: "mono", textContent: a.id }),
        ` ${ANALYZER_STATUS_KO[a.status] ?? a.status}${a.note ? ` — ${a.note}` : ""} (${a.elapsed.toFixed(1)}초)`))),
      h("p", { textContent: `언어: ${langs} · 프레임워크: ${frameworks}` }),
      result.summary.skipped_files > 0 && h("p", { textContent: `읽지 못한 파일 ${result.summary.skipped_files}개` }),
      h("ul", { className: "limits" }, ...LIMITS.map((t) => h("li", { textContent: t })))));
}
