// 위치 탭의 선택은 검사와 규칙마다 기억한다. 화면에 보이는 열린 발견만 요청에 넣는다.
export function createFixDrafts() {
  const repos = new Map();
  return (repoId, scanId, ruleId) => {
    if (repos.get(repoId)?.scanId !== scanId) repos.set(repoId, { scanId, rules: new Map() });
    const rules = repos.get(repoId).rules;
    if (!rules.has(ruleId)) rules.set(ruleId, new Map());
    return rules.get(ruleId);
  };
}

export const selectable = (f, ignores) =>
  Boolean(f.fingerprint && f.status === "open" && f.change !== "fixed" && f.change !== "unknown" && !ignores[f.fingerprint]);

export function chosenFindings(group, ignores, draft) {
  const prior = group.fix?.selected_fingerprints;
  const initial = prior ? new Set(prior) : null;
  return group.findings.filter((f) => selectable(f, ignores)
    && (draft.get(f.fingerprint) ?? (initial ? initial.has(f.fingerprint) : true)));
}

export function sameFixSelection(fix, chosen) {
  const saved = fix?.selected_fingerprints;
  if (!saved || !chosen.length || chosen.length !== saved.length) return false;
  const ids = new Set(saved);
  return chosen.every((f) => ids.has(f.fingerprint));
}
