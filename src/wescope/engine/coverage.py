"""검사 범위 (RULES.md §5). JSON에는 상태 코드만 두고, 한국어 문구는 보고서·화면이 붙인다.

vulnerable 취약 후보 · clean 검사함·미발견 · partial 부분 점검 · not_applicable 해당 없음 · skipped 건너뜀 · manual 수동 확인 필요
"""
from wescope.models.scan_result import CoverageRow
from wescope.taxonomy import catalog, owasp

MANUAL_OWASP = {"A09:2025"}   # 정적 분석이 닿지 않는 영역


def ws_coverage(findings, statuses, profile) -> list[CoverageRow]:
    """규칙 묶음(category)별 상태. 화면·보고서에는 보이지 않고 결과 JSON `coverage`에만 남는다 (분류 기준은 OWASP)."""
    rows = []
    for area in catalog.ws_areas():
        code = area["code"]
        related = [s for s in statuses if code in s.categories]
        count = sum(f.category == code for f in findings)
        notes = [f"{s.id}: {s.note or s.status}" for s in related if s.status in ("skipped", "failed", "partial")]
        ran = [s for s in related if s.status != "not_applicable"]
        if not related:
            state, notes = "skipped", ["이 버전에서 아직 검사하지 않는 영역이에요"]
        elif count:
            state = "vulnerable"
        elif not ran:
            state = "not_applicable"
        elif all(s.status in ("skipped", "failed") for s in ran):
            state = "skipped"
        else:
            unsupported = _unsupported(ran, profile)
            notes += [f"규칙이 없는 언어: {', '.join(unsupported)}"] if unsupported else []
            rules = [r for r in catalog.rules().values() if r["category"] == code]
            absence_only = bool(rules) and all(r["confidence"] == "Potential" for r in rules)
            partial = notes or absence_only
            state = "partial" if partial else "clean"
        rows.append(CoverageRow(code, state, count, notes))
    return rows


def owasp_coverage(findings, statuses, profile) -> list[CoverageRow]:
    """OWASP 카테고리마다: 그 카테고리로 분류되는 규칙(CWE 기준)과 그 규칙을 돌리는 검사기의 상태로 정한다."""
    rules = list(catalog.rules().values())
    rows = []
    for item in catalog.owasp_top10():
        code = item["code"]
        mine = [r for r in rules if owasp.classify(r["cwe"]) == code]
        groups = {r["category"] for r in mine}
        related = [s for s in statuses if groups & set(s.categories)]
        count = sum(f.owasp == code for f in findings)
        notes = [f"{s.id}: {s.note or s.status}" for s in related if s.status in ("skipped", "failed", "partial")]
        ran = [s for s in related if s.status != "not_applicable"]
        if count:
            state = "vulnerable"
        elif code in MANUAL_OWASP:
            state, notes = "manual", ["정적 분석으로 확인할 수 없는 영역이에요"]
        elif not mine:
            state, notes = "skipped", ["이 버전에는 이 분류의 규칙이 없어요"]
        elif not ran:
            state = "not_applicable"
        elif all(s.status in ("skipped", "failed") for s in ran):
            state = "skipped"
        else:
            unsupported = _unsupported(ran, profile)
            notes += [f"규칙이 없는 언어: {', '.join(unsupported)}"] if unsupported else []
            checked = sorted({r["cwe"] for r in mine}, key=lambda c: int(c.split("-")[1]))
            # OWASP 카테고리 하나는 CWE 수십 개를 묶는다. 일부만 보므로 '검사함 · 미발견'이라고 하지 않는다
            notes.append(f"이 분류의 CWE {len(item['cwes'])}개 중 {len(checked)}개만 확인해요: {', '.join(checked)}")
            state = "partial"
        rows.append(CoverageRow(code, state, count, notes))
    return rows


def _unsupported(statuses, profile) -> list[str]:
    supported = set().union(*(s.languages for s in statuses))
    if "*" in supported:
        return []
    return sorted(lang for lang in profile.languages if lang not in supported)
