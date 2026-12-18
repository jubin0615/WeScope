import shutil
from types import SimpleNamespace

import pytest

from conftest import materialize
from wescope.analyzers.base import Analyzer, AnalyzerResult, ToolMissing
from wescope.analyzers.registry import analyzers
from wescope.collector.inventory import AppProfile
from wescope.collector.snapshot import Target
from wescope.engine.aggregate import aggregate
from wescope.engine.runner import run_all
from wescope.engine.score import risk_score
from wescope.models.finding import Finding, Location, RawHit
from wescope.scan import run_scan

needs_semgrep = pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep 미설치")


class Fake(Analyzer):
    categories = ("WS-01",)
    languages = frozenset({"*"})

    def __init__(self, id, behavior, applies=True):
        self.id, self.behavior, self._applies = id, behavior, applies

    def applies(self, ctx):
        return self._applies

    def run(self, ctx):
        if isinstance(self.behavior, Exception):
            raise self.behavior
        return AnalyzerResult([RawHit("secret-hardcoded", "a.py", 1)])


def test_runner_isolates_failures():
    analyzers = [Fake("boom", ValueError("x")), Fake("tool", ToolMissing("없음")), Fake("na", None, applies=False),
                 Fake("ok", None)]
    hits, statuses = run_all(SimpleNamespace(rule_languages={}), analyzers)
    assert [(s.id, s.status) for s in statuses] == [("boom", "failed"), ("tool", "skipped"), ("na", "not_applicable"),
                                                    ("ok", "ok")]
    assert statuses[0].note == "ValueError" and statuses[1].note == "없음"
    assert len(hits) == 1
    with pytest.raises(ValueError):
        run_all(SimpleNamespace(rule_languages={}), analyzers, strict=True)


def finding(rule, severity, confidence, fp=None):
    return Finding(rule_id=rule, category="WS-05", cwe=None, owasp=None, severity=severity, confidence=confidence,
                   title_ko="", tech_name_ko="", why_ko="", fix_ko="", avoid_ko="", fix_example="", limitations_ko="",
                   location=Location("a.py", 1), evidence="", fingerprint=fp or f"{rule}{severity}{confidence}")


def test_risk_score_examples_from_rules_md():
    assert risk_score([finding("r1", "CRITICAL", "Likely")]) == 50
    assert risk_score([finding("r1", "HIGH", "Likely", "a"), finding("r2", "HIGH", "Likely", "b")]) == 51
    assert risk_score([finding(f"r{i}", "HIGH", "Potential") for i in range(5)]) == 63
    assert risk_score([finding("same", "HIGH", "Likely", str(i)) for i in range(5)]) == 66   # 같은 규칙은 상위 3건만
    assert risk_score([finding("todo", "INFO", "Potential")]) == 0


def test_dismissed_and_fixed_are_kept_but_not_counted():
    ctx = SimpleNamespace(source={}, profile=AppProfile(), skipped={}, rule_languages={}, routes=[])
    kept = finding("inject-sql", "HIGH", "Likely", "keep")
    ignored = finding("inject-xss", "HIGH", "Likely", "ignored")
    fixed = finding("inject-code", "HIGH", "Likely", "fixed")
    fixed.change = "fixed"
    result = aggregate([kept, ignored, fixed], [], ctx, ignored={"ignored"})
    assert {f.fingerprint: f.status for f in result.findings}["ignored"] == "dismissed"
    assert result.summary["severity"]["HIGH"] == 1 and result.summary["fixed"] == 1
    assert result.summary["risk_score"] == 30
    assert [f.id for f in result.findings] == ["F-001", "F-002", "F-003"] and result.findings[-1].change == "fixed"


@needs_semgrep
def test_fingerprints_survive_line_shifts(tmp_path):
    root, _ = materialize("vuln_flask", tmp_path)
    first = run_scan(Target("folder", str(root)))
    app = root / "app.py"
    app.write_text("\n\n\n" + app.read_text(encoding="utf-8"), encoding="utf-8")
    second = run_scan(Target("folder", str(root)), previous=first)
    assert {f.change for f in second.findings} == {"existing"}
    assert {f.fingerprint for f in second.findings} == {f.fingerprint for f in first.findings}


def test_new_fixed_unknown(tmp_path):
    root, _ = materialize("vuln_flask", tmp_path)
    app = root / "app.py"
    source = app.read_text(encoding="utf-8")
    first = run_scan(Target("folder", str(root)))

    app.write_text(source.replace("app.run(debug=True)", "app.run()"), encoding="utf-8")
    second = run_scan(Target("folder", str(root)), previous=first)
    changes = {(f.rule_id, f.change) for f in second.findings}
    assert ("config-debug", "fixed") in changes and second.summary["fixed"] == 1 and second.summary["new"] == 0

    third = run_scan(Target("folder", str(root)), previous=second)      # FIXED는 한 번만 보인다
    assert third.summary["fixed"] == 0

    app.write_text(source + "\ndef broken(:\n", encoding="utf-8")       # 파싱 실패 → 해결로 보지 않음
    fourth = run_scan(Target("folder", str(root)), previous=third)
    assert {f.change for f in fourth.findings if f.rule_id == "authz-idor"} == {"unknown"}
    assert not [f for f in fourth.findings if f.change == "fixed" and f.location.file == "app.py"]


RULE_LANGS = {a.id: a.rule_languages() for a in analyzers()}


def test_owasp_coverage_never_claims_a_whole_category_clean():
    """OWASP 분류는 CWE 수십 개를 묶는다: 발견이 없어도 '검사함 · 미발견'이 아니라 확인한 CWE를 적은 '부분 점검'."""
    from wescope.engine.coverage import owasp_coverage
    from wescope.models.scan_result import AnalyzerStatus
    statuses = [AnalyzerStatus("semgrep", ["WS-05", "WS-02", "WS-06"], ["python"], "ok"),
                AnalyzerStatus("secrets", ["WS-01"], ["*"], "ok")]
    rows = {r.code: r for r in owasp_coverage([], statuses, AppProfile(languages={"python": 3}), RULE_LANGS)}
    assert "clean" not in {r.state for r in rows.values()}
    assert "CWE-434" in rows["A06:2025"].notes[-1] and rows["A06:2025"].state == "partial"
    assert rows["A03:2025"].state == "skipped" and rows["A09:2025"].state == "manual"


def test_owasp_coverage_counts_only_rules_that_ran():
    """Codex 리뷰: JS 프로젝트·Semgrep 없음이면 A02 규칙(debug·쿠키·CORS)은 아무 검사기도 돌리지 않았다."""
    from wescope.engine.coverage import owasp_coverage
    from wescope.models.scan_result import AnalyzerStatus
    statuses = [AnalyzerStatus("semgrep", [], [], "skipped", note="semgrep이 설치되어 있지 않아요"),
                AnalyzerStatus("config", [], [], "not_applicable"),
                AnalyzerStatus("insecure_defaults", [], [], "ok")]
    rows = {r.code: r for r in owasp_coverage([], statuses, AppProfile(languages={"javascript": 3}), RULE_LANGS)}
    assert rows["A02:2025"].state == "skipped"
    assert not any("CWE-489" in n for n in rows["A02:2025"].notes)
    assert rows["A10:2025"].state == "partial" and "CWE-390" not in rows["A10:2025"].notes[-1]   # 예외 무시는 Python만


def test_every_catalog_rule_has_an_analyzer():
    from wescope.taxonomy import catalog
    from wescope.live.checks import CHECKS
    emitted = set().union(*(a.rule_languages() for a in analyzers()))
    assert emitted == set(catalog.rules_of("code"))
    assert [rule_id for rule_id, _ in CHECKS] == list(catalog.rules_of("live"))   # 사이트 점검은 점검 하나 = 규칙 하나


def test_retired_rule_findings_are_not_reported_fixed():
    """Codex 리뷰: 없앤 규칙의 예전 발견이 다음 검사에서 '해결됨'으로 보이면 안 된다."""
    from wescope.engine.compare import compare
    old = [finding("config-security-todo", "INFO", "Potential", fp="gone"), finding("config-debug", "MEDIUM", "Likely", fp="kept")]
    result = compare([], SimpleNamespace(findings=old), set(), "c2")
    assert [(f.rule_id, f.change) for f in result] == [("config-debug", "fixed")]


def test_evidence_is_clipped_around_the_masked_secret():
    """압축된 번들 한 줄도 증거는 200자 이하. 가린 비밀값이 뒤쪽에 있으면 그 둘레를 남긴다 (화면이 이 표시로 짝을 맞춘다)."""
    from wescope.engine.normalize import EVIDENCE_MAX, clip_evidence
    short = "x" * EVIDENCE_MAX
    assert clip_evidence(short) == short
    head = clip_evidence("y" * 5000)
    assert len(head) == EVIDENCE_MAX and head.endswith("…")
    for line in ["a" * 3000 + 'k="sk-a••••"' + "b" * 3000, "a" * 3000 + "sk-a••••", "a" * 150 + "sk-a••••" + "b" * 500]:
        clipped = clip_evidence(line)
        assert len(clipped) <= EVIDENCE_MAX and "sk-a••••" in clipped
    many = "".join(f"{'x' * 300}k{i}=\"sk-{i}••••\"" for i in range(30))       # 비밀값이 여럿인 번들 한 줄
    clipped = clip_evidence(many)
    assert len(clipped) <= EVIDENCE_MAX and all(f"sk-{i}••••" in clipped for i in range(8))
