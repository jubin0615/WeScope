"""선택한 위치로 만든 수정안을 사본에서 실제 정적분석으로 검증한다."""
from difflib import unified_diff

import pytest

from wescope.analyzers.config import ConfigAnalyzer
from wescope.collector.snapshot import Target
from wescope.llm.guards import Redactor
from wescope.llm.verify import verify
from wescope.scan import _rescanner, run_scan


HTTPONLY = "SESSION_COOKIE_HTTPONLY"
SECURE = "SESSION_COOKIE_SECURE"
SAMESITE = "SESSION_COOKIE_SAMESITE"
HEADER = "from flask import Flask\napp = Flask(__name__)\n" + "\n" * 5
FAULTSHOP = (HEADER + f'app.config["{HTTPONLY}"] = False\n'
             + f'app.config["{SAMESITE}"] = None\n' + f'app.config["{SECURE}"] = False\n')


@pytest.fixture
def check(tmp_path, monkeypatch):
    monkeypatch.setattr("wescope.scan.analyzers", lambda: [ConfigAnalyzer()])
    repo = tmp_path / "repo"
    repo.mkdir()

    def run(source, revised, selected, *, scoped=True, rescan=None):
        file = repo / "app.py"
        file.write_text(source, encoding="utf-8")
        before = run_scan(Target("folder", str(repo)), strict=True)
        group = [f for f in before.findings if f.extra.get("kind") in selected]
        assert len(group) == len(selected)
        patch = "".join(unified_diff(source.splitlines(True), revised.splitlines(True), "a/app.py", "b/app.py"))
        result = verify(repo, patch, Redactor([]), group, before.findings,
                        rescan or _rescanner(before.analyzers, git=False), selected_only=scoped)
        assert file.read_text(encoding="utf-8") == source
        return result

    return run


@pytest.mark.parametrize("shift", ["", "# inserted\n"])
def test_fs21_two_selected_only(check, shift):
    checks = check(FAULTSHOP, shift + FAULTSHOP.replace("False", "True"), {HTTPONLY, SECURE})
    assert checks["status"] == "verified", checks
    assert checks["reasons"] == []
    assert [(r["line"], r["kind"], r["selected"], r["status"]) for r in checks["selection"]] == [
        (8, HTTPONLY, True, "resolved"), (9, SAMESITE, False, "unchanged"), (10, SECURE, True, "resolved")]


@pytest.mark.parametrize("samesite", ['"Lax"', "None  # other edit"])
def test_fs07_edit_requires_review_even_if_it_still_triggers(check, samesite):
    checks = check(FAULTSHOP, FAULTSHOP.replace("False", "True").replace("None", samesite), {HTTPONLY, SECURE})
    assert checks["status"] == "partial"
    assert any("선택하지 않은" in reason and "app.py:9" in reason for reason in checks["reasons"])
    assert {(r["kind"], r["status"]) for r in checks["selection"]} == {
        (HTTPONLY, "resolved"), (SECURE, "resolved"), (SAMESITE, "changed")}
    assert not any("문제가 남아 있어요" in reason for reason in checks["reasons"])


def test_outside_edit_visible_if_rescan_fails(check):
    def unavailable(folder):
        raise RuntimeError("offline")

    checks = check(FAULTSHOP, FAULTSHOP.replace("False", "True").replace("None", '"Lax"'),
                   {HTTPONLY, SECURE}, rescan=unavailable)
    assert checks["status"] == "partial"
    assert any("선택하지 않은" in reason and "app.py:9" in reason for reason in checks["reasons"])
    assert {(r["kind"], r["status"]) for r in checks["selection"]} == {
        (HTTPONLY, "unknown"), (SECURE, "unknown"), (SAMESITE, "changed")}


def test_unselected_setting_on_same_line(check):
    source = HEADER + f"app.config.update({HTTPONLY}=False, {SECURE}=False)\n"
    checks = check(source, source.replace(f"{HTTPONLY}=False", f"{HTTPONLY}=True"), {HTTPONLY})
    assert checks["status"] == "verified", checks
    assert {(r["kind"], r["status"]) for r in checks["selection"]} == {
        (HTTPONLY, "resolved"), (SECURE, "unchanged")}


def test_does_not_mask_other_edits_on_same_line(check):
    source = HEADER + f"app.config.update({HTTPONLY}=False, {SECURE}=False)\n"
    checks = check(source, source.replace("False", "True"), {HTTPONLY})
    assert checks["status"] == "partial"
    assert {(r["kind"], r["status"]) for r in checks["selection"]} == {
        (HTTPONLY, "resolved"), (SECURE, "changed")}


def test_unselected_warning_under_another_rule(check):
    source = "DEBUG = True\n" + FAULTSHOP
    checks = check(source, "DEBUG = False\n" + FAULTSHOP.replace("False", "True"), {HTTPONLY, SECURE})
    assert checks["status"] == "partial"
    assert ("config-debug", "changed") in {(r["rule_id"], r["status"]) for r in checks["selection"]}


def test_selected_dynamic_value_is_inconclusive(check):
    revised = FAULTSHOP.replace("False", "get_flag()")
    checks = check(FAULTSHOP, revised, {HTTPONLY, SECURE})
    assert checks["status"] == "partial"
    assert {r["status"] for r in checks["selection"] if r["selected"]} == {"unknown"}


def test_legacy_whole_group_call_keeps_its_contract(check):
    revised = FAULTSHOP.replace("False", "True").replace("None", '"Lax"')
    checks = check(FAULTSHOP, revised, {HTTPONLY, SECURE}, scoped=False)
    assert checks["status"] == "verified" and "selection" not in checks
