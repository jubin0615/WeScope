"""실행 시 결정되는 세션 쿠키 속성은 직전 경고가 해결됐다는 증거가 아니다."""
from difflib import unified_diff
from types import SimpleNamespace

import pytest

from wescope.analyzers.config import ConfigAnalyzer
from wescope.collector.snapshot import Target
from wescope.llm.guards import Redactor
from wescope.llm.verify import verify
from wescope.scan import _rescanner, run_scan


SECURE = "SESSION_COOKIE_SECURE"
HTTPONLY = "SESSION_COOKIE_HTTPONLY"
APP = "from flask import Flask\napp = Flask(__name__)\n"


@pytest.fixture(autouse=True)
def only_config(monkeypatch):
    monkeypatch.setattr("wescope.scan.analyzers", lambda: [ConfigAnalyzer()])


def test_cookie_history_marks_only_the_uncertain_setting_unknown(tmp_path):
    target = Target("folder", str(tmp_path))
    app, other = tmp_path / "app.py", tmp_path / "other.py"
    app.write_text(APP + f"app.config.update({SECURE}=False, {HTTPONLY}=False)\nDEBUG = True\n")
    other.write_text(APP + f"app.config.update({SECURE}=False)\n")
    before = run_scan(target, strict=True)

    app.write_text(APP + f"app.config.update({SECURE}=get_flag(), {HTTPONLY}=True)\nDEBUG = False\n")
    other.write_text(APP + f"app.config.update({SECURE}=True)\n")
    early = []
    after = run_scan(target, previous=before, strict=True, on_static=early.append,
                     ai=SimpleNamespace(model="unused"), ai_level="basic")
    assert len(early) == 1
    for result in (early[0], after):
        assert {(f.location.file, f.rule_id, f.extra.get("kind")): f.change for f in result.findings} == {
            ("app.py", "config-cookie-flags", SECURE): "unknown",
            ("app.py", "config-cookie-flags", HTTPONLY): "fixed",
            ("app.py", "config-debug", None): "fixed",
            ("other.py", "config-cookie-flags", SECURE): "fixed",
        }

    # 판단 보류였던 속성이 다음 검사에서 명시적으로 켜지면 그때 해결로 표시한다.
    app.write_text(APP + f"app.config.update({SECURE}=True, {HTTPONLY}=True)\n")
    final = run_scan(target, previous=after, strict=True)
    assert [(f.extra["kind"], f.change) for f in final.findings] == [(SECURE, "fixed")]


@pytest.mark.parametrize(("new_value", "expected"), [("get_flag()", "partial"), ("True", "verified")])
def test_fix_verification_checks_target_even_when_baseline_is_partial(tmp_path, new_value, expected):
    root = tmp_path / "repo"
    root.mkdir()
    original = f'app.config["{SECURE}"] = False'
    (root / "app.py").write_text(APP + original + f'\napp.config["{HTTPONLY}"] = other_flag()\n')
    (root / "other.py").write_text(APP + f'app.config["{SECURE}"] = other_flag()\n')
    baseline = run_scan(Target("folder", str(root)), strict=True)
    assert baseline.analyzers[0].status == "partial"
    assert len(baseline.findings) == 1
    new = f'app.config["{SECURE}"] = {new_value}'
    source = (root / "app.py").read_text()
    diff = "".join(unified_diff(source.splitlines(True), source.replace(original, new).splitlines(True),
                                "a/app.py", "b/app.py"))
    checks = verify(root, diff, Redactor([]), baseline.findings, baseline.findings,
                    _rescanner(baseline.analyzers, git=False))
    assert checks["status"] == expected, checks["reasons"]
    if expected == "partial":
        assert any(SECURE in reason and "app.py" in reason for reason in checks["reasons"])


def test_fix_moving_uncertain_setting_to_new_file_is_not_verified(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    original = f'app.config["{SECURE}"] = False\n'
    (root / "app.py").write_text(APP + original)
    (root / "other.py").write_text(APP + f"app.config.update({HTTPONLY}=get_flag())\n")
    baseline = run_scan(Target("folder", str(root)), strict=True)
    replacement = "from settings import configure\nconfigure(app)\n"
    diff = "".join(unified_diff((APP + original).splitlines(True), (APP + replacement).splitlines(True),
                                "a/app.py", "b/app.py"))
    new_file = ("import os\nfrom flask import current_app\ndef configure(app):\n    with app.app_context():\n"
                f'        current_app.config.update({SECURE}=os.getenv("SECURE") == "1")\n')
    diff += "".join(unified_diff([], new_file.splitlines(True), "/dev/null", "b/settings.py"))
    checks = verify(root, diff, Redactor([]), baseline.findings, baseline.findings,
                    _rescanner(baseline.analyzers, git=False))
    assert checks["status"] == "partial", checks["reasons"]
    assert any(SECURE in reason and "settings.py" in reason for reason in checks["reasons"])
