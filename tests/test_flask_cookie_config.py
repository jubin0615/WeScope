"""Flask 세션 쿠키 설정의 소스 위치와 최종 스캔에 남는 속성별 결과를 확인한다."""
import pytest

from wescope.collector.snapshot import Target
from wescope.scan import run_scan


APP = "from flask import Flask\napp = Flask(__name__)\n"
SECURE = "SESSION_COOKIE_SECURE"
HTTPONLY = "SESSION_COOKIE_HTTPONLY"
SAMESITE = "SESSION_COOKIE_SAMESITE"
CWE = {SECURE: "CWE-614", HTTPONLY: "CWE-1004", SAMESITE: "CWE-1275"}
ENABLED = f'app.config["{SECURE}"] = True\napp.config["{HTTPONLY}"] = True\n'


@pytest.fixture
def scan_cookie_flags(tmp_path, monkeypatch):
    # 이 규칙은 내장 Python 분석기가 담당한다. Semgrep 설치 여부와 무관하게 실행한다.
    monkeypatch.setattr("wescope.analyzers.semgrep.find_semgrep", lambda: None)
    root = tmp_path / "example"
    root.mkdir()

    def scan(body, *, prelude=APP, status="ok"):
        (root / "app.py").write_text(prelude + body + "\n", encoding="utf-8")
        result = run_scan(Target("folder", str(root)), strict=True)
        config = next(a for a in result.analyzers if a.id == "config")
        assert config.status == status
        if status == "partial":
            assert config.note.strip()
        return [f for f in result.findings if f.rule_id == "config-cookie-flags"]

    return scan


def assert_flags(findings, expected):
    """각 (설정 이름, 줄 번호)마다 정확히 한 건이 있고 근거 줄에 설정 이름이 있어야 한다."""
    actual = [(f.extra["kind"], f.location.line) for f in findings]
    assert sorted(actual) == sorted(expected)
    assert len({f.fingerprint for f in findings}) == len(findings)
    for f in findings:
        kind = f.extra["kind"]
        assert f.location.file == "app.py"
        assert f.cwe == CWE[kind]
        assert kind in f.evidence


@pytest.mark.parametrize(("body", "expected"), [
    (f'app.config["{SECURE}"] = False\napp.config["{HTTPONLY}"] = False', [(SECURE, 3), (HTTPONLY, 4)]),
    (f"app.config.from_mapping({SECURE}=False, {HTTPONLY}=False)", [(SECURE, 3), (HTTPONLY, 3)]),
    (ENABLED, []),
    (ENABLED + f"notes = {{}}\nnotes.update({SECURE}=False)", []),
], ids=["direct-off", "from-mapping-off", "direct-on", "unrelated-dict"])
def test_baseline_cases(scan_cookie_flags, body, expected):
    assert_flags(scan_cookie_flags(body), expected)


@pytest.mark.parametrize("method", ["update", "from_mapping"])
@pytest.mark.parametrize("arguments", [
    f"{SECURE}=False, {HTTPONLY}=True",
    f'{{"{SECURE}": False, "{HTTPONLY}": True}}',
], ids=["keywords", "literal-dict"])
def test_one_flag_disabled(scan_cookie_flags, method, arguments):
    assert_flags(scan_cookie_flags(f"app.config.{method}({arguments})"), [(SECURE, 3)])


@pytest.mark.parametrize("method", ["update", "from_mapping"])
def test_keyword_overrides_positional_mapping(scan_cookie_flags, method):
    args = f'{{"{SECURE}": False, "{HTTPONLY}": True}}, {SECURE}=True, {HTTPONLY}=False'
    assert_flags(scan_cookie_flags(f"app.config.{method}({args})"), [(HTTPONLY, 3)])


def test_two_settings_on_one_line_have_independent_fingerprints(scan_cookie_flags):
    line = f'app.config.update({{"{SECURE}": False, "{HTTPONLY}": False}})'
    before = scan_cookie_flags(line)
    after = scan_cookie_flags("# deployment settings\n" + line)
    assert_flags(before, [(SECURE, 3), (HTTPONLY, 3)])
    assert_flags(after, [(SECURE, 4), (HTTPONLY, 4)])
    assert {f.extra["kind"]: f.fingerprint for f in before} == {f.extra["kind"]: f.fingerprint for f in after}


def test_existing_keyword_update_keeps_its_historical_fingerprint(scan_cookie_flags):
    findings = scan_cookie_flags(f"app.config.update({SECURE}=False, {HTTPONLY}=False)")
    assert_flags(findings, [(SECURE, 3), (HTTPONLY, 3)])
    # Existing single result for this exact source at 41b0a9e (including the app.py path).
    assert next(f.fingerprint for f in findings if f.extra["kind"] == SECURE) == "4d7798a5991bd154"


def test_reports_location_of_each_keyword(scan_cookie_flags):
    source = f"app.config.from_mapping(\n    {SECURE}=False,\n    {HTTPONLY}=False,\n)"
    assert_flags(scan_cookie_flags(source), [(SECURE, 4), (HTTPONLY, 5)])


def test_runtime_values_are_not_guessed(scan_cookie_flags):
    source = (
        'import os\n'
        f'app.config["{SECURE}"] = os.getenv("SECURE") == "1"\n'
        f'app.config.update({{"{HTTPONLY}": os.getenv("HTTPONLY") == "1"}})\n'
        f'app.config.from_mapping({SECURE}=bool(os.getenv("SECURE")))'
    )
    assert_flags(scan_cookie_flags(source, status="partial"), [])


@pytest.mark.parametrize("prelude", [
    "from flask import Flask as MakeApp\nsite = MakeApp(__name__)\n",
    "import flask as web\nsite = web.Flask(__name__)\n",
])
def test_aliased_flask_import(scan_cookie_flags, prelude):
    assert_flags(scan_cookie_flags(f'site.config["{HTTPONLY}"] = False', prelude=prelude), [(HTTPONLY, 3)])


def test_current_app_config_alias_inside_function(scan_cookie_flags):
    prelude = "from flask import current_app as active\n"
    source = f'def configure():\n    cfg = active.config\n    cfg.update(**{{"{SECURE}": False}})'
    assert_flags(scan_cookie_flags(source, prelude=prelude), [(SECURE, 4)])


def test_unknown_unpack_can_override_earlier_literal(scan_cookie_flags):
    source = f'app.config.update({{"{SECURE}": False, **external}})'
    assert_flags(scan_cookie_flags(source, status="partial"), [])


def test_comprehension_binding_does_not_leak(scan_cookie_flags):
    source = (f'[app.config.update({SECURE}=False) for app in others]\n'
              f'app.config.update({HTTPONLY}=False)')
    assert_flags(scan_cookie_flags(source), [(HTTPONLY, 4)])


def test_non_flask_bindings_with_matching_keys(scan_cookie_flags):
    source = (
        'notes = {}\n'
        f'notes["{HTTPONLY}"] = False\n'
        'def annotate(app):\n'
        f'    app.config.update({SECURE}=False)\n'
        f'app.config["{HTTPONLY}"] = False\n'
        'class Notes:\n'
        '    config = {}\n'
        'app = Notes()\n'
        f'app.config["{SECURE}"] = False'
    )
    assert_flags(scan_cookie_flags(source), [(HTTPONLY, 7)])


def test_faultshop_session_cookie_excerpt(scan_cookie_flags):
    # 고정 커밋 a5bc2aaf의 app.py 8~10행 설정만 옮겼다. 9행은 FS-07, 8·10행은 FS-21이다.
    source = "\n" * 5 + (
        f'app.config["{HTTPONLY}"] = False\n'
        f'app.config["{SAMESITE}"] = None\n'
        f'app.config["{SECURE}"] = False'
    )
    assert_flags(scan_cookie_flags(source), [(HTTPONLY, 8), (SAMESITE, 9), (SECURE, 10)])
