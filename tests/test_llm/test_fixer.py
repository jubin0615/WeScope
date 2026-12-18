"""수정안 생성·검증 (AI.md §3): 대시보드 [수정안 만들기]와 같은 길(scan.fix_group)로, 가짜 ChatGPT로 끝까지.
Semgrep은 꺼서 빠르게 (재검사는 Python 탐지기로 충분)."""
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from conftest import materialize
from fake_chatgpt import FakeChatGPT, answer, replace_lines, sent_lines
from wescope.collector.snapshot import Target
from wescope.llm.client import LLMError
from wescope.scan import fix_group, scan_repo
from wescope.store import history, results

WEAK = 'app.config["SECRET_KEY"] = "dev"'
FIXED_WEAK = 'app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]'


@pytest.fixture(autouse=True)
def no_semgrep(monkeypatch):
    monkeypatch.setattr("wescope.analyzers.semgrep.find_semgrep", lambda: None)


@pytest.fixture
def app(tmp_path):
    return materialize("vuln_flask", tmp_path)


def tree_hash(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(path.relative_to(root).as_posix().encode() + path.read_bytes())
    return digest.hexdigest()


def by_rule(rules: dict):
    """rule_id → respond(payload). 다른 묶음에는 diff가 아닌 응답(→ failed)을 준다."""
    def respond(payload):
        make = rules.get(payload["rule"]["rule_id"])
        return make(payload) if make else answer("고칠 수 없어요")
    return respond


@pytest.fixture
def make(app, monkeypatch):
    """make(rule_id, fake) → (수정안, 저장된 결과). 처음 부르면 검사해 저장하고, 그 검사의 묶음에 수정안을 만든다."""
    root, _ = app

    def run(rule_id, fake, retry=False):
        monkeypatch.setattr("wescope.llm.client.connected", lambda: fake)
        repo = history.add_repo(Target("folder", str(root)))
        scan = results.latest(repo["id"]) or scan_repo(repo["id"])
        saved = fix_group(repo["id"], scan.scan_id, rule_id, retry=retry)
        return next(f.fix for f in saved.findings if f.rule_id == rule_id and f.fix), saved
    return run


def weak_secret_fix(payload):
    return answer(replace_lines(payload, "app.py", {WEAK: FIXED_WEAK}),
                  follow_ups=["배포 환경에 SECRET_KEY를 등록하세요"])


def test_verified_fix_is_attached_and_original_untouched(app, make):
    root, _ = app
    before = tree_hash(root)
    fake = FakeChatGPT(by_rule({"config-weak-secret": weak_secret_fix}))
    fix, result = make("config-weak-secret", fake)

    assert fix["verification"] == "verified" and fix["attempts"] == 1
    assert fix["checks"] == {"apply": True, "syntax": True, "rescan": True, "reasons": []}
    assert list(fix)[-5:] == ["verification", "checks", "attempts", "cache_key", "instruction_suspect"]
    assert fix["follow_ups"] == ["배포 환경에 SECRET_KEY를 등록하세요"]
    first = next(f for f in result.findings if f.rule_id == "config-weak-secret")
    assert first.fix is fix                                  # 묶음의 대표(첫) 발견에 붙는다
    assert len(fake.requests) == 1                           # 누른 묶음 하나만, 검사는 ChatGPT를 쓰지 않는다
    assert results.latest(result.repo).findings == result.findings        # 결과 JSON에 붙여 저장했다
    assert tree_hash(root) == before                                     # 사용자 코드는 고치지 않는다


def test_secrets_never_leave_and_placeholders_round_trip(app, make):
    root, planted = app

    def env_fix(payload):
        diff = replace_lines(payload, "app.py", {
            "OPENAI_API_KEY =": 'OPENAI_API_KEY = os.environ["OPENAI_API_KEY"]',
            "DATABASE_URL =": 'DATABASE_URL = os.environ["DATABASE_URL"]'})
        return answer(diff)

    fake = FakeChatGPT(by_rule({"secret-hardcoded": env_fix}))
    fix, result = make("secret-hardcoded", fake)

    sent = json.dumps(fake.requests, ensure_ascii=False)
    assert planted and not [s for s in planted if s in sent]             # 보낸 요청 어디에도 원문 없음
    assert "«WS_SECRET_1»" in sent
    assert fix["verification"] == "verified"                             # 자리표시를 복원해 적용·재검사했다
    assert "«WS_SECRET_" in fix["diff"] and not [s for s in planted if s in result.to_json()]


def test_failed_attempt_is_retried_with_reasons(make):

    def respond(payload):
        if payload["rule"]["rule_id"] != "config-weak-secret":
            return answer("x")
        if payload["previous_attempt"] is None:     # 첫 시도: 적용은 되지만 문법이 깨진다
            return answer(replace_lines(payload, "app.py", {WEAK: 'app.config["SECRET_KEY"] = os.environ["SECRET_KEY"'}))
        return weak_secret_fix(payload)

    fake = FakeChatGPT(respond)
    fix, _ = make("config-weak-secret", fake)
    assert fix["verification"] == "verified" and fix["attempts"] == 2
    retry = [r for r in fake.requests if r["task"] == "fix" and r["rule"]["rule_id"] == "config-weak-secret"][1]
    assert any("문법 오류" in reason for reason in retry["previous_attempt"]["failures"])


def test_fix_that_leaves_the_problem_is_partial_and_bad_diffs_fail(make):
    rules = {
        # 적용·문법은 되지만 약한 키가 그대로 → 재검사에서 남음
        "config-weak-secret": lambda p: answer(replace_lines(p, "app.py", {WEAK: WEAK + "  # TODO"})),
        # 묶음에 없는 파일을 고침 → 적용 전에 거절
        "config-cors-credentials": lambda p: answer("--- a/models.py\n+++ b/models.py\n@@ -1,1 +1,1 @@\n-x\n+y\n"),
    }
    fake = FakeChatGPT(by_rule(rules))
    (weak, _), (cors, _) = make("config-weak-secret", fake), make("config-cors-credentials", fake)
    assert weak["verification"] == "partial" and weak["attempts"] == 2
    assert weak["checks"]["apply"] and weak["checks"]["syntax"] and weak["checks"]["rescan"] is False
    assert any(r.startswith("문제가 남아 있어요: app.py:") for r in weak["checks"]["reasons"])
    assert cors["verification"] == "failed" and "고칠 대상이 아닌 파일" in cors["checks"]["reasons"][0]


def test_fix_touching_several_files_without_git_headers_applies(make):
    """모델은 '--- a/ +++ b/ @@'만 낸다. --recount가 다음 파일 머리줄을 앞 hunk의 삭제 줄로 읽으면 안 된다."""

    def respond(p):
        env = "--- /dev/null\n+++ b/.env.example\n@@ -0,0 +1 @@\n+SECRET_KEY=\n"
        return answer(replace_lines(p, "app.py", {WEAK: FIXED_WEAK}) + env)
    fix, _ = make("config-weak-secret", FakeChatGPT(by_rule({"config-weak-secret": respond})))
    assert fix["verification"] == "verified", fix["checks"]


@pytest.mark.parametrize("extra", [
    "diff --git a/models.py b/models.py\ndeleted file mode 100644\n--- a/models.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n",
    "diff --git a/models.py b/gone.py\nsimilarity index 100%\nrename from models.py\nrename to gone.py\n",
])
def test_deleting_or_renaming_files_is_rejected(make, extra):

    def respond(p):
        return answer(replace_lines(p, "app.py", {WEAK: FIXED_WEAK}) + extra)
    weak, _ = make("config-weak-secret", FakeChatGPT(by_rule({"config-weak-secret": respond})))
    assert weak["verification"] == "failed" and "지우거나" in weak["checks"]["reasons"][0]


def test_rescan_that_could_not_finish_is_not_verified(make, monkeypatch):
    """재검사에서 탐지기가 실패하면(예: Semgrep 시간 초과) 발견이 없어도 고쳐졌다고 할 수 없다."""
    from wescope.analyzers.config import ConfigAnalyzer
    real, calls = ConfigAnalyzer.run, []

    def dies_after_first_scan(self, ctx):
        calls.append(1)
        if len(calls) > 1:
            raise TimeoutError
        return real(self, ctx)
    monkeypatch.setattr(ConfigAnalyzer, "run", dies_after_first_scan)
    keep_weak = lambda p: answer(replace_lines(p, "app.py", {WEAK: WEAK + "  # ok"}))   # 고치지 않은 수정안
    weak, _ = make("config-weak-secret", FakeChatGPT(by_rule({"config-weak-secret": keep_weak})))
    assert weak["verification"] == "partial" and weak["checks"]["rescan"] is False
    assert "재검사를 끝까지 하지 못했어요: config" in weak["checks"]["reasons"]


def test_problem_moved_into_a_new_file_is_not_verified(make):
    """비밀값을 새 settings.py로 옮기기만 한 수정안: 같은 규칙이 새 파일에서 잡히므로 고쳐진 게 아니다."""

    def move(p):
        lines = sent_lines(p, "app.py")
        moved = [code for code in lines.values() if code.startswith(("OPENAI_API_KEY =", "DATABASE_URL ="))]
        app_py = replace_lines(p, "app.py", {"OPENAI_API_KEY =": "from settings import OPENAI_API_KEY",
                                             "DATABASE_URL =": "from settings import DATABASE_URL"})
        settings = f"--- /dev/null\n+++ b/settings.py\n@@ -0,0 +1,{len(moved)} @@\n" + "".join(f"+{c}\n" for c in moved)
        return answer(app_py + settings)
    secret, _ = make("secret-hardcoded", FakeChatGPT(by_rule({"secret-hardcoded": move})))
    assert secret["verification"] == "partial"
    assert any(r.startswith("문제가 남아 있어요: settings.py:") for r in secret["checks"]["reasons"])


@pytest.mark.parametrize("added, expected", [
    ("+# 나중에\n", "partial"),
    ("+.env*\n+*.pem\n+*.key\n+serviceAccountKey*.json\n+*.tfstate\n", "verified"),
])
def test_gitignore_fix_is_rechecked_with_git_context(app, make, added, expected):
    """재검사 사본에는 .git이 없다. Git 저장소였다는 사실을 넘기지 않으면 .gitignore 검사가 아예 돌지 않는다."""
    root, _ = app
    (root / ".gitignore").write_text("__pycache__/\n", newline="\n")
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=root, check=True)
    count = 1 + added.count("\n")
    diff = f"--- a/.gitignore\n+++ b/.gitignore\n@@ -1 +1,{count} @@\n __pycache__/\n{added}"
    fix, _ = make("git-hygiene", FakeChatGPT(by_rule({"git-hygiene": lambda p: answer(diff)})))
    assert fix["verification"] == expected, fix["checks"]


def test_same_code_is_answered_from_cache(make):
    one, _ = make("config-weak-secret", FakeChatGPT(by_rule({"config-weak-secret": weak_secret_fix})))
    again = FakeChatGPT(lambda p: pytest.fail("같은 코드인데 다시 요청했어요"))
    two, _ = make("config-weak-secret", again)
    assert two["diff"] == one["diff"] and not again.requests


def test_usage_limit_fails_the_fix_and_keeps_the_saved_result(app, make):
    root, _ = app
    with pytest.raises(LLMError) as error:
        make("config-weak-secret", FakeChatGPT(lambda p: LLMError("ChatGPT 사용량 한도에 도달했어요", "limit")))
    assert error.value.kind == "limit"
    repo = history.add_repo(Target("folder", str(root)))
    assert not any(f.fix for f in results.latest(repo["id"]).findings)


def test_file_changed_after_the_scan_is_not_sent(app, make):
    """검사 뒤에 줄이 밀리면 옛 줄 번호로 엉뚱한 곳을 고친다. 다시 검사하라고 하고 ChatGPT에 보내지 않는다."""
    root, _ = app
    fake = FakeChatGPT(by_rule({"config-weak-secret": weak_secret_fix}))
    repo = history.add_repo(Target("folder", str(root)))
    scan_repo(repo["id"])
    app_py = root / "app.py"
    app_py.write_text("# 위에 한 줄 추가\n" + app_py.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ValueError, match=r"검사한 뒤에 바뀐 파일이 있어요\(app\.py\)"):
        make("config-weak-secret", fake)
    assert not fake.requests
    app_py.rename(root / "gone.py")
    with pytest.raises(ValueError, match=r"\(app\.py\)"):                # 지운 파일도
        make("config-weak-secret", fake)
    (root / "gone.py").rename(app_py)
    scan_repo(repo["id"])                                   # 다시 검사하면 만든다
    fix, _ = make("config-weak-secret", fake)
    assert fix["verification"] == "verified"
    saved = results.latest(repo["id"])                      # 확인 불가(예전 검사에서 넘어온 발견)는 지문을 맞춰 보지 않는다
    for f in saved.findings:
        f.change, f.fix = ("unknown", None) if f.rule_id == "config-weak-secret" else (f.change, f.fix)
    results.save(saved)
    app_py.write_text("# 또 한 줄\n" + app_py.read_text(encoding="utf-8"), encoding="utf-8")
    make("config-weak-secret", fake)
