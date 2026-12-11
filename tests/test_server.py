import asyncio
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import git, materialize
from wescope.paths import home
from wescope.models.scan_result import ScanResult
from wescope.server.api_scans import job_events
from wescope.server.app import COOKIE, create_app
from wescope.server.jobs import Jobs, RepoBusy

TICKET = "t" * 43
PORT = 8765
BASE = f"http://127.0.0.1:{PORT}"


@pytest.fixture
def client(monkeypatch):
    """로그인(티켓→쿠키)까지 마친 클라이언트. 서버 동작만 보므로 Semgrep은 끈다."""
    monkeypatch.setattr("wescope.analyzers.semgrep.find_semgrep", lambda: None)
    with TestClient(create_app(TICKET, PORT), base_url=BASE) as c:
        assert c.get(f"/?ticket={TICKET}", follow_redirects=False).status_code == 303
        yield c


def wait(client, scan_id) -> list[tuple[str, dict]]:
    """SSE를 끝까지 읽어 (event, data) 목록을 돌려준다."""
    events, kind = [], None
    with client.stream("GET", f"/api/scans/{scan_id}/events") as resp:
        assert resp.status_code == 200
        for line in resp.iter_lines():
            if line.startswith("event: "):
                kind = line[7:]
            elif line.startswith("data: "):
                events.append((kind, json.loads(line[6:])))
    return events


def test_ticket_becomes_cookie_and_is_required():
    with TestClient(create_app(TICKET, PORT), base_url=BASE) as c:
        assert c.get("/api/state").status_code == 401
        assert c.get("/").status_code == 401
        assert c.get("/static/app.css").status_code == 401                    # 정적 파일도 티켓 필요
        assert c.get("/?ticket=wrong").status_code == 401
        resp = c.get(f"/?ticket={TICKET}", follow_redirects=False)
        assert resp.status_code == 303 and resp.headers["location"] == "/"     # 주소창에서 티켓을 지운다
        assert "httponly" in resp.headers["set-cookie"].lower() and "samesite=strict" in resp.headers["set-cookie"].lower()
        assert c.get("/api/state").json() == {"repos": 0, "last_repo": None, "running": None, "latest_scan": None}
        assert c.get("/healthz").json()["app"] == "wescope"
        names = c.get("/api/catalog").json()
        assert [w["code"] for w in names["ws"]] == [f"WS-{i:02}" for i in range(1, 11)] and names["ws"][4]["name_ko"] == "입력값 주입"
        assert [o["code"] for o in names["owasp"]][:2] == ["A01:2025", "A02:2025"] and names["owasp"][4]["name"] == "Injection"
        assert {"id": "inject-sql", "tech_name_ko": "SQL 인젝션 (문자열 결합 쿼리)"} in names["rules"]
        assert c.get("/static/app.css").headers["content-type"].startswith("text/css")
        assert c.get("/static/fonts/PretendardVariable.woff2").status_code == 200
        assert c.get("/static/%2e%2e/server/app.py").status_code == 404           # web/ 밖은 못 읽음


def test_rejects_other_hosts_and_origins(client):
    assert client.get("/api/state", headers={"host": "evil.example"}).status_code == 400   # DNS 리바인딩
    assert client.get("/api/state", headers={"origin": "https://evil.example"}).status_code == 403
    assert client.get("/api/state", headers={"origin": BASE}).status_code == 200
    with TestClient(create_app(TICKET, PORT), base_url="http://evil.example") as other:
        assert other.get("/healthz").status_code == 400


def test_folder_flow_from_add_to_export(client, tmp_path):
    root, planted = materialize("vuln_flask", tmp_path)
    added = client.post("/api/repos", json={"path": str(root)})
    assert added.status_code == 201
    repo_id, scan_id = added.json()["repo"]["id"], added.json()["scan_id"]

    # 이벤트는 0.2초마다 '현재 상태'를 보내므로 빠른 스캔에서는 중간 단계가 생략될 수 있다. 끝은 항상 done 한 번.
    events = wait(client, scan_id)
    kind, last = events[-1]
    assert kind == "done" and last["stage"] == "save" and last["summary"]["risk_score"] > 0
    assert [k for k, _ in events].count("done") == 1

    result = ScanResult.from_json(client.get(f"/api/scans/{scan_id}").text)
    assert result.scan_id == scan_id and result.repo == repo_id and result.findings
    state = client.get("/api/state").json()
    assert state["repos"] == 1 and state["last_repo"] == repo_id
    assert client.get("/api/repos").json()[0]["last_scan"]["id"] == scan_id

    report = client.get(f"/api/scans/{scan_id}/export?format=md")
    assert report.headers["content-disposition"] == f'attachment; filename="wescope-vuln_flask-{scan_id}.md"'
    assert report.text.startswith("# 보안 진단 보고서 — vuln_flask")
    assert not [p for p in planted if p in report.text or p in client.get(f"/api/scans/{scan_id}").text]
    assert client.get(f"/api/scans/{scan_id}/export?format=json").json()["scan_id"] == scan_id
    assert client.get(f"/api/scans/{scan_id}/export?format=pdf").status_code == 400

    again = client.post("/api/scans", json={"repo_id": repo_id}).json()["scan_id"]   # [다시 스캔]
    wait(client, again)
    assert client.get(f"/api/scans/{again}").json()["baseline_scan"] == scan_id


def test_settings_exclude_files_on_next_scan(client, tmp_path):
    root, _ = materialize("vuln_flask", tmp_path)
    added = client.post("/api/repos", json={"path": str(root)}).json()
    repo_id = added["repo"]["id"]
    wait(client, added["scan_id"])
    assert client.post(f"/api/repos/{repo_id}/settings", json={"disabled_rules": ["no-such-rule"]}).status_code == 400
    for broken in ("foo\\", "!"):   # 해석할 수 없는 패턴은 저장 전에 거절 (저장되면 이후 검사가 모두 실패)
        assert client.post(f"/api/repos/{repo_id}/settings", json={"excludes": [broken]}).status_code == 400
    saved = client.post(f"/api/repos/{repo_id}/settings", json={"excludes": ["templates/", " "]}).json()
    assert saved == {"disabled_rules": [], "excludes": ["templates/"]}
    scan_id = client.post("/api/scans", json={"repo_id": repo_id}).json()["scan_id"]
    wait(client, scan_id)
    files = {f["location"]["file"] for f in client.get(f"/api/scans/{scan_id}").json()["findings"] if f["change"] != "fixed"}
    assert "templates/comments.html" not in files and "app.py" in files


def test_bad_inputs(client, tmp_path):
    assert client.post("/api/repos", json={}).status_code == 400
    assert client.post("/api/repos", json={"path": str(tmp_path), "github": "https://github.com/a/b"}).status_code == 400
    for url in ("file:///etc", "https://gitlab.com/a/b", "https://github.com/a/b;rm -rf", "--upload-pack=x"):
        assert client.post("/api/repos", json={"github": url}).status_code == 400, url
    assert client.post("/api/repos", json={"path": str(tmp_path / "missing")}).status_code == 400
    assert client.post("/api/scans", json={"repo_id": "nope"}).status_code == 404
    assert client.get("/api/scans/0123456789ab").status_code == 404
    assert client.get("/api/scans/0123456789ab/events").status_code == 404
    assert client.delete("/api/repos/nope").status_code == 404


def test_delete_repo_removes_results(client, tmp_path):
    root, _ = materialize("clean_app", tmp_path)
    added = client.post("/api/repos", json={"path": str(root)}).json()
    wait(client, added["scan_id"])
    assert client.delete(f"/api/repos/{added['repo']['id']}").status_code == 204
    assert client.get("/api/repos").json() == []
    assert client.get(f"/api/scans/{added['scan_id']}").status_code == 404


def test_sse_sends_done_when_scan_finishes_during_yield():
    """PR #2 리뷰: 진행 이벤트를 보내고 기다리는 사이 스캔이 끝나면 done 없이 스트림이 닫히던 문제."""
    jobs = Jobs(run=None)
    job = jobs.submit("repo")
    jobs._update(job, status="running", stage="analyze")

    async def connected():
        return False

    async def drive():
        stream = job_events(jobs, job, connected)
        first = await stream.__anext__()
        jobs._update(job, status="done", stage="save", summary={"risk_score": 0})   # 제너레이터가 yield에서 멈춘 사이
        return first, [event async for event in stream]

    first, rest = asyncio.run(drive())
    assert first.startswith("event: progress")
    assert len(rest) == 1 and rest[0].startswith("event: done") and '"stage": "save"' in rest[0]


def test_pending_fix_keeps_first_selection_for_scan_id():
    jobs = Jobs()
    first = jobs.submit("repo", rule_id="cookie", scan_id="scan", fingerprints=["http", "secure"])
    with pytest.raises(RepoBusy):
        jobs.submit("repo", rule_id="cookie", scan_id="scan", fingerprints=["samesite"])
    assert jobs.get("scan") is first
    assert first.fingerprints == ("http", "secure")


def test_queue_merges_waiting_requests_and_survives_failures():
    gate, calls = threading.Event(), []

    def run(repo_id, *, trigger, scan_id, progress):
        calls.append(repo_id)
        gate.wait(5)
        if repo_id == "bad":
            raise RuntimeError("검사 실패")
        return type("R", (), {"summary": {"ok": True}})()

    jobs = Jobs(run)
    jobs.start()
    first = jobs.submit("a")
    while jobs.current is None:          # a가 실행되기 시작할 때까지
        pass
    second, third = jobs.submit("a"), jobs.submit("a", trigger="hook")
    assert second is third and second is not first     # 기다리는 요청은 하나로 합친다
    bad = jobs.submit("bad")
    assert jobs.busy("a") and jobs.busy("bad")
    gate.set()
    deadline = time.monotonic() + 5
    while bad.status not in ("done", "failed") and time.monotonic() < deadline:
        time.sleep(0.01)
    jobs.stop()
    assert (first.status, second.status, bad.status) == ("done", "done", "failed")
    assert bad.error == "검사 실패" and calls == ["a", "a", "bad"]


def test_hook_history_and_ignores(client, tmp_path):
    root, _ = materialize("vuln_flask", tmp_path)
    git(root, "init", "-q")
    added = client.post("/api/repos", json={"path": str(root)}).json()
    repo_id = added["repo"]["id"]
    assert added["repo"]["hook"] is True                         # 로컬 Git 폴더는 연결하면 자동 검사 켬 (PRD P6)
    hook_file = root / ".git" / "hooks" / "post-commit"
    assert repo_id in hook_file.read_text(encoding="utf-8")
    first = wait(client, added["scan_id"])[-1][1]["scan_id"]

    assert client.post(f"/api/repos/{repo_id}/hook", json={"enabled": False}).json() == {"hook": False}
    assert client.get("/api/repos").json()[0]["hook"] is False and not hook_file.exists()
    assert client.post(f"/api/repos/{repo_id}/hook", json={"enabled": True}).json() == {"hook": True}

    finding = next(f for f in client.get(f"/api/scans/{first}").json()["findings"] if f["severity"] == "HIGH")
    fp = finding["fingerprint"]
    assert client.post(f"/api/repos/{repo_id}/ignores", json={"fingerprint": "zz"}).status_code == 400
    assert client.post(f"/api/repos/{repo_id}/ignores", json={"fingerprint": "0" * 16}).status_code == 404
    marked = client.post(f"/api/repos/{repo_id}/ignores", json={"fingerprint": fp, "reason": " 테스트 코드 "})
    assert marked.status_code == 201
    assert [(i["fingerprint"], i["reason"]) for i in marked.json()] == [(fp, "테스트 코드")] and marked.json()[0]["created_at"]
    assert client.get(f"/api/repos/{repo_id}/ignores").json() == marked.json()

    hooked = client.post("/api/hook-trigger", json={"repo_id": repo_id}).json()["scan_id"]   # hook이 부르는 경로
    wait(client, hooked)
    result = client.get(f"/api/scans/{hooked}").json()
    assert result["trigger"] == "hook" and result["summary"]["dismissed"] >= 1
    assert next(f for f in result["findings"] if f["fingerprint"] == fp)["status"] == "dismissed"   # 다음 검사에 반영
    assert client.get("/api/state").json()["latest_scan"] == hooked
    assert [s["id"] for s in client.get(f"/api/repos/{repo_id}/history").json()] == [hooked, first]
    assert client.get(f"/api/repos/{repo_id}/history?limit=1").json()[0]["trigger"] == "hook"

    assert client.delete(f"/api/repos/{repo_id}/ignores/{fp}").status_code == 204
    assert client.delete(f"/api/repos/{repo_id}/ignores/{fp}").status_code == 404
    again = client.post("/api/scans", json={"repo_id": repo_id}).json()["scan_id"]
    wait(client, again)
    assert next(f for f in client.get(f"/api/scans/{again}").json()["findings"] if f["fingerprint"] == fp)["status"] == "open"

    assert client.delete(f"/api/repos/{repo_id}").status_code == 204
    assert not hook_file.exists()                                # 연결 해제하면 우리 hook 줄도 지운다


def test_hook_needs_local_git_folder_and_global_settings(client, tmp_path):
    root, _ = materialize("clean_app", tmp_path)
    added = client.post("/api/repos", json={"path": str(root)}).json()
    assert added["repo"]["hook"] is None
    assert client.post(f"/api/repos/{added['repo']['id']}/hook", json={"enabled": True}).status_code == 400
    assert client.post("/api/hook-trigger", json={"repo_id": "nope"}).status_code == 404
    for path in ("/api/repos/nope/history", "/api/repos/nope/ignores"):
        assert client.get(path).status_code == 404

    defaults = {"theme": "system", "ai_level": "deep", "ai_on_hook": False}
    assert client.get("/api/settings").json() == defaults
    assert client.post("/api/settings", json={"theme": "blue"}).status_code == 400
    assert client.post("/api/settings", json={"ai_level": "max"}).status_code == 400
    assert client.post("/api/settings", json={"theme": "dark"}).json() == {**defaults, "theme": "dark"}
    assert client.post("/api/settings", json={"ai_on_hook": True}).json() == {**defaults, "theme": "dark",
                                                                               "ai_on_hook": True}   # 보낸 항목만 바뀐다
    assert 'theme = "dark"' in (home() / "config.toml").read_text(encoding="utf-8")


def test_fix_api_attaches_fix_to_latest_scan(client, tmp_path, monkeypatch):
    from test_llm.fake_chatgpt import FakeChatGPT, answer, replace_lines
    root, _ = materialize("vuln_flask", tmp_path)
    added = client.post("/api/repos", json={"path": str(root)}).json()
    first = added["scan_id"]
    wait(client, first)
    url = f"/api/scans/{first}/groups/config-weak-secret/fix"
    assert client.post(url).status_code == 409                          # ChatGPT 연결 전

    weak = 'app.config["SECRET_KEY"] = "dev"'
    fake = FakeChatGPT(lambda p: answer(replace_lines(p, "app.py", {weak: 'app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]'}))
                       if p["rule"]["rule_id"] == "config-weak-secret" else answer("x"))
    monkeypatch.setattr("wescope.llm.client.connected", lambda: fake)
    assert client.post(f"/api/scans/{first}/groups/no-such-rule/fix").status_code == 404
    debug = next(f for f in client.get(f"/api/scans/{first}").json()["findings"] if f["rule_id"] == "config-debug")
    client.post(f"/api/repos/{added['repo']['id']}/ignores", json={"fingerprint": debug["fingerprint"]})
    assert client.post(f"/api/scans/{first}/groups/config-debug/fix").status_code == 404   # 오탐 표시한 묶음 (다음 검사 전)
    started = client.post(url)
    assert started.status_code == 202 and started.json() == {"scan_id": first}
    kind, job = wait(client, first)[-1]
    assert kind == "done" and job["rule_id"] == "config-weak-secret"
    fixed = next(f for f in client.get(f"/api/scans/{first}").json()["findings"] if f["rule_id"] == "config-weak-secret")
    assert fixed["fix"]["verification"] == "verified"

    # 묶음 안에서 오탐으로 표시한 위치는 다음 검사 전에도 ChatGPT에 고치라고 보내지 않는다
    secrets = [f for f in client.get(f"/api/scans/{first}").json()["findings"] if f["rule_id"] == "secret-hardcoded"]
    assert len(secrets) >= 2
    client.post(f"/api/scans/{first}/groups/secret-hardcoded/fix")        # 오탐 표시 전 수정안: 첫 발견에 붙는다
    wait(client, first)
    client.post(f"/api/repos/{added['repo']['id']}/ignores", json={"fingerprint": secrets[0]["fingerprint"]})
    client.post(f"/api/scans/{first}/groups/secret-hardcoded/fix", json={"retry": True})
    wait(client, first)
    sent = fake.requests[-1]
    assert secrets[0]["location"]["line"] not in [loc["line"] for loc in sent["locations"]]
    assert secrets[1]["location"]["line"] in [loc["line"] for loc in sent["locations"]]
    assert sent["rejected_diff"] == "x"                                          # 대표가 바뀌어도 [다른 수정안]은 이전 diff를 넘긴다
    # 대표가 바뀌어도 그 규칙의 수정안은 하나: 화면이 옛 수정안을 계속 보이지 않게
    now = [f for f in client.get(f"/api/scans/{first}").json()["findings"] if f["rule_id"] == "secret-hardcoded"]
    assert [f["fingerprint"] for f in now if f["fix"]] == [secrets[1]["fingerprint"]]

    again = client.post("/api/scans", json={"repo_id": added["repo"]["id"]}).json()["scan_id"]   # AI 연결 후 검사
    busy = client.post(f"/api/scans/{first}/groups/config-cors-credentials/fix")   # 검사가 끝나면 first는 최신이 아니게 된다
    assert busy.status_code == 409 and "검사가 끝난 뒤" in busy.json()["detail"]
    wait(client, again)
    assert client.get(f"/api/scans/{again}").json()["ai"]["fixes"]["verified"] == 1   # HIGH 묶음 자동 생성
    assert client.post(url).status_code == 409                          # 예전 검사에는 만들지 않는다


@pytest.fixture
def cookie_scan(client, tmp_path, monkeypatch):
    """FS-21 두 속성 사이에 별개 경고를 두고, 전체 흐름을 실제 정적 분석기로 검사한다."""
    monkeypatch.setattr("wescope.llm.client.connected", lambda: None)
    root = tmp_path / "cookie-app"
    root.mkdir()
    app = root / "app.py"
    app.write_text('from flask import Flask\napp = Flask(__name__)\n' + '\n' * 5 +
                   'app.config["SESSION_COOKIE_HTTPONLY"] = False\n'
                   'app.config["SESSION_COOKIE_SAMESITE"] = None\n'
                   'app.config["SESSION_COOKIE_SECURE"] = False\n'
                   'DEBUG = True\n', encoding="utf-8")
    repo = client.post("/api/repos", json={"path": str(root)}).json()
    scan_id = repo["scan_id"]
    assert wait(client, scan_id)[-1][0] == "done"
    found = client.get(f"/api/scans/{scan_id}").json()["findings"]
    flags = {f["location"]["line"]: f["fingerprint"] for f in found if f["rule_id"] == "config-cookie-flags"}
    assert set(flags) == {8, 9, 10}
    return app, repo["repo"]["id"], scan_id, flags


def test_fix_api_selected_flags_only_and_retry_scope(client, monkeypatch, cookie_scan):
    from test_llm.fake_chatgpt import FakeChatGPT, answer, replace_lines
    app, _, scan_id, flags = cookie_scan
    original = app.read_bytes()
    url = f"/api/scans/{scan_id}/groups/config-cookie-flags/fix"

    def propose(payload):
        return answer(replace_lines(payload, "app.py",
                                    {l["evidence"]: l["evidence"].replace("False", "True")
                                     for l in payload["locations"]}))

    fake = FakeChatGPT(propose)
    monkeypatch.setattr("wescope.llm.client.connected", lambda: fake)

    def request(lines, retry=False):
        response = client.post(url, json={"fingerprints": [flags[n] for n in lines], "retry": retry})
        assert response.status_code == 202, response.text
        event, job = wait(client, scan_id)[-1]
        assert event == "done", job
        sent = fake.requests[-1]
        assert {(l["line"], l["fingerprint"]) for l in sent["locations"]} == {(n, flags[n]) for n in lines}
        found = client.get(f"/api/scans/{scan_id}").json()["findings"]
        (fix,) = [f["fix"] for f in found if f["fix"]]
        assert set(fix["selected_fingerprints"]) == {flags[n] for n in lines}
        assert fix["verification"] == "verified", fix["checks"]
        return sent, fix

    sent, fix = request([8, 10])
    assert {l["kind"] for l in sent["locations"]} == {"SESSION_COOKIE_HTTPONLY", "SESSION_COOKIE_SECURE"}
    assert sent["rejected_diff"] is None
    assert all('SAMESITE' not in line for line in fix["diff"].splitlines() if line.startswith(("+", "-")))
    assert {(row["line"], row["selected"], row["status"]) for row in fix["checks"]["selection"]} == {
        (8, True, "resolved"), (9, False, "unchanged"), (10, True, "resolved")}
    sent, _ = request([10, 8], retry=True)
    assert sent["rejected_diff"] == fix["diff"]
    sent, _ = request([10], retry=True)
    assert sent["rejected_diff"] is None
    assert app.read_bytes() == original


def test_fix_api_returns_out_of_selection_edit_to_dashboard(client, monkeypatch, cookie_scan):
    from test_llm.fake_chatgpt import FakeChatGPT, answer, replace_lines
    app, _, scan_id, flags = cookie_scan
    original = app.read_bytes()

    def edits_neighbor(payload):
        changes = {l["evidence"]: l["evidence"].replace("False", "True") for l in payload["locations"]}
        changes["SESSION_COOKIE_SAMESITE"] = 'app.config["SESSION_COOKIE_SAMESITE"] = "Lax"'
        return answer(replace_lines(payload, "app.py", changes))

    fake = FakeChatGPT(edits_neighbor)
    monkeypatch.setattr("wescope.llm.client.connected", lambda: fake)
    url = f"/api/scans/{scan_id}/groups/config-cookie-flags/fix"
    assert client.post(url, json={"fingerprints": [flags[8], flags[10]]}).status_code == 202
    assert wait(client, scan_id)[-1][0] == "done"
    findings = client.get(f"/api/scans/{scan_id}").json()["findings"]
    (fix,) = [f["fix"] for f in findings if f["fix"]]
    assert fix["verification"] == "partial"
    assert {(row["line"], row["selected"], row["status"]) for row in fix["checks"]["selection"]} == {
        (8, True, "resolved"), (9, False, "changed"), (10, True, "resolved")}
    assert any("app.py:9" in reason for reason in fix["checks"]["reasons"])
    assert app.read_bytes() == original


def test_fix_api_rejects_invalid_explicit_selections(client, monkeypatch, cookie_scan):
    from test_llm.fake_chatgpt import FakeChatGPT
    _, repo_id, scan_id, flags = cookie_scan
    fake = FakeChatGPT(lambda _: AssertionError("거절한 요청이 모델에 전달됨"))
    monkeypatch.setattr("wescope.llm.client.connected", lambda: fake)
    url = f"/api/scans/{scan_id}/groups/config-cookie-flags/fix"
    findings = client.get(f"/api/scans/{scan_id}").json()["findings"]
    debug = next(f["fingerprint"] for f in findings if f["rule_id"] == "config-debug")
    for bad in (None, [], [flags[8], flags[8]], [flags[8], debug], ["0" * 16]):
        assert client.post(url, json={"fingerprints": bad}).status_code in {400, 422}, bad
    assert client.post(f"/api/repos/{repo_id}/ignores", json={"fingerprint": flags[8]}).status_code == 201
    assert client.post(url, json={"fingerprints": [flags[8], flags[10]]}).status_code in {400, 422}
    assert not fake.requests


def test_fix_api_rejects_stale_and_history_only_selections(client, monkeypatch, cookie_scan):
    from test_llm.fake_chatgpt import FakeChatGPT
    app, repo_id, first, flags = cookie_scan
    src = app.read_text(encoding="utf-8")
    app.write_text(src.replace('HTTPONLY"] = False', 'HTTPONLY"] = get_flag()')
                   .replace('SECURE"] = False', 'SECURE"] = True'), encoding="utf-8")
    current = client.post("/api/scans", json={"repo_id": repo_id}).json()["scan_id"]
    assert wait(client, current)[-1][0] == "done"
    findings = client.get(f"/api/scans/{current}").json()["findings"]
    by_fp = {f["fingerprint"]: f["change"] for f in findings}
    assert (by_fp[flags[8]], by_fp[flags[10]]) == ("unknown", "fixed")
    fake = FakeChatGPT(lambda _: AssertionError("이전 경고가 모델에 전달됨"))
    monkeypatch.setattr("wescope.llm.client.connected", lambda: fake)
    route = "/api/scans/{}/groups/config-cookie-flags/fix"
    assert client.post(route.format(first), json={"fingerprints": [flags[8]]}).status_code == 409
    for n in (8, 10):
        assert client.post(route.format(current), json={"fingerprints": [flags[n]]}).status_code in {400, 422}
    assert not fake.requests


def test_selected_fix_with_stale_sibling_file_requires_rescan(client, tmp_path, monkeypatch):
    from test_llm.fake_chatgpt import FakeChatGPT, answer, replace_lines
    monkeypatch.setattr("wescope.llm.client.connected", lambda: None)
    root = tmp_path / "separate-configs"
    root.mkdir()
    prelude = 'from flask import Flask\napp = Flask(__name__)\n'
    setting = 'app.config["SESSION_COOKIE_SECURE"] = False'
    (root / "app.py").write_text(prelude + setting + "\n# end\n", encoding="utf-8")
    sibling = root / "other_app.py"
    sibling.write_text(prelude + 'app.config["SESSION_COOKIE_HTTPONLY"] = False\n', encoding="utf-8")
    unrelated = root / "debug.py"
    unrelated.write_text("DEBUG = True\n", encoding="utf-8")
    repo = client.post("/api/repos", json={"path": str(root)}).json()
    first = repo["scan_id"]
    assert wait(client, first)[-1][0] == "done"
    existing = client.get(f"/api/scans/{first}").json()["findings"]
    selected = next(f["fingerprint"] for f in existing
                    if f["rule_id"] == "config-cookie-flags" and f["location"]["file"] == "app.py")
    assert any(f["rule_id"] == "config-cookie-flags" and f["location"]["file"] == "other_app.py" for f in existing)
    fake = FakeChatGPT(lambda p: answer(replace_lines(p, "app.py", {setting: setting.replace("False", "True")})))
    route = "/api/scans/{}/groups/config-cookie-flags/fix"

    sibling.write_text(sibling.read_text(encoding="utf-8").replace("False", "True"), encoding="utf-8")
    monkeypatch.setattr("wescope.llm.client.connected", lambda: fake)
    assert client.post(route.format(first), json={"fingerprints": [selected]}).status_code == 202
    assert wait(client, first)[-1][0] == "failed"
    assert not fake.requests

    monkeypatch.setattr("wescope.llm.client.connected", lambda: None)
    current = client.post("/api/scans", json={"repo_id": repo["repo"]["id"]}).json()["scan_id"]
    assert wait(client, current)[-1][0] == "done"
    unrelated.write_text("DEBUG = False\n", encoding="utf-8")
    monkeypatch.setattr("wescope.llm.client.connected", lambda: fake)
    assert client.post(route.format(current), json={"fingerprints": [selected]}).status_code == 202
    event, job = wait(client, current)[-1]
    assert event == "done", job
    assert len(fake.requests) == 1
    assert [p["fingerprint"] for p in fake.requests[0]["locations"]] == [selected]
    findings = client.get(f"/api/scans/{current}").json()["findings"]
    (fix,) = [f["fix"] for f in findings if f["fix"]]
    assert fix["verification"] == "verified", fix["checks"]
