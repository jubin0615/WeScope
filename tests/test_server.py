import asyncio
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import git, materialize
from wescope.paths import home
from wescope.store import history
from wescope.models.scan_result import ScanResult
from wescope.server.api_scans import job_events
from wescope.server.app import COOKIE, create_app
from wescope.server.jobs import Jobs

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
        assert c.get("/api/state").json() == {"repos": 0, "last_repo": None, "running": None, "latest_scan": None,
                                              "pulls": "", "news": []}
        assert c.get("/healthz").json()["app"] == "wescope"
        names = c.get("/api/catalog").json()
        assert "ws" not in names and names["standards"] == {"asvs_version": "5.0.0", "top25_year": 2025}
        assert [o["code"] for o in names["owasp"]][:2] == ["A01:2025", "A02:2025"] and names["owasp"][4]["name"] == "Injection"
        assert {"id": "inject-sql", "tech_name_ko": "SQL 인젝션 (문자열 결합 쿼리)", "asvs": ["1.2.4"], "top25": 2} in names["rules"]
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
    history.update_settings(repo_id, disabled_rules=["ai-idor"])   # 예전에 끈, 지금은 없는 규칙
    assert client.get(f"/api/repos/{repo_id}/settings").json()["disabled_rules"] == []
    saved = client.post(f"/api/repos/{repo_id}/settings", json={"excludes": ["templates/", " "], "disabled_rules": []}).json()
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


def test_busy_can_look_at_one_kind_of_job():
    """로그 가져오기·사이트 점검이 돌거나 기다리는 동안에도 수정안(code)은 막지 않는다. 연결 해제는 모든 종류를 기다린다."""
    gate = threading.Event()

    def pull(repo_id, *, trigger, scan_id, progress):
        gate.wait(5)
        return type("R", (), {"summary": {}})()

    jobs = Jobs(run=None, pull=pull)
    jobs.start()
    jobs.submit("a", kind="logs")
    while jobs.current is None:
        pass
    jobs.submit("a", kind="live")
    assert jobs.busy("a") and not jobs.busy("a", "code") and jobs.busy("a", "logs") and jobs.busy("a", "live")
    assert not jobs.busy("b")
    gate.set()
    jobs.stop()                          # 기다리던 사이트 점검은 실행하지 않고 끝난다


def test_finished_jobs_are_forgotten_beyond_the_limit(monkeypatch):
    """자동 감시가 몇 주 동안 작업을 넣어도 끝난 작업은 최근 KEEP_FINISHED개만 기억한다."""
    monkeypatch.setattr("wescope.server.jobs.KEEP_FINISHED", 2)
    jobs = Jobs(lambda repo_id, **kw: type("R", (), {"summary": {}})())
    jobs.start()
    ids = []
    for i in range(5):
        ids.append(jobs.submit(f"r{i}").scan_id)
        while jobs.get(ids[-1]).status not in ("done", "failed"):
            time.sleep(0.01)
    jobs.stop()
    assert [jobs.get(i) is not None for i in ids] == [False, False, False, True, True]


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

    defaults = {"theme": "system", "auto_watch": True, "watch_minutes": 10, "character": True}
    assert client.get("/api/settings").json() == defaults
    assert client.post("/api/settings", json={"theme": "blue"}).status_code == 400
    assert client.post("/api/settings", json={"theme": "dark"}).json() == {**defaults, "theme": "dark"}
    assert client.post("/api/settings", json={"ai_level": "deep"}).json() == {**defaults, "theme": "dark"}   # 없앤 설정은 버린다
    changed = {"auto_watch": False, "watch_minutes": 30, "character": False}
    assert client.post("/api/settings", json=changed).json() == {"theme": "dark", **changed} == client.get("/api/settings").json()
    assert client.post("/api/settings", json={"watch_minutes": 1}).status_code == 400      # 정한 간격만
    assert client.post("/api/settings", json={"auto_watch": 1}).status_code == 422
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

    again = client.post("/api/scans", json={"repo_id": added["repo"]["id"]}).json()["scan_id"]
    busy = client.post(f"/api/scans/{first}/groups/config-cors-credentials/fix")   # 검사가 끝나면 first는 최신이 아니게 된다
    assert busy.status_code == 409 and "검사가 끝난 뒤" in busy.json()["detail"]
    wait(client, again)
    assert not any(f["fix"] for f in client.get(f"/api/scans/{again}").json()["findings"])   # 검사는 수정안을 만들지 않는다
    assert client.post(url).status_code == 409                          # 예전 검사에는 만들지 않는다
