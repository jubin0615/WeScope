"""자동 감시(server/watch.py): 가짜 시계와 가짜 작업 큐로 주기·중복 방지·정리를 본다. 실제 SSH·사이트에는 접속하지 않는다."""
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from wescope import __main__ as launcher
from wescope.collector.snapshot import Target
from wescope.server import state
from wescope.server.app import create_app
from wescope.server.jobs import Jobs
from wescope.server.watch import Watch, news
from wescope.store import config, history

SSH = {"host": "192.168.0.10", "port": 22, "user": "web", "key_path": None}
LOGS = [{"kind": "access", "path": "/var/log/nginx/access.log"}]
START = datetime(2026, 12, 15, 3, 0, tzinfo=timezone.utc)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app").mkdir()
    repo_id = history.add_repo(Target("folder", str(tmp_path / "app")))["id"]
    history.save_site(repo_id, "http://192.168.0.10/", SSH, LOGS, None)
    return repo_id


class Queue:
    """넣은 작업만 적는 작업 큐. busy에 든 종류는 이미 기다리거나 도는 중."""
    def __init__(self):
        self.added, self.busy, self.errors = [], set(), {}

    def active(self, repo_id, kind):
        return kind in self.busy

    def submit(self, repo_id, trigger, *, kind):
        assert trigger == "schedule"
        self.added.append(kind)

    def take(self):
        added, self.added = self.added, []
        return added


def watching(queue):
    clock = SimpleNamespace(now=START)
    watch = Watch(queue, now=lambda: clock.now)

    def after(**delta):
        clock.now += timedelta(**delta)
        watch.run_due()
        return queue.take()
    return after


def record_check(repo_id, at):
    with history._db() as db:
        db.execute("INSERT INTO scans VALUES (?, ?, ?, 'manual', NULL, NULL, 0, '{}', 'live', ?)",
                   (at.isoformat(), repo_id, at.isoformat(), history.get_site(repo_id)["id"]))


def pull(repo_id, at, error=None, files=()):
    history.finish_pull(history.get_site(repo_id)["id"], {"pulled_at": at.isoformat(timespec="seconds"), "error": error,
                                                          "files": list(files)}, [LOGS[0]["path"]])


def test_pulls_on_start_then_every_interval_and_checks_once_a_day(repo):
    pull(repo, START - timedelta(minutes=1))
    record_check(repo, START - timedelta(hours=23))
    after = watching(Queue())
    assert after() == ["logs"]                      # 서버를 켜면 바로 한 번 (방금 가져왔어도 꺼진 사이를 채운다)
    assert after(minutes=9) == []
    assert after(minutes=1) == ["logs"]
    pull(repo, START + timedelta(minutes=15))       # 그사이 [로그 가져오기]를 누르면 거기서부터 다시 센다
    assert after(minutes=12) == []
    assert after(minutes=3) == ["logs"]
    config.save({"watch_minutes": 60})
    assert after(minutes=30) == []
    assert after(minutes=10) == ["live"]            # 마지막 점검에서 24시간
    assert after(minutes=59) == ["logs"]            # 점검은 실패해서 결과가 없다 → 1시간 뒤에 다시
    assert after(minutes=1) == ["live"]
    record_check(repo, START + timedelta(hours=2))
    assert "live" not in after(hours=23)


def test_skips_waiting_jobs_sites_without_ssh_and_switched_off(repo):
    queue = Queue()
    after = watching(queue)
    queue.busy = {"logs", "live"}
    assert after() == []
    queue.busy = set()
    assert after(seconds=30) == ["logs", "live"]    # 앞 작업이 끝나면 다음 차례에 바로
    config.save({"auto_watch": False})
    assert after(days=3) == []
    config.save({"auto_watch": True})
    history.save_site(repo, "http://192.168.0.10/", None, [], None)
    assert after(minutes=1) == ["live"]             # SSH가 없으면 사이트 점검만
    history.remove_site(repo)
    assert after(days=3) == []


def test_queue_knows_waiting_and_running_jobs_and_last_error():
    gate = threading.Event()

    def check(repo_id, **kw):
        gate.wait(5)
        raise RuntimeError("접속 실패")
    jobs = Jobs(run=None, check=check)
    job = jobs.submit("a", kind="live")
    assert jobs.active("a", "live") and not jobs.active("a", "logs") and not jobs.active("b", "live")
    jobs.start()
    while job.status == "queued":
        time.sleep(0.01)
    assert jobs.active("a", "live")                 # 도는 중에도
    gate.set()
    jobs.stop()
    assert not jobs.active("a", "live") and jobs.errors == {("a", "live"): "접속 실패"}


def test_server_starts_and_stops_the_watch(repo, monkeypatch):
    done = []
    result = SimpleNamespace(summary={})
    jobs = Jobs(run=None, check=lambda repo_id, **kw: done.append("live") or result,
                pull=lambda repo_id, **kw: done.append("logs") or result)
    with TestClient(create_app("t" * 43, 8765, jobs, watch=True), base_url="http://127.0.0.1:8765"):
        for _ in range(500):
            if len(done) == 2:
                break
            time.sleep(0.01)
        assert "wescope-watch" in {t.name for t in threading.enumerate()}
    assert done == ["logs", "live"]
    assert not {"wescope-watch", "wescope-jobs"} & {t.name for t in threading.enumerate()}

    given = {}
    monkeypatch.setattr(launcher, "create_app", lambda *a, **kw: given.update(kw))
    monkeypatch.setattr(launcher.uvicorn, "run", lambda *a, **kw: None)
    launcher._serve(state.Running(1, 2, "t"))
    assert given == {"watch": True}                 # 실제 실행은 자동 감시를 켠다


def test_one_error_does_not_stop_the_watch():
    calls = threading.Semaphore(0)

    class Broken(Watch):
        def run_due(self):
            calls.release()
            raise RuntimeError("database is locked")
    watch = Broken(None, tick=0.01)
    watch.start()
    assert calls.acquire(timeout=5) and calls.acquire(timeout=5)
    watch.stop()


def alert(alert_id, severity="HIGH", verdict="attempt", count=1):
    return {"id": alert_id, "rule_id": "log-sqli-attempt", "severity": severity, "verdict": verdict, "verdict_reason_ko": "-", "ip": "203.0.113.9",
            "method": "GET", "path": f"/{alert_id}", "first_seen": START.isoformat(), "last_seen": START.isoformat(), "count": count,
            "observed": {}}


def test_news_tells_each_new_medium_alert_once(repo):
    site, queue = history.get_site(repo)["id"], Queue()
    history.save_alerts(site, [alert("low", "LOW"), alert("a", "MEDIUM"), alert("b"), alert("c", "MEDIUM", "suspected_success")])
    [item] = news(queue)
    assert item["kind"] == "alert" and item["ids"] == ["c", "b", "a"]        # 성공이 의심되는 것, 심한 것부터. LOW는 뺀다
    assert (item["verdict"], item["severity"], item["path"]) == ("suspected_success", "MEDIUM", "/c") and "ip" not in item
    history.set_alert_status("a", "dismissed")
    history.mark_told(["c", "b"])
    assert news(queue) == []
    history.save_alerts(site, [alert("b", count=50)])                         # 횟수만 늘면 다시 말하지 않는다
    assert news(queue) == []
    history.save_alerts(site, [alert("b", "CRITICAL", "suspected_success", 51)])
    assert [n["ids"] for n in news(queue)] == [["b"]]                         # 성공 정황이 새로 생기면 다시 말한다


def test_news_reports_failures_until_recovered(repo):
    queue = Queue()
    pull(repo, START, error="서버에 연결하지 못했어요")
    queue.errors[repo, "live"] = "시간 초과"
    assert [(n["kind"], n["error"]) for n in news(queue)] == [("pull_failed", "서버에 연결하지 못했어요"), ("check_failed", "시간 초과")]
    pull(repo, START, files=[{"path": "/var/log/auth.log", "error": "권한이 없어요"}, {"path": "/b", "error": None}])
    queue.errors.clear()
    assert [n["error"] for n in news(queue)] == ["/var/log/auth.log: 권한이 없어요"]
    pull(repo, START)
    assert news(queue) == []


def test_told_api_and_state_marker(repo):
    ticket = "t" * 43
    site = history.get_site(repo)["id"]
    history.save_alerts(site, [alert("a")])
    with TestClient(create_app(ticket, 8765), base_url="http://127.0.0.1:8765") as client:
        assert client.post("/api/alerts/told", json={"ids": ["a"]}).status_code == 401
        client.get(f"/?ticket={ticket}", follow_redirects=False)
        before = client.get("/api/state").json()
        assert before["pulls"] == "" and before["news"][0]["ids"] == ["a"]
        assert client.post("/api/alerts/told", json={"ids": ["a", "gone"]}).status_code == 204
        pull(repo, START)
        after = client.get("/api/state").json()
        assert after["news"] == [] and after["pulls"] == START.isoformat(timespec="seconds")


def test_alerts_from_before_the_update_are_not_told(tmp_path, monkeypatch):
    with monkeypatch.context() as old:
        old.setattr(history, "MIGRATIONS", history.MIGRATIONS[:6])
        other = history.add_repo(Target("folder", str(tmp_path)))["id"]
        site = history.save_site(other, "http://192.168.0.10/", SSH, LOGS, None)["id"]
        with history._db() as db:
            db.execute("INSERT INTO alerts VALUES ('a', ?, 'log-sqli-attempt', 'HIGH', 'attempt', '-', NULL, NULL, NULL, '1', '1', 1, '{}', NULL, 'open')", (site,))
    assert history.untold_alerts(site) == [] and len(history.list_alerts(site)) == 1
