"""로그 가져오기 (ARCHITECTURE §4-2·§8). 실제 SSH에는 접속하지 않는다: 이 PC 파일을 LocalSource로, ssh는 가짜 실행기로."""
import gzip
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from wescope import scan
from wescope.collector.snapshot import Target
from wescope.logs import parse, pull
from wescope.logs.source import LocalSource, SourceError
from wescope.logs.ssh import SSHSource, explain
from wescope.server import api_sites
from wescope.server.app import create_app
from wescope.server.jobs import Jobs
from wescope.store import history

FIXTURES = Path(__file__).parent / "fixtures" / "logs"
SSH = {"host": "192.168.152.128", "port": 22, "user": "wescope", "key_path": None}


def lines(name):
    return (FIXTURES / name).read_text("utf-8").splitlines()


# ---------- 파서 ----------

def test_access_parser_keeps_facts_and_masks_tokens():
    events = [parse.access(line, "s1") for line in lines("access.log")]
    assert sum(e is None for e in events) == 1                                  # 깨진 줄 하나
    first, login, sqli, env, tls, empty, post = [e for e in events if e]
    assert first.ts == "2026-12-15T02:40:01+00:00" and first.status == 200 and first.bytes == 149
    assert login.path == "/login" and "abc123secret" not in login.query and "token=***" in login.query
    assert "next=/admin" in login.query
    assert sqli.query == "q=1%27%20OR%201=1--" and sqli.ua.startswith("sqlmap")   # 공격 문자열은 그대로 (탐지에 필요)
    assert env.ua == 'curl/8.5.0 "quoted"'
    assert tls.method is None and tls.status == 400                            # 깨진 요청 줄도 사실로 남긴다
    assert empty.path is None and empty.method is None
    assert post.method == "POST" and post.bytes is None and post.referer is None
    raw = parse.access(r'1.2.3.4 - - [15/Dec/2026:11:40:01 +0900] "GET /s?q=\x22+or+\x22a\x22=\x22a HTTP/1.1" 200 9 "-" "a\x5Cb\x0A"', "s1")
    assert raw.query == 'q="+or+"a"="a' and raw.ua == r"a\b\x0A"               # nginx가 바꿔 적은 따옴표는 되돌리고 줄바꿈은 그대로


def test_error_auth_modsec_parsers():
    tz = timezone(datetime.strptime("+0900", "%z").utcoffset())
    error = [parse.error(line, "s1", tz) for line in lines("error.log")]
    assert error[2] is None
    assert error[0].ts == "2026-12-15T02:40:03+00:00" and error[0].ip == "198.51.100.23"
    assert error[0].path == "/.env.bak" and error[0].extra["level"] == "error" and "open()" in error[0].extra["message"]
    assert error[1].extra["level"] == "crit" and error[1].path is None

    now = datetime(2026, 12, 15, 3, 0, tzinfo=timezone.utc)
    auth = [parse.auth(line, "s1", now=now) for line in lines("auth.log")]
    kept = [e for e in auth if isinstance(e, parse.LogEvent)]
    assert [e.extra["result"] for e in kept] == ["failed", "invalid_user", "accepted", "failed"]
    assert kept[0].extra["user"] == "admin" and kept[0].ip == "198.51.100.23" and kept[0].ts == "2026-12-15T02:40:01+00:00"
    assert kept[3].ts == "2026-12-15T02:40:08+00:00"                           # ISO 형식은 시간대까지
    assert auth[3] is parse.IGNORED and auth[4] is parse.IGNORED and auth[6] is None
    assert parse.auth("Dec 31 23:59:00 lab sshd[1]: Invalid user x from 1.2.3.4", "s1", now=now).ts.startswith("2025-")
    assert parse.auth(lines("auth.log")[0], "s1", tz, now).ts == "2026-12-14T17:40:01+00:00"   # 서버가 KST면 9시간 앞

    modsec = [parse.modsec(line, "s1") for line in lines("modsec.log")]
    assert modsec[1] is None
    event = modsec[0]
    assert event.extra["rules"] == [{"id": "942100", "message": "SQL Injection Attack Detected via libinjection",
                                     "severity": "2"}]
    assert "hunter2" not in repr(event)                                         # 본문·비밀번호는 남기지 않는다
    assert event.status == 403 and event.method == "POST" and event.ua is None
    line = lines("modsec.log")[0].replace('"body":"user', '"headers":{"user-agent":"WeScope","Cookie":"sid=abc"},"body":"user')
    event = parse.modsec(line, "s1", tz)
    assert event.ts == "2026-12-14T17:40:03+00:00" and event.ua == "WeScope" and "abc" not in repr(event)   # 서버 시간대로 읽는다


# ---------- 커서·교체 ----------

class Server:
    """임시 폴더를 서버처럼: /var/log/nginx/access.log. 저장은 메모리에 (커서·이벤트를 함께)."""

    def __init__(self, tmp_path):
        self.root = tmp_path / "server"
        (self.root / "var/log/nginx").mkdir(parents=True)
        self.file = self.root / "var/log/nginx/access.log"
        self.file.write_bytes(b"")
        self.source = LocalSource(str(self.root))
        self.site = {"id": "s1", "logs": [{"kind": "access", "path": "/var/log/nginx/access.log"}]}
        self.cursors, self.events, self.n = {}, [], 0

    def write(self, count, end="\n"):
        with open(self.file, "a", encoding="utf-8", newline="") as f:
            for _ in range(count):
                self.n += 1
                f.write(f'203.0.113.7 - - [15/Dec/2026:11:40:01 +0900] "GET /p{self.n} HTTP/1.1" 200 1 "-" "ua"{end}')

    def save(self, events, cursor, report):
        self.events += [e.path for e in events]
        self.cursors[cursor["path"]] = cursor

    def pull(self):
        return pull.pull_site(self.source, self.site, dict(self.cursors), self.save)

    def assert_all_once(self):
        assert self.events == [f"/p{i}" for i in range(1, self.n + 1)]


def test_reads_only_new_lines_and_waits_for_unfinished_line(tmp_path):
    s = Server(tmp_path)
    s.write(3)
    assert s.pull()[0].new == 3
    assert s.pull()[0].new == 0
    s.write(1, end="")                                                         # 아직 줄 끝이 없는 줄
    assert s.pull()[0].new == 0
    with open(s.file, "a", encoding="utf-8") as f:
        f.write("\n")
    s.write(2)
    assert s.pull()[0].new == 3
    s.assert_all_once()


@pytest.mark.parametrize("style", ["rename", "copytruncate", "gzip"])
def test_log_rotation_loses_and_duplicates_nothing(tmp_path, style):
    s = Server(tmp_path)
    s.write(3)
    s.pull()
    s.write(4)                                                                 # 가져가기 전에 교체될 줄
    old = s.file.with_name("access.log.1")
    if style == "rename":
        os.replace(s.file, old)
    elif style == "copytruncate":
        shutil.copyfile(s.file, old)
        s.file.write_bytes(b"")                                                 # 같은 파일(inode)을 비운다
    else:
        with open(s.file, "rb") as raw, gzip.open(s.file.with_name("access.log.1.gz"), "wb") as packed:
            packed.write(raw.read())
        s.file.unlink()
    if style != "copytruncate":
        s.file.write_bytes(b"")
    s.write(2)                                                                 # 새 파일에 쌓인 줄
    report = s.pull()[0]
    assert report.new == 6 and any("교체" in note for note in report.notes)
    s.write(1)
    s.pull()
    s.assert_all_once()


def test_interrupted_pull_resumes_without_duplicates(tmp_path, monkeypatch):
    """덩어리마다 이벤트와 커서를 함께 저장: 도중에 저장이 실패해도 다음 회차가 정확히 이어 읽는다."""
    monkeypatch.setattr(pull, "CHUNK", 300)
    s = Server(tmp_path)
    s.write(20)
    real, calls = s.save, []

    def flaky(events, cursor, report):
        calls.append(1)
        if len(calls) == 3:
            raise RuntimeError("디스크가 가득 찼어요")
        real(events, cursor, report)
    s.save = flaky
    with pytest.raises(RuntimeError):
        s.pull()
    s.save = real
    s.pull()
    s.assert_all_once()


def test_first_pull_reads_only_the_recent_tail(tmp_path, monkeypatch):
    monkeypatch.setattr(pull, "FIRST_TAIL", 500)
    s = Server(tmp_path)
    s.write(30)
    report = s.pull()[0]
    assert 0 < report.new < 30 and report.broken == 0                          # 잘린 첫 줄은 깨진 줄로 세지 않고 버린다
    assert s.events[-1] == "/p30" and any("최근" in n for n in report.notes)


# ---------- SSH ----------

def fake_run(responses):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        out, err, code = responses.pop(0) if responses else (b"", b"", 0)
        return subprocess.CompletedProcess(argv, code, out, err)
    return run, calls


def test_ssh_command_is_fixed_and_never_trusts_unknown_hosts():
    run, calls = fake_run([(b"123 4096 /var/log/nginx/access.log\n", b"stat: cannot statx '/x.1': No such file", 1),
                           (b"line\n", b"", 0)])
    source = SSHSource({**SSH, "key_path": "C:/Users/me/.ssh/id_ed25519"}, run=run, binary="ssh")
    stats = source.stat(["/var/log/nginx/access.log", "/var/log/nginx/access.log.1"])
    assert stats["/var/log/nginx/access.log"].size == 4096 and len(stats) == 1
    assert source.read("/var/log/nginx/access.log", 100, 50) == b"line\n"
    argv = calls[0]
    for option in ("BatchMode=yes", "StrictHostKeyChecking=yes"):
        assert option in argv
    assert argv[argv.index("-i") + 1] == "C:/Users/me/.ssh/id_ed25519"        # 키는 경로만 넘긴다
    assert argv[-3:-1] == ["--", "wescope@192.168.152.128"]
    assert calls[1][-1] == "tail -c +101 -- /var/log/nginx/access.log | head -c 50"


@pytest.mark.parametrize("path", ["/var/log/$(id)", "/var/log/a;rm -rf /", "/var/log/../../etc/shadow", "relative",
                                  "/var/log/a b", "/var/log/`id`", "/x\n/y"])
def test_ssh_refuses_paths_that_reach_the_shell(path):
    run, calls = fake_run([])
    with pytest.raises(SourceError):
        SSHSource(SSH, run=run, binary="ssh").read(path, 0, 10)
    assert calls == []


def test_ssh_failures_explain_what_to_do():
    assert "known_hosts에 없어요" in explain("Host key verification failed.\r\n", SSH)
    assert "가로채는 공격" in explain("@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@", SSH)
    assert "authorized_keys" in explain("wescope@host: Permission denied (publickey).", SSH)
    assert "권한이 너무 열려" in explain("Bad owner or permissions on C:\\Users\\me/.ssh/config", SSH)
    assert "시간 초과" in explain("ssh: connect to host x port 22: Connection timed out", SSH)
    run, _ = fake_run([(b"", b"Host key verification failed.", 255)])
    with pytest.raises(SourceError, match="known_hosts"):
        SSHSource(SSH, run=run, binary="ssh").stat(["/var/log/auth.log"])
    run, _ = fake_run([(b"", b"tail: cannot open '/var/log/auth.log' for reading: Permission denied", 0)])
    with pytest.raises(SourceError, match="adm 그룹"):
        SSHSource(SSH, run=run, binary="ssh").read("/var/log/auth.log", 0, 10)


def test_ssh_check_reports_each_item():
    run, _ = fake_run([(b"1 10 /var/log/nginx/access.log\n", b"", 1), (b"x", b"", 0), (b"0123456789abcdef0123\n", b"", 0)])
    results = SSHSource(SSH, run=run, binary="ssh").check(["/var/log/nginx/access.log", "/var/log/auth.log"],
                                                          {"source": "file", "path": "/srv/app/REVISION"})
    assert [(r["target"], r["ok"]) for r in results] == [("접속", True), ("/var/log/nginx/access.log", True),
                                                         ("/var/log/auth.log", False), ("배포 커밋", True)]


# ---------- 저장·배포 감지·API ----------

@pytest.fixture
def site_repo(tmp_path):
    (tmp_path / "app").mkdir()
    repo = history.add_repo(Target("folder", str(tmp_path / "app")))["id"]
    root = tmp_path / "server"
    (root / "var/log/nginx").mkdir(parents=True)
    (root / "srv/app").mkdir(parents=True)
    shutil.copy(FIXTURES / "access.log", root / "var/log/nginx/access.log")
    shutil.copy(FIXTURES / "error.log", root / "var/log/nginx/error.log")
    (root / "srv/app/REVISION").write_text("a1b2c3d4e5f6a7b8c9d0\n", "utf-8")
    history.save_site(repo, "http://192.168.152.128/", SSH,
                      [{"kind": "error", "path": "/var/log/nginx/error.log"},
                       {"kind": "access", "path": "/var/log/nginx/access.log"}],
                      {"source": "file", "path": "/srv/app/REVISION"})
    return repo, root


def test_pull_logs_stores_events_cursor_and_deploy(site_repo, monkeypatch):
    repo, root = site_repo
    pages = iter(["hash-1", "hash-1", "hash-2"])
    monkeypatch.setattr(scan, "page_hash", lambda http: next(pages))
    first = scan.pull_logs(repo, source=LocalSource(str(root))).summary
    assert first["error"] is None and first["new"] == 9 and first["broken"] == 2   # access 7 + error 2
    assert first["deploy"]["commit"] == "a1b2c3d4e5f6a7b8c9d0" and not first["deploy_changed"]
    site = history.get_site(repo)
    assert site["last_pull"]["new"] == 9
    events = history.recent_events(site["id"], 200)
    assert len(events) == 9 and not any("abc123secret" in (e["query"] or "") for e in events)
    error = next(e for e in events if e["kind"] == "error" and e["path"] == "/.env.bak")
    assert error["ts"] == "2026-12-15T02:40:03+00:00"                          # 접근 로그의 +0900으로 읽었다

    assert scan.pull_logs(repo, source=LocalSource(str(root))).summary["new"] == 0   # 같은 줄을 두 번 넣지 않는다
    assert scan.pull_logs(repo, source=LocalSource(str(root))).summary["deploy_changed"]   # 첫 화면이 바뀌었다


def test_pull_failure_is_recorded_and_cursor_kept(site_repo):
    repo, _ = site_repo

    class Down:
        def client_ip(self):
            raise SourceError("서버에 연결하지 못했어요 (시간 초과)")
    with pytest.raises(SourceError):
        scan.pull_logs(repo, source=Down())
    assert history.get_site(repo)["last_pull"]["error"].startswith("서버에 연결하지 못했어요")


def test_deploy_change_queues_a_site_check():
    done = []
    jobs = Jobs(run=None, fix=None, check=lambda repo_id, **kw: done.append(("live", kw["trigger"])) or
                SimpleNamespace(summary={}),
                pull=lambda repo_id, **kw: SimpleNamespace(summary={"deploy_changed": True}))
    jobs.start()
    try:
        job = jobs.submit("r1", kind="logs")
        for _ in range(200):
            if done:
                break
            __import__("time").sleep(0.01)
    finally:
        jobs.stop()
    assert job.status == "done" and done == [("live", "deploy")]


def test_site_log_api(site_repo, monkeypatch):
    repo, root = site_repo
    ticket = "t" * 43

    class Fake(LocalSource):
        def __init__(self, ssh):
            super().__init__(str(root))

        def check(self, paths, deploy):
            return [{"target": "접속", "ok": True, "message": "ok"}, {"target": paths[0], "ok": False, "message": "없음"}]
    monkeypatch.setattr(api_sites, "source_for", Fake)
    monkeypatch.setattr(scan, "page_hash", lambda http: "h")
    with TestClient(create_app(ticket, 8765), base_url="http://127.0.0.1:8765") as client:
        client.get(f"/?ticket={ticket}", follow_redirects=False)
        test = client.post(f"/api/repos/{repo}/site/ssh-test").json()
        assert test["ok"] is False and len(test["results"]) == 2
        client.app.state.jobs._pull = lambda repo_id, **kw: scan.pull_logs(repo_id, source=Fake(None), **kw)
        scan_id = client.post(f"/api/repos/{repo}/site/pull").json()["scan_id"]
        job = client.app.state.jobs.get(scan_id)
        assert job.kind == "logs"
        for _ in range(300):
            if job.status in ("done", "failed"):
                break
            __import__("time").sleep(0.01)
        assert job.status == "done", job.error
        events = client.get(f"/api/repos/{repo}/site/events?limit=3").json()
        assert events["total"] == 9 and len(events["events"]) == 3
        assert client.get(f"/api/repos/{repo}/site").json()["last_pull"]["new"] == 9
        history.save_site(repo, "http://192.168.152.128/", None, [], None)
        assert client.post(f"/api/repos/{repo}/site/pull").status_code == 400


def test_one_pull_stops_at_the_size_seen_by_stat(tmp_path):
    """SSH로 auth.log를 읽으면 그 접속이 auth.log에 줄을 남긴다: 읽을 때마다 늘어나도 한 회차는 끝나야 한다."""
    s = Server(tmp_path)
    s.write(3)
    real = s.source.read

    def growing(path, offset, limit):
        data = real(path, offset, limit)
        s.write(1)                                                             # 읽을 때마다 한 줄씩 늘어난다
        return data
    s.source.read = growing
    assert s.pull()[0].new == 3
    s.source.read = real
    s.pull()
    s.assert_all_once()


def test_server_timezone_survives_pulls_without_new_access_lines(tmp_path):
    """접근 로그에 새 줄이 없는 회차에도 error.log를 같은 서버 시간대(+0900)로 읽는다."""
    root = tmp_path / "server"
    (root / "var/log/nginx").mkdir(parents=True)
    access, error = root / "var/log/nginx/access.log", root / "var/log/nginx/error.log"
    access.write_text('1.2.3.4 - - [15/Dec/2026:11:40:01 +0900] "GET / HTTP/1.1" 200 1 "-" "ua"\n', "utf-8")
    error.write_text("2026/12/15 11:40:03 [error] 1#1: *1 a, client: 1.2.3.4\n", "utf-8")
    site = {"id": "s1", "logs": [{"kind": "access", "path": "/var/log/nginx/access.log"},
                                 {"kind": "error", "path": "/var/log/nginx/error.log"}]}
    cursors, stamps = {}, []

    def save(events, cursor, report):
        stamps.extend(e.ts for e in events if e.kind == "error")
        cursors[cursor["path"]] = cursor
    source = LocalSource(str(root))
    pull.pull_site(source, site, dict(cursors), save)
    with open(error, "a", encoding="utf-8") as f:
        f.write("2026/12/15 11:40:04 [error] 1#1: *2 b, client: 1.2.3.4\n")
    pull.pull_site(source, site, dict(cursors), save)
    assert stamps == ["2026-12-15T02:40:03+00:00", "2026-12-15T02:40:04+00:00"]


def test_error_page_is_not_a_deploy_fingerprint():
    from wescope.live.deploy import page_hash

    def http(status, body=b'<script src="/app.1.js"></script>'):
        response = SimpleNamespace(status=status, headers={}, text=lambda: body.decode())
        return SimpleNamespace(base_url="http://x/", get=lambda url: response)
    assert page_hash(http(503)) is None and page_hash(http(404)) is None
    assert page_hash(http(200)) == page_hash(http(200)) and page_hash(http(200)) is not None


def test_client_ip_and_request_with_commas():
    run, calls = fake_run([(b"192.168.152.1 51656 22\n", b"", 0), (b"", b"", 1)])
    source = SSHSource(SSH, run=run, binary="ssh")
    assert source.client_ip() == "192.168.152.1" and calls[0][-1] == "printenv SSH_CLIENT"
    assert source.client_ip() is None
    line = ('2026/12/15 11:40:03 [error] 1#1: *1 upstream prematurely closed connection, client: 1.2.3.4, server: _, '
            'request: "GET /s?q=1+UNION+SELECT+1,2,3 HTTP/1.1", host: "a"')
    event = parse.error(line, "s1")
    assert (event.path, event.query, event.ip) == ("/s", "q=1+UNION+SELECT+1,2,3", "1.2.3.4")
