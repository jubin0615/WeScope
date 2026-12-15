"""알림 ↔ 코드 연결 (RULES.md §10 대응표, ARCHITECTURE §4-2)."""
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from wescope import correlate, scan
from wescope.collector.snapshot import Target
from wescope.correlate import Routes
from wescope.logs import parse
from wescope.server.app import create_app
from wescope.store import history, results

FIXTURES = Path(__file__).parent / "fixtures"


def route(path, file="app.py", methods=("GET",), function=None, unknown=False, line=1, guessed=False):
    return {"methods": list(methods), "path": path, "file": file, "line": line, "span": [line, line + 5],
            "function": function or path, "prefix_unknown": unknown, "methods_guessed": guessed}


def found(routes, path, method="GET"):
    hit = Routes(routes).match(path, method)
    return hit and hit["path"]


@pytest.mark.parametrize("pattern, file, hits, misses", [
    ("/search", "app.py", ["/search", "/search/", "//search"], ["/searching", "/a/search", "/Search"]),
    ("/", "app.py", ["/"], ["/x"]),
    ("/orders/<int:id>", "app.py", ["/orders/12"], ["/orders/1'--", "/orders/", "/orders/1/note"]),
    ("/u/<name>", "app.py", ["/u/1'%20OR%201=1--"], ["/u/a/b"]),
    ("/files/<path:p>", "app.py", ["/files/a/b", "/files/../../etc/passwd", "/files/..%2fetc"], ["/file/a"]),
    ("/items/{item_id}", "app.py", ["/items/3"], ["/items/3/4"]),
    ("/raw/{p:path}", "app.py", ["/raw/a/b.txt"], []),
    ("/shop/orders/(?P<pk>\\d+)/", "views.py", ["/shop/orders/3/"], ["/shop/orders/"]),
    ("/posts/[\\w-]+/(?P<a>(x|y)+)/?", "views.py", ["/posts/a-b/x"], ["/posts/a-b"]),
    ("/v1\\.0/ping/", "views.py", ["/v1.0/ping/"], ["/v1x0/ping/"]),
    ("/api/users/:id", "s.js", ["/api/users/7", "/API/users/7"], ["/api/users"]),
    ("/api/users/:id?", "s.js", ["/api/users/7", "/api/users"], ["/api/users/7/8"]),
    ("/api/users{/:id}", "s.js", ["/api/users/7", "/api/users"], []),
    ("/api/n/:id(\\\\d+)", "s.js", ["/api/n/7"], ["/api/n"]),
    ("/static/*", "s.js", ["/static/a/b"], ["/stat"]),
    ("/static/*rest", "s.js", ["/static/a/b"], ["/stat"]),
])
def test_route_patterns(pattern, file, hits, misses):
    routes = [route(pattern, file)]
    for path in hits:
        assert found(routes, path), path
    for path in misses:
        assert not found(routes, path), path


def test_most_specific_route_wins():
    routes = [route("/<path:p>"), route("/u/<name>"), route("/u/<int:id>"), route("/u/new"), route("/u/<a>/<b>")]
    assert [found(routes, p) for p in ("/u/new", "/u/3", "/u/kim", "/u/a/b", "/z/y/x")] == \
        ["/u/new", "/u/<int:id>", "/u/<name>", "/u/<a>/<b>", "/<path:p>"]
    both = [route("/a", methods=["GET"], function="read"), route("/a", methods=["POST"], function="write")]
    assert Routes(both).match("/a", "POST")["function"] == "write"
    assert Routes(both).match("/a", "HEAD")["function"] == "read"


def test_route_that_rejects_the_method_is_not_the_handler():
    get, post = route("/search", function="read"), route("/search", methods=["POST"], function="write")
    assert Routes([get]).match("/search", "POST") is None                   # 앱이 405로 거절해 함수가 실행되지 않는다
    assert Routes([route("/<path:p>", methods=["POST"]), get]).match("/search", "POST")["path"] == "/<path:p>"
    django = route("/search", "views.py", function="view", guessed=True)     # 제한이 없는 Django 함수 뷰는 POST도 받는다
    assert Routes([django]).match("/search", "POST")["function"] == "view"
    assert Routes([get]).match("/search", None)["function"] == "read"       # 메서드가 섞인 알림은 경로만 본다
    assert Routes([get, post]).match("/search", None) is None


def test_unknown_prefix_matches_the_end_and_comes_last():
    routes = [route("/users/:id", "a.js", unknown=True)]
    assert found(routes, "/api/v2/users/3") == "/users/:id"
    assert found(routes + [route("/api/:v/:kind/:id", "b.js")], "/api/v2/users/3") == "/api/:v/:kind/:id"
    assert found([route("/:id", "a.js", unknown=True), route("/", "a.js", unknown=True)], "/api/3") is None


def test_same_match_in_two_files_is_not_guessed():
    assert found([route("/login", "app.py"), route("/login", "server.js")], "/login") is None
    assert found([route("/login", "app.py", line=1), route("/login", "app.py", line=9)], "/login") == "/login"


def test_long_path_is_fast():
    import time
    started = time.perf_counter()
    found([route("/a/<b>-<c>-<d>/x"), route("/*a*b", "s.js")], "/a/" + "-" * 100_000)
    assert time.perf_counter() - started < 2


def test_methods_the_analyzer_cannot_read_are_marked(tmp_path):
    (tmp_path / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\nM = ['POST']\n"
                                     "@app.route('/a', methods=M)\ndef a():\n    return ''\n"
                                     "@app.route('/b', methods=['POST'])\ndef b():\n    return ''\n", "utf-8")
    routes = scan.run_scan(Target("folder", str(tmp_path))).profile["routes"]
    assert {r["path"]: r["methods_guessed"] for r in routes} == {"/a": True, "/b": False}
    assert Routes(routes).match("/a", "POST")["function"] == "a"


# 실제 라우트 분석기가 만든 목록으로: 요청 → 처리하는 함수 (목표 90% 이상, 지금은 전부)
REQUESTS = {
    "vuln_flask": [
        ("GET", "/search", "search"), ("GET", "/orders/7", "get_order"), ("DELETE", "/admin/users/3", "delete_user"),
        ("POST", "/comments", "add_comment"), ("GET", "/ping", "ping"), ("GET", "/files", "files"), ("GET", "/preview", "preview"),
        ("POST", "/import", "import_data"), ("POST", "/login", "login"), ("GET", "/next", "go_next"),
        ("POST", "/search", None), ("GET", "/login", None), ("GET", "/.env", None), ("GET", "/wp-login.php", None), ("GET", "/static/app.js", None)],
    "vuln_express": [
        ("GET", "/api/orders/5", "GET /api/orders/:id"), ("DELETE", "/admin/users/5", "DELETE /admin/users/:id"),
        ("GET", "/api/search", "GET /api/search"), ("POST", "/login", "POST /login"), ("GET", "/nope", None)],
    "vuln_django": [
        ("GET", "/shop/search/", "search"), ("GET", "/shop/products/red-shoes/", "product"), ("GET", "/shop/orders/3/", "order_detail"),
        ("GET", "/shop/api/v2/orders/3/", "OrderUpdateAPI.retrieve"), ("PATCH", "/shop/api/v2/orders/3/", "OrderUpdateAPI.partial_update"),
        ("POST", "/shop/ping/", "ping"), ("POST", "/shop/search/", "search"), ("GET", "/shop/comments/", None), ("GET", "/search/", None)],
}


@pytest.mark.parametrize("app", REQUESTS)
def test_real_route_lists(app):
    result = scan.run_scan(Target("folder", str(FIXTURES / app)))
    routes = Routes(result.profile["routes"])
    got = [(method, path, (routes.match(path, method) or {}).get("function")) for method, path, _ in REQUESTS[app]]
    assert got == REQUESTS[app]


# ---------- 배포 버전 · 관련 발견 ----------

def git(folder, *args):
    done = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=folder, capture_output=True, check=True)
    return done.stdout.decode().strip()


@pytest.fixture
def shop(tmp_path):
    """Git 저장소 vuln_flask + 등록한 사이트."""
    folder = tmp_path / "shop"
    shutil.copytree(FIXTURES / "vuln_flask", folder)
    git(folder, "init", "-q")
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "1")
    repo = history.add_repo(Target("folder", str(folder)))["id"]
    site = history.save_site(repo, "http://192.168.152.128/", None, [{"kind": "access", "path": "/a"}], None)
    return folder, repo, site["id"]


def alert(**change):
    return {"id": "a1", "rule_id": "log-sqli-attempt", "path": "/search", "method": "GET", "deploy_commit": None, **change}


def link(repo, **change):
    return correlate.link_alerts(repo, [alert(**change)])[0]


def test_alert_links_to_the_finding_in_the_handler(shop):
    folder, repo, _ = shop
    before = link(repo)                                                     # 코드 검사를 한 적이 없어도 동작한다
    assert (before["scan_id"], before["route"], before["related"], before["version_match"]) == (None, None, [], None)
    result = scan.scan_repo(repo)
    linked = link(repo, deploy_commit=result.commit)
    assert linked["version_match"] is True and linked["scan_id"] == result.scan_id
    assert (linked["route"]["file"], linked["route"]["function"], linked["route"]["label"]) == ("app.py", "search", "GET /search")
    [finding] = linked["related"]
    assert finding["rule_id"] == "inject-sql" and finding["same_kind"]
    login = link(repo, rule_id="log-brute-force-login", path="/login", method="POST")
    assert {"config-default-credential", "config-weak-hash"} <= {f["rule_id"] for f in login["related"]}
    assert link(repo, path="/.env")["route"] is None and link(repo, path=None)["route"] is None
    history.ignore(repo, finding["fingerprint"])                            # 오탐으로 표시하면 다시 검사하지 않아도 빠진다
    assert link(repo)["related"] == []


def test_same_kind_comes_before_worse_findings(shop):
    _, repo, _ = shop
    result = scan.scan_repo(repo)
    for f in result.findings:
        if f.rule_id == "inject-sql":
            f.severity = "LOW"
        if f.rule_id == "config-debug":
            f.location.line = 34                                            # search() 안으로 옮긴다
    results.save(result)
    assert [f["rule_id"] for f in link(repo)["related"]] == ["inject-sql", "config-debug"]


def test_deployed_version_picks_the_scan(shop):
    folder, repo, _ = shop
    first = scan.scan_repo(repo)
    app = folder / "app.py"
    app.write_bytes(b"\n\n\n" + app.read_bytes())
    dirty = scan.scan_repo(repo)                                            # 같은 커밋이지만 커밋하지 않은 변경이 있다
    assert (first.source["dirty"], dirty.source["dirty"]) == (False, True)
    assert link(repo, deploy_commit=first.commit)["scan_id"] == first.scan_id
    git(folder, "commit", "-qam", "2")
    second = scan.scan_repo(repo)
    old, new, other, unknown = (link(repo, deploy_commit=c) for c in (first.commit, second.commit[:8], "f" * 40, None))
    assert (old["scan_id"], old["version_match"], new["scan_id"], new["version_match"]) == (first.scan_id, True, second.scan_id, True)
    assert new["route"]["line"] == old["route"]["line"] + 3                 # 배포된 쪽의 줄 번호
    assert (other["scan_id"], other["version_match"]) == (second.scan_id, False)
    assert (unknown["scan_id"], unknown["version_match"]) == (second.scan_id, None)


def test_only_dirty_scan_of_the_deployed_commit_is_unsure(shop):
    folder, repo, _ = shop
    (folder / "app.py").write_bytes((folder / "app.py").read_bytes() + b"\n")
    result = scan.scan_repo(repo)
    linked = link(repo, deploy_commit=result.commit)
    assert linked["scan_id"] == result.scan_id and linked["version_match"] is None


@pytest.mark.parametrize("name, ignore, dirty", [("admin.py", "", True), ("admin.py", "admin.py", True), ("memo.txt", "", False)])
def test_code_outside_the_commit_is_not_the_deployed_code(shop, name, ignore, dirty):
    """커밋에 없는 코드 파일도 검사 결과에 들어가므로 배포된 코드와 같다고 하지 않는다. 메모 같은 파일은 상관없다."""
    folder, repo, _ = shop
    if ignore:
        (folder / ".git" / "info" / "exclude").write_text(ignore, "utf-8")
    (folder / name).write_text("x = 1\n", "utf-8")
    result = scan.scan_repo(repo)
    assert result.source["dirty"] is dirty
    assert link(repo, deploy_commit=result.commit)["version_match"] is (None if dirty else True)


def test_old_result_without_routes_is_skipped(shop):
    _, repo, _ = shop
    result = scan.scan_repo(repo)
    del result.profile["routes"]
    results.save(result)
    assert link(repo, deploy_commit=result.commit)["scan_id"] is None


def test_checking_git_state_does_not_touch_the_repo(shop):
    folder, repo, _ = shop
    (folder / "models.py").touch()                                          # 인덱스의 시각이 낡아 git status가 고쳐 쓰고 싶어진다
    before = (folder / ".git" / "index").read_bytes()
    assert scan.scan_repo(repo).source["dirty"] is False
    assert (folder / ".git" / "index").read_bytes() == before


# ---------- 배포 시각 · 요청 전체 · 타임라인 · API ----------

NOW = datetime.now(timezone.utc).replace(minute=20, second=0, microsecond=0) - timedelta(hours=3)


def at(seconds):
    return (NOW + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def add_events(site_id, requests):
    """[(초, 경로?쿼리, 응답 코드)]"""
    rows = []
    for seconds, target, status in requests:
        path, _, query = target.partition("?")
        rows.append(vars(parse.LogEvent(site_id, "access", at(seconds), ip="198.51.100.23", method="GET", path=path,
                                        query=query or None, status=status, bytes=100)))
    history.save_log_batch(site_id, rows, {"kind": "access", "path": "/a", "inode": 1, "offset": 1, "last_ts": None})
    scan.detect_alerts({"id": site_id})


def deploy(site_id, seconds, commit):
    with history._db() as db:
        db.execute("INSERT INTO deploys VALUES (?, ?, ?, ?)", (site_id, at(seconds), commit, None))


def test_alert_between_two_pulls_does_not_claim_a_commit(shop):
    """배포는 로그를 가져올 때 알아챈다: 마지막 확인 뒤에 커밋이 바뀌었으면 그 사이 공격은 어느 쪽인지 모른다."""
    _, _, site = shop
    deploy(site, 0, "a" * 40)
    history.finish_pull(site, {"pulled_at": at(100), "error": None}, ["/a"])
    deploy(site, 1000, "b" * 40)
    add_events(site, [(50, "/a?q='+OR+1=1--", 404), (500, "/b?q='+OR+1=1--", 404), (1500, "/c?q='+OR+1=1--", 404)])
    assert {a["path"]: a["deploy_commit"] for a in history.list_alerts(site)} == {"/a": "a" * 40, "/b": None, "/c": "b" * 40}


def test_all_requests_of_an_alert(shop):
    _, _, site = shop
    attack = "/search?q='+OR+{}=1--"
    add_events(site, [(i, attack.format(i), 404) for i in range(5)] + [(10, "/search?q=shoes", 200), (4000, attack.format(9), 404)])
    first = min(history.list_alerts(site), key=lambda a: a["first_seen"])
    events = scan.alert_events(first)
    assert [e["query"] for e in events] == [attack.format(i).partition("?")[2] for i in range(5)] and first["count"] == 5


def test_requests_of_a_burst_across_the_hour(shop):
    """정각에 걸친 로그인 시도: 앞 시간대의 5건은 뒤의 5건과 합쳐져야 조건을 채운다."""
    _, _, site = shop
    rows = [vars(parse.LogEvent(site, "access", at(2400 + s), ip="198.51.100.23", method="POST", path="/login", status=401, bytes=1))
            for s in (-50, -40, -30, -20, -10, 0, 10, 20, 30, 40)]          # 2400초 뒤가 정각
    history.save_log_batch(site, rows, {"kind": "access", "path": "/a", "inode": 1, "offset": 1, "last_ts": None})
    scan.detect_alerts({"id": site})
    alerts = history.list_alerts(site)
    assert [a["count"] for a in alerts] == [5, 5]
    assert [len(scan.alert_events(a)) for a in alerts] == [5, 5]


def test_alert_with_mixed_methods_has_no_single_method(shop):
    _, _, site = shop
    rows = [vars(parse.LogEvent(site, "access", at(s), ip="198.51.100.23", method=m, path=p, query="q=<script>", status=200, bytes=1))
            for s, m, p in ((0, "GET", "/a"), (1, "POST", "/a"), (2, "GET", "/b"), (3, "HEAD", "/b"))]
    history.save_log_batch(site, rows, {"kind": "access", "path": "/a", "inode": 1, "offset": 1, "last_ts": None})
    scan.detect_alerts({"id": site})
    assert {a["path"]: a["method"] for a in history.list_alerts(site)} == {"/a": None, "/b": "GET"}


def test_timeline_and_api(shop):
    _, repo, site = shop
    code = scan.scan_repo(repo)
    deploy(site, 0, code.commit)
    add_events(site, [(60, "/search?q='+OR+1=1--", 404), (61, "/search?q=<script>", 404), (62, "/.env", 200)])
    ticket = "t" * 43
    with TestClient(create_app(ticket, 8765), base_url="http://127.0.0.1:8765") as client:
        client.get(f"/?ticket={ticket}", follow_redirects=False)
        items = client.get(f"/api/repos/{repo}/site/timeline").json()
        assert [i["kind"] for i in items] == ["scan", "attack", "deploy"]     # 최근 것부터, 한 IP의 한 시간은 한 줄
        attack = items[1]
        assert attack["severity"] == "CRITICAL" and len(attack["alerts"]) == len(attack["titles"]) == 3
        assert items[0]["first"] and items[0]["commit"] == code.commit and items[2]["first"]
        alerts = client.get(f"/api/repos/{repo}/site/alerts").json()
        sqli = next(a for a in alerts if a["rule_id"] == "log-sqli-attempt")
        assert sqli["version_match"] is True and sqli["related"][0]["rule_id"] == "inject-sql"
        body = client.get(f"/api/alerts/{sqli['id']}/events").json()
        assert body["total"] == 1 and body["events"][0]["path"] == "/search"
        assert client.get("/api/alerts/none/events").status_code == 404
        client.post(f"/api/alerts/{sqli['id']}/dismiss")
        assert len(client.get(f"/api/repos/{repo}/site/timeline").json()[1]["alerts"]) == 2
        history.remove_site(repo)
        assert client.get(f"/api/repos/{repo}/site/timeline").status_code == 404
