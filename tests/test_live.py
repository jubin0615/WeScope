"""사이트 점검 (RULES.md §9). 이 PC에 띄운 http.server만 상대한다 — 밖의 호스트에는 요청하지 않는다."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from conftest import fake_secret
from wescope.collector.snapshot import Target
from wescope.live import run_checks
from wescope.live.checks import CHECK_ORIGIN
from wescope.live.http import LiveError, SiteHTTP
from wescope.scan import check_site
from wescope.server.app import create_app
from wescope.store import history, results

KEY = fake_secret("openai", "live")
HOME = b"<html><head><title>Shop</title><script src=\"/app.js\"></script></head><body>hi</body></html>"
SAFE_HEADERS = {"Content-Type": "text/html", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}


class Site:
    """경로 → (상태, 헤더, 본문). 없는 경로는 fallback. 받은 요청을 requests에 남긴다."""

    def __init__(self, pages, fallback=(404, {"Content-Type": "text/html"}, b"<title>Not Found</title>nope"), cors=False):
        self.pages, self.fallback, self.cors, self.requests = pages, fallback, cors, []
        site = self

        class Handler(BaseHTTPRequestHandler):
            server_version, sys_version = "test", ""     # 기본값은 Python 버전을 Server 헤더에 싣는다

            def do_GET(self):
                site.requests.append((self.command, self.path, dict(self.headers)))
                status, headers, body = site.pages.get(self.path.split("?")[0], site.fallback)
                self.send_response(status)
                for name, value in headers.items():
                    for one in value if isinstance(value, list) else [value]:
                        self.send_header(name, one)
                if site.cors and self.headers.get("Origin"):
                    self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_HEAD = do_GET

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def make_site():
    sites = []

    def make(*args, **kwargs):
        sites.append(Site(*args, **kwargs))
        return sites[-1]
    yield make
    for site in sites:
        site.close()


def fast(url, **kwargs):
    return SiteHTTP(url, rate=1000, **kwargs)


def vulnerable_pages():
    html = {"Content-Type": "text/html"}
    return {
        "/": (200, {**html, "Server": "nginx/1.18.0", "X-Powered-By": "Express",
                    "Set-Cookie": ["sid=abc; Path=/", "theme=dark; Path=/; HttpOnly; SameSite=Lax"]}, HOME),
        "/.env": (200, {"Content-Type": "text/plain"}, b"DB_PASSWORD=hunter2\nSECRET_KEY=abc\n"),
        "/.git/HEAD": (200, {"Content-Type": "text/plain"}, b"ref: refs/heads/main\n"),
        "/uploads/": (200, html, b"<html><title>Index of /uploads/</title><a href='a.txt'>a.txt</a></html>"),
        "/openapi.json": (200, {"Content-Type": "application/json"}, b'{"openapi": "3.0.0", "paths": {}}'),
        "/admin": (200, html, b"<title>Admin</title><table>users</table>"),
        "/app.js": (200, {"Content-Type": "application/javascript"},
                    f'const k="{KEY}";\n//# sourceMappingURL=app.js.map\n'.encode()),
        "/app.js.map": (200, {"Content-Type": "application/json"}, b'{"version": 3, "mappings": "AAAA"}'),
    }


def test_vulnerable_site_hits_every_rule(make_site):
    site = make_site(vulnerable_pages(), cors=True,
                     fallback=(500, {"Content-Type": "text/html"}, b"<h1>Werkzeug Debugger</h1>Traceback (most recent call last):"))
    hits, statuses, secrets = run_checks(fast(site.url))
    assert {s.status for s in statuses} == {"ok"}
    assert {h.rule_id for h in hits} == {rule for rule, _ in __import__("wescope.live.checks", fromlist=["CHECKS"]).CHECKS}
    by = {(h.rule_id, h.extra["kind"]): h for h in hits}
    assert by[("live-exposed-file", "/.env")].severity == "CRITICAL"
    assert "hunter2" not in by[("live-exposed-file", "/.env")].evidence      # 값은 저장하지 않는다
    assert by[("live-exposed-file", "/.env")].extra["verdict"] == "confirmed"
    assert by[("live-admin-path", "")].extra["verdict"] == "needs_review"
    assert {k for r, k in by if r == "live-cookie-flags"} == {"sid"}           # theme은 HttpOnly·SameSite가 있다 (http라 Secure 제외)
    assert {k for r, k in by if r == "live-version-exposed"} == {"server"}     # X-Powered-By에는 버전이 없다
    cors = [r for r in site.requests if r[2].get("Origin")]
    assert [r[2]["Origin"] for r in cors] == [CHECK_ORIGIN]
    assert {r[0] for r in site.requests} <= {"GET", "HEAD"}


def test_saved_result_has_no_raw_secret_and_compares_with_previous(make_site, tmp_path):
    (tmp_path / "app").mkdir()
    repo = history.add_repo(Target("folder", str(tmp_path / "app")))["id"]
    pages = vulnerable_pages()
    site = make_site(pages, fallback=(500, {"Content-Type": "text/html"}, b"Traceback (most recent call last):"))
    history.save_site(repo, site.url, None, [], None)
    first = check_site(repo, http=fast(site.url))
    text = first.to_json()
    assert KEY not in text and KEY[:4] + "••••" in text
    assert "hunter2" not in text
    assert first.kind == "live" and first.site_id == history.get_site(repo)["id"]
    assert results.latest(repo) is None                                         # 코드 검사 결과로 섞이지 않는다
    assert first.source["requests"] and all(set(r) == {"method", "path", "status", "at"} for r in first.source["requests"])
    finding = next(f for f in first.findings if f.rule_id == "live-exposed-file" and f.location.file == "/.env")
    assert finding.source == "live" and finding.location.line == 0 and finding.scope.route == "GET /.env"
    assert finding.extra["observed"]["status"] == 200

    del pages["/.env"]                                                          # 고쳤다
    second = check_site(repo, http=fast(site.url))
    assert second.baseline_scan == first.scan_id
    changes = {(f.rule_id, f.location.file): f.change for f in second.findings}
    assert changes[("live-exposed-file", "/.env")] == "fixed"
    assert changes[("live-exposed-file", "/.git/HEAD")] == "existing"
    assert changes[("live-debug-page", "/(없는 경로)")] == "existing"      # 무작위 기준선 경로가 지문을 바꾸지 않는다


def test_scripts_resolve_against_redirected_home(make_site):
    """Codex 리뷰: / → /app/ 리다이렉트 뒤의 상대 경로 스크립트는 /app/ 기준으로 찾는다."""
    js = {"Content-Type": "application/javascript"}
    site = make_site({"/": (302, {"Location": "/app/"}, b""),
                      "/app/": (200, SAFE_HEADERS, b'<title>App</title><script src="bundle.js"></script>'),
                      "/app/bundle.js": (200, js, f'const k="{KEY}";\n//# sourceMappingURL=bundle.js.map\n'.encode()),
                      "/app/bundle.js.map": (200, {"Content-Type": "application/json"}, b'{"mappings": "AAAA"}')})
    hits, _, _ = run_checks(fast(site.url))
    assert {h.file for h in hits if h.rule_id in ("live-bundle-secret", "live-source-map")} == {"/app/bundle.js",
                                                                                                "/app/bundle.js.map"}


def test_script_fetch_failure_fails_both_dependent_checks(make_site):
    """Codex 리뷰: 스크립트를 모으다 실패하면 번들 비밀값 점검도 '정상'이 아니라 실패다."""
    pages = vulnerable_pages()
    site = make_site(pages)
    http = fast(site.url)
    real = http.get

    def flaky(path, **kwargs):
        if str(path).endswith("/app.js"):
            raise LiveError("테스트: 연결 끊김")
        return real(path, **kwargs)
    http.get = flaky
    hits, statuses, _ = run_checks(http)
    status = {s.id: s.status for s in statuses}
    assert status["live-source-map"] == status["live-bundle-secret"] == "failed"
    assert not any(h.rule_id == "live-bundle-secret" for h in hits)


def test_soft_404_site_has_no_path_findings(make_site):
    """모든 경로에 첫 화면을 200으로 주는 SPA: /.env·/admin·/docs가 200이어도 발견이 아니다."""
    page = (200, SAFE_HEADERS, b"<html><title>App</title><div id=root></div></html>")
    site = make_site({}, fallback=page)
    hits, statuses, _ = run_checks(fast(site.url))
    assert {s.status for s in statuses} == {"ok"}
    assert {h.rule_id for h in hits} == {"live-https-redirect"}                 # 주소가 http://라서


def test_spa_with_varying_size_still_matches_baseline(make_site):
    """기준선과 크기가 조금 다른 같은 화면(경로를 본문에 넣는 SPA)도 발견이 아니다."""
    site = make_site({})
    site.fallback = None

    def page_for(path):
        return (200, SAFE_HEADERS, b"<html><title>App</title><p>" + path.encode() + b"</p></html>")
    site.pages = type("Pages", (dict,), {"get": lambda self, path, default=None: page_for(path)})()
    hits, _, _ = run_checks(fast(site.url))
    assert {h.rule_id for h in hits} == {"live-https-redirect"}


def test_redirect_off_site_is_not_followed(make_site):
    other = make_site({"/": (200, SAFE_HEADERS, b"other")})
    site = make_site({"/": (302, {"Location": other.url}, b""),
                      "/go": (302, {"Location": "file:///etc/passwd"}, b""),
                      "/up": (301, {"Location": "https://wescope-check.invalid/"}, b"")})
    http = fast(site.url)
    for path, target in (("/go", "file:///etc/passwd"), ("/up", "https://wescope-check.invalid/")):
        response = http.get(path)
        assert response.status in (301, 302) and response.redirected_out == target
    with pytest.raises(LiveError, match="사이트 밖"):
        run_checks(fast(site.url))
    assert other.requests == []                                                 # 다른 포트에는 한 건도 가지 않았다


def test_requests_outside_registered_origin_are_refused(make_site):
    site = make_site({})
    http = fast(site.url)
    port = int(site.url.rsplit(":", 1)[1].strip("/"))
    for url in (f"http://127.0.0.1:{port + 1}/", f"https://127.0.0.1:{port}/", "http://localhost/", "file:///etc/passwd",
                "ftp://127.0.0.1/"):
        with pytest.raises(LiveError):
            http.get(url)
    with pytest.raises(LiveError):
        http.get("/", method="POST")
    assert http.log == [] and site.requests == []
    assert SiteHTTP("https://shop.example.com").in_scope("http://shop.example.com/")       # HTTPS 리다이렉트 확인용
    assert not SiteHTTP("https://shop.example.com:8443").in_scope("http://shop.example.com/")


def test_rate_and_request_limits(make_site):
    site = make_site({"/": (200, SAFE_HEADERS, b"ok")})
    now, slept = [0.0], []
    http = SiteHTTP(site.url, limit=3, clock=lambda: now[0], sleep=lambda s: (slept.append(s), now.__setitem__(0, now[0] + s)))
    for _ in range(3):
        http.get("/")
    assert slept == [0.5, 0.5]                                                 # 초당 2건
    with pytest.raises(LiveError, match="한도"):
        http.get("/")
    assert len(site.requests) == 3


def test_public_host_resolving_to_private_address_is_refused():
    """DNS 리바인딩: 등록한 공인 도메인이 내부 주소를 가리키면 요청하지 않는다 (실제 연결 없음)."""
    http = SiteHTTP("https://shop.example.com", resolve=lambda host, port: [(2, 1, 6, "", ("10.0.0.5", 0))])
    with pytest.raises(LiveError, match="내부망"):
        http.get("/")


def test_check_api_queues_live_job(tmp_path):
    ticket, base = "t" * 43, "http://127.0.0.1:8765"
    (tmp_path / "app").mkdir()
    repo = history.add_repo(Target("folder", str(tmp_path / "app")))["id"]
    with TestClient(create_app(ticket, 8765), base_url=base) as client:
        client.get(f"/?ticket={ticket}", follow_redirects=False)
        assert client.post(f"/api/repos/{repo}/site/check").status_code == 404
        history.save_site(repo, "https://shop.example.com", None, [], None)
        jobs = client.app.state.jobs
        jobs._check = lambda repo_id, **kw: (_ for _ in ()).throw(LiveError("테스트: 연결 안 함"))
        response = client.post(f"/api/repos/{repo}/site/check")
        assert response.status_code == 202
        job = jobs.get(response.json()["scan_id"])
        assert job.kind == "live"
        assert client.get("/api/repos").json()[0]["site"] == "https://shop.example.com"


def test_live_result_refuses_fix_and_report(make_site, tmp_path):
    ticket, base = "t" * 43, "http://127.0.0.1:8765"
    (tmp_path / "app").mkdir()
    repo = history.add_repo(Target("folder", str(tmp_path / "app")))["id"]
    site = make_site(vulnerable_pages())
    history.save_site(repo, site.url, None, [], None)
    result = check_site(repo, http=fast(site.url))
    with TestClient(create_app(ticket, 8765), base_url=base) as client:
        client.get(f"/?ticket={ticket}", follow_redirects=False)
        assert json.loads(client.get(f"/api/scans/{result.scan_id}").text)["kind"] == "live"
        assert client.post(f"/api/scans/{result.scan_id}/groups/live-exposed-file/fix").status_code == 400
        assert client.get(f"/api/scans/{result.scan_id}/export").status_code == 400
        assert client.get(f"/api/scans/{result.scan_id}/export?format=json").status_code == 200
        assert client.get("/api/repos").json()[0]["last_check"]["id"] == result.scan_id
        assert client.get("/api/repos").json()[0]["last_scan"] is None
