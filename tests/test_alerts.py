"""로그 탐지 규칙·묶기·판정·저장 (RULES.md §10). 표본은 tests/fixtures/logs/의 attack*.log(전부 재현)와 normal.log(0건)."""
import json
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from wescope import scan
from wescope.collector.snapshot import Target
from wescope.engine.aggregate import new_scan_id
from wescope.live.http import USER_AGENT
from wescope.logs import parse, sigma
from wescope.logs.detect import MAX_PATHS, Past, bursts, detect, samples
from wescope.logs.source import LocalSource
from wescope.models.scan_result import ScanResult
from wescope.server.app import create_app
from wescope.store import history, results
from wescope.taxonomy import catalog

FIXTURES = Path(__file__).parent / "fixtures" / "logs"
KST = timezone(timedelta(hours=9))
IP = "198.51.100.23"


def ev(target="/", status=200, size=100, ip=IP, at=0, kind="access", method="GET", ua="ua", **extra):
    path, _, query = target.partition("?")
    ts = (datetime(2026, 12, 15, 3, tzinfo=timezone.utc) + timedelta(seconds=at)).isoformat(timespec="seconds")
    return asdict(parse.LogEvent("s1", kind, ts, ip=ip, method=method, path=path, query=query or None, status=status,
                                 bytes=size, ua=ua, extra=extra))


def load(*names):
    events = []
    for name, kind in names:
        for line in (FIXTURES / name).read_text("utf-8").splitlines():
            args = (KST, datetime(2026, 12, 16, tzinfo=timezone.utc)) if kind == "auth" else (KST,) if kind == "error" else ()
            events.append(asdict(parse.PARSERS[kind](line, "s1", *args)))
    return sorted(events, key=lambda e: e["ts"])


def rule_ids(events, past=None):
    return {a["rule_id"] for a in detect("s1", events, past or Past())}


# ---------- Sigma 해석기 ----------

def rule(detection, condition="selection", source="category: webserver"):
    return sigma.parse(f"title: t\nid: r\nlogsource: {{{source}}}\ndetection:\n{detection}\n  condition: {condition}\n")


def test_sigma_modifiers_and_conditions():
    r = rule("  selection: {cs-uri-stem|startswith: /API, sc-status: [200, 201]}\n  filter: {cs-uri-query|contains: debug}",
             "selection and not filter")
    assert r.matches(ev("/api/x", 201)) and not r.matches(ev("/api/x", 404)) and not r.matches(ev("/api/x?DEBUG=1"))
    both = rule("  selection: {'cs-uri-query|contains|all': [a, b]}")
    assert both.matches(ev("/?x=ab")) and not both.matches(ev("/?x=a"))
    detection = "  selection_a: {cs-method: GET}\n  selection_b: {cs-uri-stem|endswith: .php}"
    assert rule(detection, "1 of selection_*").matches(ev("/a")) and not rule(detection, "all of selection_*").matches(ev("/a"))
    assert rule("  selection: {cs-uri-query|contains: <script}").matches(ev("/?q=%253Cscript"))          # 이중 인코딩
    assert not rule("  selection: {cs-uri-query|contains: <script}").matches(ev("/?q=%25253Cscript"))    # 그 이상은 안 푼다


@pytest.mark.parametrize("detection, condition, source", [
    ("  selection: {cs-host: a}", "selection", "category: webserver"),
    ("  selection: {cs-uri-stem|base64: a}", "selection", "category: webserver"),
    ("  selection: {cs-uri-stem: /a*}", "selection", "category: webserver"),
    ("  selection: [a, b]", "selection", "category: webserver"),
    ("  selection: {cs-uri-stem: null}", "selection", "category: webserver"),
    ("  selection: {cs-uri-stem: /a}", "selection or other", "category: webserver"),
    ("  selection: {cs-uri-stem: /a}", "1 of them", "category: webserver"),
    ("  selection: {cs-uri-stem|re: '('}", "selection", "category: webserver"),
    ("  selection: {cs-uri-stem: /a}", "selection", "product: windows"),
])
def test_unsupported_sigma_fails_at_load(detection, condition, source):
    with pytest.raises(sigma.SigmaError):
        rule(detection, condition, source)


@pytest.mark.parametrize("change", ["type: value_count", "group-by: [cs-method]", "timespan: 2h", "condition: {lt: 3}"])
def test_unsupported_correlation_fails_at_load(change):
    text = (FIXTURES.parents[2] / "src/wescope/rules/logs/log-scanner-probe.yml").read_text("utf-8")
    key = change.split(":")[0]
    old = {"type": "type: event_count", "group-by": "group-by: [c-ip]", "timespan": "timespan: 5m",
           "condition": "condition: {gte: 5}"}[key]
    assert old in text
    with pytest.raises(sigma.SigmaError):
        sigma.parse(text.replace(old, change))


def test_count_window_boundary():
    at = lambda *seconds: [ev(at=s) for s in seconds]
    assert bursts(at(0, 100, 299), 3, 300) and not bursts(at(0, 100, 300), 3, 300)
    assert len(bursts(at(0, 1, 2, 1000, 2000, 2001, 2002), 3, 300)) == 6            # 구간 밖의 줄은 세지 않는다


# ---------- 규칙 ----------

@pytest.mark.parametrize("rule_id, bad, good", [
    ("log-sqli-attempt", ["/a?id=1'+or+'a'='a", "/a?id=1)+AND+1=1", "/a?id=1+AND+12+=+12", "/a?id=1+AND+1=2", "/a?id=1;SELECT+pg_sleep(5)", "/a?id=-1+UNION+ALL+SELECT+NULL,NULL",
                          "/item/1'--", "/a?author='+OR+1=1--"],
     ["/a?q=you+and+me", "/a?q=O'Neil", "/a?q=select+a+union", "/a?q=sleep+mask", "/a?q=order+by+price"]),
    ("log-xss-attempt", ["/a?q=<svg/onload=alert(1)>", "/a?q=\"+onmouseover=alert(1)", "/a?u=javascript:alert(1)"],
     ["/a?onload=init", "/a?q=a<b", "/a?q=javascript:+intro", "/a?online=1"]),
    ("log-path-traversal", ["/static/..%2f..%2fapp.py", "/a?f=..\\..\\win.ini", "/a?f=/etc/passwd"],
     ["/a?next=../home", "/a...b", "/docs/etc/password"]),
    ("log-cmd-injection", ["/a?h=x|id", "/a?h=$(whoami)", "/a?h=`id`", "/a?h=x;curl+http://evil", "/a?h=x%0aid"],
     ["/a?x=1&id=3", "/a?q=cats+and+dogs", "/a?tags=perl;python", "/a?q=ls"]),
    ("log-sensitive-file-served", ["/.env", "/app/.env.production", "/.git/HEAD", "/dump.sql.gz"],
     ["/.env.example", "/environment", "/.well-known/acme", "/docs/sql"]),
])
def test_rule_matches_and_misses(rule_id, bad, good):
    for target in bad:
        assert rule_id in rule_ids([ev(target)]), target
    for target in good:
        assert rule_id not in rule_ids([ev(target)]), target


def test_every_log_rule_is_described_and_implemented():
    sigma_ids = {r.id for r in sigma.rules()}
    assert len(sigma_ids) == 10
    coded = {"log-error-spike", "log-ssh-new-login", "log-app-error-after-attack"}
    assert sigma_ids | coded == {i for i in catalog.rules_of("logs") if i.startswith("log-")}


def test_normal_log_raises_nothing():
    assert detect("s1", load(("normal.log", "access")), Past()) == []


def attack_events():
    return load(("attack.log", "access"), ("attack-error.log", "error"), ("attack-auth.log", "auth"), ("attack-modsec.log", "modsec"))


def test_attack_logs_raise_every_expected_alert():
    past = Past(sizes=lambda path: {"/": [1500] * 6, "/search": [900] * 6, "/download": [400] * 6}.get(path, []),
                first_logins={"203.0.113.60": "2026-12-14T23:00:00+00:00", "198.51.100.99": "2026-12-15T03:55:00+00:00"},
                learned_until="2026-12-15T00:00:00+00:00")
    got = {(a["rule_id"], a["ip"], a["path"]): (a["severity"], a["verdict"], a["count"]) for a in detect("s1", attack_events(), past)}
    assert got == {
        ("log-sensitive-file-served", IP, "/.env"): ("CRITICAL", "suspected_success", 1),
        ("log-scanner-probe", IP, None): ("LOW", "attempt", 6),
        ("log-scanner-ua", IP, "/products"): ("LOW", "attempt", 1),
        ("log-sqli-attempt", IP, "/search"): ("HIGH", "suspected_success", 3),
        ("log-xss-attempt", IP, "/hello"): ("MEDIUM", "attempt", 2),
        ("log-path-traversal", IP, "/download"): ("HIGH", "suspected_success", 1),
        ("log-cmd-injection", IP, "/ping"): ("MEDIUM", "attempt", 1),
        ("log-app-error-after-attack", IP, "/search"): ("HIGH", "suspected_success", 1),
        ("log-brute-force-login", "198.51.100.77", "/login"): ("MEDIUM", "attempt", 12),
        ("log-ai-route-spike", "198.51.100.88", "/api/chat"): ("HIGH", "attempt", 32),
        ("log-error-spike", None, "/api/report"): ("MEDIUM", "attempt", 24),
        ("log-ssh-brute-force", "198.51.100.99", None): ("MEDIUM", "attempt", 11),     # rsyslog가 합친 8건 포함
        ("log-ssh-new-login", "198.51.100.99", None): ("HIGH", "suspected_success", 1),
        ("modsec-sqli", IP, "/login"): ("MEDIUM", "attempt", 1),
        ("modsec-xss", IP, "/comment"): ("MEDIUM", "attempt", 1),
        ("modsec-other", IP, "/"): ("LOW", "attempt", 1),
    }


# ---------- 판정·묶기 ----------

def one(events, rule_id, past=None):
    return next(a for a in detect("s1", events, past or Past()) if a["rule_id"] == rule_id)


def test_verdict_uses_the_usual_response_size():
    attack = "/search?q='+OR+1=1--"
    past = Past(sizes=lambda path: [1000] * 5 if path == "/search" else [])
    big = one([ev(attack, 200, 40_000)], "log-sqli-attempt", past)
    assert big["verdict"] == "suspected_success" and big["severity"] == "HIGH" and "40배" in big["verdict_reason_ko"]
    assert one([ev(attack, 200, 1100)], "log-sqli-attempt", past)["verdict"] == "attempt"
    assert one([ev(attack, 200, 40_000)], "log-sqli-attempt")["verdict"] == "attempt"       # 평소를 모르면 크다고 하지 않는다
    assert one([ev(attack, 403)], "log-sqli-attempt")["verdict"] == "attempt"
    assert one([ev("/a?q=<script>", 500)], "log-xss-attempt")["verdict"] == "attempt"       # XSS는 5xx가 성공 정황이 아니다


def test_spa_fallback_is_not_a_leaked_file():
    past = Past(sizes=lambda path: [1500] if path == "/" else [])
    alert = one([ev("/.env", 200, 1500)], "log-sensitive-file-served", past)
    assert (alert["severity"], alert["verdict"]) == ("LOW", "attempt")
    assert one([ev("/.env", 200, 231)], "log-sensitive-file-served", past)["severity"] == "CRITICAL"


def test_samples_prefer_different_responses():
    attack = "/s?q='+OR+{}=1--"
    events = [ev(attack.format(i), 404, 100, at=i) for i in range(5)]
    events += [ev(attack.format(5), 200, 100, at=5), ev(attack.format(6), 500, 90, at=6), ev(attack.format(7), 404, 9000, at=7)]
    lines = [s["line"] for s in samples(events)]
    assert len(lines) == 3 and "→ 200" in lines[0] and "→ 500" in lines[1] and "9,000" in lines[2]
    assert len(samples([events[0]] * 3)) == 1


def test_groups_by_hour_and_caps_paths():
    attack = "?q='+OR+1=1--"
    assert [a["count"] for a in detect("s1", [ev("/a" + attack, at=s) for s in (0, 3599, 3600)], Past())] == [2, 1]
    many = detect("s1", [ev(f"/p{i}{attack}", at=i) for i in range(MAX_PATHS + 30)], Past())
    assert len(many) == MAX_PATHS + 1 and [a["count"] for a in many if a["path"] is None] == [30]


def test_error_spike_compares_with_the_previous_day():
    events = [ev("/a", 500, at=i) for i in range(30)]
    assert "log-error-spike" in rule_ids(events)
    busy = {f"2026-12-14T{h:02d}": 30 for h in range(3, 24)} | {f"2026-12-15T{h:02d}": 30 for h in range(3)}
    assert "log-error-spike" not in rule_ids(events, Past(errors_by_hour=busy))


def test_first_pull_learns_logins_without_alerting():
    event = {**ev(kind="auth", status=None, size=None), "extra": {"result": "accepted", "user": "deploy", "method": "publickey"}}
    first = {IP: event["ts"]}
    assert rule_ids([event], Past(first_logins=first)) == set()
    assert rule_ids([event], Past(first_logins=first, learned_until=event["ts"])) == set()
    assert rule_ids([event], Past(first_logins=first, learned_until="2026-12-15T00:00:00+00:00")) == {"log-ssh-new-login"}


def test_masking_keeps_attacks_in_ordinary_fields():
    assert parse.mask_query("author=' OR 1=1--&postcode=1") == "author=' OR 1=1--&postcode=1"
    for key in ("author", "postcode", "encode", "zipcode", "design", "signal", "passenger", "inside", "category"):
        assert parse.mask_query(f"{key}=hunter2") == f"{key}=hunter2", key
    for key in ("password", "userPassword", "access_token", "apiKey", "X-Auth", "code", "session_id", "jwt",
                "PHPSESSID", "phpsessid", "JSESSIONID", "connect.sid", "sessid", "userpass", "passphrase", "dbpwd",
                "authkey", "authcode", "oauth_verifier", "resetcode", "X-Amz-Signature"):
        assert parse.mask_query(f"{key}=hunter2") == f"{key}=***", key
    line = '1.2.3.4 - - [15/Dec/2026:11:40:01 +0900] "GET / HTTP/1.1" 200 1 "https://a.com/cb?code=hunter2&a=1" "ua"'
    assert parse.access(line, "s1").referer == "https://a.com/cb?code=***&a=1"


# ---------- 저장·가져오기·API ----------

class Vm(LocalSource):
    def client_ip(self):
        return "192.168.152.1"


@pytest.fixture
def server(tmp_path, monkeypatch):
    """지금 시각 기준 로그를 쓰는 가짜 서버 (14일 보관에 걸리지 않게)."""
    (tmp_path / "app").mkdir()
    repo = history.add_repo(Target("folder", str(tmp_path / "app")))["id"]
    root = tmp_path / "server"
    root.mkdir()
    history.save_site(repo, "http://192.168.152.128/", {"host": "h", "port": 22, "user": "jubin", "key_path": None},
                      [{"kind": "access", "path": "/access.log"}, {"kind": "auth", "path": "/auth.log"}], None)
    monkeypatch.setattr(scan, "page_hash", lambda http: "h")
    start = datetime.now(timezone.utc).replace(minute=10, second=0, microsecond=0) - timedelta(hours=3)

    class Server:
        site_id = history.get_site(repo)["id"]

        def __init__(self):
            self.repo = repo
            (root / "access.log").touch()
            (root / "auth.log").touch()

        def access(self, target, status=200, size=100, ip=IP, at=0, ua="ua", method="GET"):
            when = (start + timedelta(seconds=at)).strftime("%d/%b/%Y:%H:%M:%S +0000")
            with open(root / "access.log", "a", encoding="utf-8", newline="") as f:
                f.write(f'{ip} - - [{when}] "{method} {target} HTTP/1.1" {status} {size} "-" "{ua}"\n')

        def login(self, ip, user="jubin", at=0):
            with open(root / "auth.log", "a", encoding="utf-8", newline="") as f:
                f.write(f"{(start + timedelta(seconds=at)).isoformat()} lab sshd[1]: Accepted publickey for {user} from {ip} port 1 ssh2\n")

        def checked(self, paths, at=0):
            """사이트 점검을 한 번 한 것처럼 그 요청 기록을 저장한다 (PC 시계로 at초에 보냄)."""
            when = (start + timedelta(seconds=at)).isoformat(timespec="seconds")
            sent = [{"method": "GET", "path": p, "status": 404, "at": when} for p in paths]
            result = ScanResult(new_scan_id(), when, "schedule", {"kind": "site", "requests": sent}, None, None, {},
                                [], [], [], [], {"risk_score": 0}, repo=repo, kind="live", site_id=self.site_id)
            history.record_scan(result)
            return results.save(result)

        def pull(self):
            return scan.pull_logs(repo, source=Vm(str(root))).summary["alerts"]

        def alerts(self):
            return {(a["rule_id"], a["ip"], a["path"]): a for a in history.list_alerts(self.site_id)}
    return Server()


def test_split_pulls_give_the_same_alerts(server):
    """로그인 시도 12건이 시간 경계와 두 번의 가져오기에 걸쳐 있어도 결과가 같다."""
    for i in range(6):
        server.access("/login", 401, at=2940 + i * 5, method="POST")          # 정각 60초 전부터
    assert server.pull() == 0
    for i in range(6):
        server.access("/login", 401, at=3000 + i * 5, method="POST")          # 정각부터
    assert server.pull() == 2                                                 # 앞 시간대의 6건도 이제 조건을 채운다
    assert server.pull() == 0                                                 # 다시 가져와도 늘지 않는다
    assert sorted(a["count"] for a in history.list_alerts(server.site_id)) == [6, 6]


def test_own_traffic_is_not_an_alert_but_a_spoofed_name_is(server):
    server.login("203.0.113.60")
    server.pull()                                                             # 처음: 있던 로그인 IP를 배운다
    server.login("192.168.152.1", at=10)
    for i, path in enumerate(["/.env", "/.git/HEAD", "/.git/config", "/wp-admin", "/backup.sql", "/phpinfo.php"]):
        server.access(path, 404, ip="192.168.152.1", ua=USER_AGENT, at=20 + i)
        server.access(path, 404, ip=IP, ua=USER_AGENT, at=20 + i)             # 이름만 흉내 낸 공격자
    server.login("198.51.100.99", at=60)
    server.pull()
    assert set(server.alerts()) == {("log-scanner-probe", IP, None), ("log-ssh-new-login", "198.51.100.99", None)}


def test_own_check_from_another_ip_is_not_an_alert(server):
    """SSH는 배스천·VPN·IPv4로, 점검 요청은 다른 IP로 나가도 점검이 보낸 경로·시각과 맞으면 자기 요청이다."""
    paths = ["/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/backup.zip", "/backup.sql", "/db.sql"]
    server.checked([*paths, "/app.js?v=1"], at=0)
    server.checked(["/.env"], at=0).write_text("깨진 결과", encoding="utf-8")       # 못 읽는 결과는 건너뛴다
    server.access("/app.js?v=1", ip="2001:db8::7", ua=USER_AGENT, at=30)
    for i, path in enumerate(paths):
        server.access(path, 404, ip="2001:db8::7", ua=USER_AGENT, at=30 + i)       # 시계 차이 30초
        server.access(path, 404, ip=IP, ua=USER_AGENT, at=600 + i)                 # 10분 뒤 같은 이름·경로로 흉내 낸 공격자
    server.access("/app.js?v=1'+OR+1=1--", ip=IP, ua=USER_AGENT, at=40)           # 점검한 경로에 공격 쿼리를 붙임
    server.pull()
    assert set(server.alerts()) == {("log-scanner-probe", IP, None), ("log-sqli-attempt", IP, "/app.js")}


def test_spoofed_copies_of_a_check_are_not_all_hidden(server):
    """점검 요청 하나는 로그 한 줄만 가린다. 기록 한 줄의 모양이 깨진 결과도 로그 가져오기를 멈추지 않는다."""
    paths = ["/.env", "/.git/HEAD", "/.git/config", "/.DS_Store", "/backup.zip", "/backup.sql", "/db.sql"]
    saved = server.checked([*paths, "/x"], at=0)
    data = json.loads(saved.read_text(encoding="utf-8"))
    del data["source"]["requests"][-1]["at"]
    saved.write_text(json.dumps(data), encoding="utf-8")
    for i, path in enumerate(paths):
        server.access(path, 404, ip="2001:db8::7", ua=USER_AGENT, at=30 + i)
        server.access(path, 404, ip=IP, ua=USER_AGENT, at=31 + i)                  # 점검 직후 같은 요청을 흉내 냄
    server.pull()
    assert set(server.alerts()) == {("log-scanner-probe", IP, None)}


def test_dismissed_alert_reopens_only_when_it_gets_worse(server):
    key = ("log-sqli-attempt", IP, "/s")
    server.access("/s?q='+OR+1=1--", 404)
    server.pull()
    assert history.set_alert_status(server.alerts()[key]["id"], "dismissed")
    server.access("/s?q='+OR+2=2--", 404, at=5)
    server.pull()
    assert (server.alerts()[key]["status"], server.alerts()[key]["count"]) == ("dismissed", 2)
    server.access("/s?q='+OR+3=3--", 500, at=9)
    server.pull()
    assert (server.alerts()[key]["status"], server.alerts()[key]["verdict"]) == ("open", "suspected_success")


def test_new_events_are_detected_after_old_rows_are_pruned(server):
    """이벤트가 모두 지워져 id가 1부터 다시 쓰여도 새 줄을 건너뛰지 않는다."""
    for i in range(5):
        server.access("/", at=i)
    server.pull()
    with history._db() as db:
        db.execute("DELETE FROM log_events")
    server.access("/s?q='+OR+1=1--", at=30)
    assert server.pull() == 1


def test_usual_size_comes_from_the_same_visitor_too_but_not_from_attacks(server):
    """방문자가 한 명뿐인 사이트: 첫 화면과 같은 응답이면 파일을 읽은 것이 아니다. 공격 응답은 평소로 치지 않는다."""
    attack = "/?file=../../../../etc/passwd"
    server.access("/", size=149)
    server.access(attack, size=149, at=5)
    server.pull()
    key = ("log-path-traversal", IP, "/")
    assert server.alerts()[key]["verdict"] == "attempt"
    server.access(attack, size=2011, at=9)
    server.pull()
    assert (server.alerts()[key]["verdict"], server.alerts()[key]["severity"]) == ("suspected_success", "HIGH")


def test_disabled_rule_and_retention(server):
    repo = server.repo
    with history._db() as db:
        db.execute("UPDATE repos SET disabled_rules = ? WHERE id = ?", ('["log-sqli-attempt"]', repo))
    server.access("/s?q='+OR+1=1--", 404)
    server.access("/s?q=<script>", 404, at=1)
    server.pull()
    assert {k[0] for k in server.alerts()} == {"log-xss-attempt"}
    later = (datetime.now(timezone.utc) + timedelta(days=15)).isoformat()
    history.finish_pull(server.site_id, {}, [], now=later)
    assert server.alerts() == {}


def test_alert_api(server):
    server.access("/s?q='+OR+1=1--&token=hunter2", 404)
    server.pull()
    ticket = "t" * 43
    with TestClient(create_app(ticket, 8765), base_url="http://127.0.0.1:8765") as client:
        client.get(f"/?ticket={ticket}", follow_redirects=False)
        url = f"/api/repos/{server.repo}/site/alerts"
        [alert] = client.get(url).json()
        assert alert["rule"]["title_ko"] and alert["status"] == "open" and alert["observed"]["statuses"] == {"404": 1}
        assert "hunter2" not in str(alert)
        assert client.post(f"/api/alerts/{alert['id']}/dismiss").status_code == 204
        assert client.get(url).json()[0]["status"] == "dismissed"
        assert client.delete(f"/api/alerts/{alert['id']}/dismiss").status_code == 204
        assert client.get(url).json()[0]["status"] == "open"
        assert client.post("/api/alerts/none/dismiss").status_code == 404
        assert "learned_until" not in client.get(f"/api/repos/{server.repo}/site").json()
