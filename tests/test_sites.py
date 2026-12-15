"""사이트 등록 API (ARCHITECTURE §4-2·§7-1). 저장한 값은 나중에 ssh 인자·원격 명령에 들어가므로 검증이 핵심이다."""
import pytest
from fastapi.testclient import TestClient

from wescope.collector.snapshot import Target
from wescope.server.app import create_app
from wescope.store import history

TICKET = "t" * 43
BASE = "http://127.0.0.1:8765"


@pytest.fixture
def client():
    with TestClient(create_app(TICKET, 8765), base_url=BASE) as c:
        assert c.get(f"/?ticket={TICKET}", follow_redirects=False).status_code == 303
        yield c


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app").mkdir()
    return history.add_repo(Target("folder", str(tmp_path / "app")))["id"]


@pytest.fixture
def key(tmp_path):
    path = tmp_path / "id_ed25519"
    path.write_text("not read", encoding="utf-8")
    return str(path)


def site(key, **change):
    return {"url": "https://shop.example.com", "ssh": {"host": "203.0.113.5", "user": "wescope", "key_path": key},
            "logs": [{"kind": "access", "path": "/var/log/nginx/access.log"}, {"kind": "auth", "path": "/var/log/auth.log"}],
            "deploy": {"source": "file", "path": "/srv/shop/REVISION"}, **change}


def test_save_update_and_remove_site(client, repo, key):
    assert client.get(f"/api/repos/{repo}/site").json() is None
    first = client.post(f"/api/repos/{repo}/site", json=site(key)).json()
    assert first["ssh"] == {"host": "203.0.113.5", "port": 22, "user": "wescope", "key_path": key}
    assert first["logs"][0] == {"kind": "access", "path": "/var/log/nginx/access.log"}
    assert first["deploy"] == {"source": "file", "path": "/srv/shop/REVISION"}

    # 다시 저장하면 같은 사이트를 바꾼다 (프로젝트마다 하나)
    second = client.post(f"/api/repos/{repo}/site", json={"url": " http://127.0.0.1:8080/app "}).json()
    assert (second["id"], second["created_at"]) == (first["id"], first["created_at"])
    assert (second["url"], second["ssh"], second["logs"], second["deploy"]) == ("http://127.0.0.1:8080/app", None, [], None)
    assert client.get(f"/api/repos/{repo}/site").json() == second

    assert client.delete(f"/api/repos/{repo}/site").status_code == 204
    assert client.get(f"/api/repos/{repo}/site").json() is None
    assert client.delete(f"/api/repos/{repo}/site").status_code == 404


def test_unknown_project_is_404(client):
    assert client.get("/api/repos/nope/site").status_code == 404
    assert client.post("/api/repos/nope/site", json={"url": "https://a.example"}).status_code == 404


def test_site_goes_with_its_project(client, repo, key):
    client.post(f"/api/repos/{repo}/site", json=site(key))
    history.remove_repo(repo)
    assert history.get_site(repo) is None


@pytest.mark.parametrize("change", [
    {"url": "ftp://shop.example.com"},
    {"url": "shop.example.com"},
    {"url": "https://admin:pw@shop.example.com"},          # 주소에 비밀번호를 저장하지 않는다
    {"url": "https://shop.example.com:99999"},
    {"url": "https://shop.example.com/#x"},
    {"ssh": {"host": "-oProxyCommand=calc", "user": "u"}},  # ssh 옵션으로 읽히는 값
    {"ssh": {"host": "a.example", "user": "-l root"}},
    {"ssh": {"host": "a.example", "user": "u", "key_path": "id_rsa"}},
    {"ssh": {"host": "a.example", "user": "u", "key_path": "-oProxyCommand=calc"}},
    {"ssh": {"host": "a.example", "user": "u", "key_path": "C:/nope/missing_key"}},
    {"logs": [{"kind": "access", "path": "var/log/access.log"}]},
    {"logs": [{"kind": "access", "path": "/var/log/$(reboot)"}]},     # 원격 명령에 들어가는 셸 특수문자
    {"logs": [{"kind": "access", "path": "/var/log/a b.log"}]},
    {"logs": [{"kind": "access", "path": "/var/log/../../etc/shadow"}]},
    {"logs": [{"kind": "access", "path": "/a.log"}, {"kind": "error", "path": "/a.log"}]},
    {"deploy": {"source": "git", "path": "/srv/app;id"}},
    {"ssh": None},                                          # 로그·배포 커밋은 SSH로만 읽는다
])
def test_rejects_values_that_could_reach_ssh_or_shell(client, repo, key, change):
    response = client.post(f"/api/repos/{repo}/site", json=site(key, **change))
    assert response.status_code == 400, response.text
    assert history.get_site(repo) is None


def test_rejects_unknown_log_kind_and_too_many_logs(client, repo, key):
    assert client.post(f"/api/repos/{repo}/site", json=site(key, logs=[{"kind": "syslog", "path": "/x"}])).status_code == 422
    many = [{"kind": "access", "path": f"/var/log/{i}.log"} for i in range(11)]
    assert client.post(f"/api/repos/{repo}/site", json=site(key, logs=many)).status_code == 422
