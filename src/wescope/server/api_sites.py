"""사이트 등록·수정·해제·점검 시작·SSH 연결 확인·로그 가져오기 (프로젝트마다 0~1개, ARCHITECTURE §4-2).

여기서 받은 값은 나중에 PC의 `ssh` 명령 인자와 서버에서 실행할 원격 명령에 들어간다. 그래서 저장하기 전에
옵션으로 읽힐 값(`-`로 시작)과 셸 특수문자를 막는다. SSH 개인키는 경로만 받고 파일 내용은 읽지 않는다.
"""
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field

from wescope import correlate, scan
from wescope.logs.source import SourceError
from wescope.logs.ssh import HOST, SERVER_PATH, USER, SSHSource
from wescope.server.api_repos import get_or_404
from wescope.store import history
from wescope.taxonomy import catalog

router = APIRouter(prefix="/api")
RULE_TEXT = ("title_ko", "why_ko", "fix_ko", "avoid_ko", "fix_example", "limitations_ko", "cwe", "asvs")
MAX_ALERT_EVENTS = 1000
source_for = SSHSource            # 테스트가 가짜 SSH로 바꾼다 (pytest는 실제 SSH에 접속하지 않는다)


class SshIn(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(22, ge=1, le=65535)
    user: str = Field(max_length=64)
    key_path: str | None = Field(None, max_length=500)


class LogIn(BaseModel):
    kind: Literal["access", "error", "auth", "modsec"]
    path: str = Field(max_length=500)


class DeployIn(BaseModel):
    source: Literal["git", "file"]
    path: str = Field(max_length=500)


class SiteIn(BaseModel):
    url: str = Field(max_length=500)
    ssh: SshIn | None = None
    logs: list[LogIn] = Field(default_factory=list, max_length=10)
    deploy: DeployIn | None = None


class ToldIn(BaseModel):
    ids: list[str] = Field(max_length=10_000)


@router.get("/repos/{repo_id}/site")
def get_site(repo_id: str):
    get_or_404(repo_id)
    return history.get_site(repo_id)


@router.post("/repos/{repo_id}/site")
def save_site(repo_id: str, body: SiteIn):
    get_or_404(repo_id)
    url = _url(body.url)
    ssh = _ssh(body.ssh) if body.ssh else None
    if (body.logs or body.deploy) and not ssh:
        raise HTTPException(400, "로그·배포 커밋을 읽으려면 SSH 접속 정보가 필요해요")
    logs = [{"kind": log.kind, "path": _server_path(log.path, "로그 경로")} for log in body.logs]
    if len({log["path"] for log in logs}) < len(logs):
        raise HTTPException(400, "같은 로그 경로를 두 번 넣었어요")
    deploy = {"source": body.deploy.source, "path": _server_path(body.deploy.path, "배포 경로")} if body.deploy else None
    return history.save_site(repo_id, url, ssh, logs, deploy)


@router.post("/repos/{repo_id}/site/check", status_code=202)
def start_check(repo_id: str, request: Request):
    """[사이트 점검]. 진행은 같은 scan_id의 /api/scans/{scan_id}/events, 결과는 /api/scans/{scan_id} (kind: live)."""
    get_or_404(repo_id)
    if history.get_site(repo_id) is None:
        raise HTTPException(404, "점검할 사이트를 먼저 등록하세요")
    return {"scan_id": request.app.state.jobs.submit(repo_id, kind="live").scan_id}


def _site(repo_id: str) -> dict:
    get_or_404(repo_id)
    site = history.get_site(repo_id)
    if site is None:
        raise HTTPException(404, "등록된 사이트가 없어요")
    return site


def _ssh_site(repo_id: str) -> dict:
    site = _site(repo_id)
    if not site["ssh"]:
        raise HTTPException(400, "SSH 접속 정보를 먼저 저장하세요")
    return site


@router.post("/repos/{repo_id}/site/ssh-test")
def ssh_test(repo_id: str):
    """[연결 확인]: 저장한 SSH 설정으로 접속 → 로그 파일 읽기 → 배포 커밋. 항목마다 결과와 할 일을 한국어로."""
    site = _ssh_site(repo_id)
    try:
        results = source_for(site["ssh"]).check([log["path"] for log in site["logs"]], site["deploy"])
    except SourceError as error:
        results = [{"target": "접속", "ok": False, "message": str(error)}]
    return {"ok": all(r["ok"] for r in results), "results": results}


@router.post("/repos/{repo_id}/site/pull", status_code=202)
def start_pull(repo_id: str, request: Request):
    """[로그 가져오기]. 진행은 /api/scans/{scan_id}/events, 결과는 사이트의 last_pull."""
    site = _ssh_site(repo_id)
    if not site["logs"] and not site["deploy"]:
        raise HTTPException(400, "가져올 로그 경로를 먼저 넣으세요")
    return {"scan_id": request.app.state.jobs.submit(repo_id, kind="logs").scan_id}


@router.get("/repos/{repo_id}/site/events")
def site_events(repo_id: str, limit: int = 50):
    """가져온 로그 이벤트 최근 것부터 (14일 보관). 쿼리의 토큰·비밀번호 값은 가려져 있다."""
    site = _site(repo_id)
    return {"total": history.count_events(site["id"]),
            "events": history.recent_events(site["id"], max(1, min(limit, 200)))}


@router.get("/repos/{repo_id}/site/alerts")
def site_alerts(repo_id: str):
    """공격 알림 최근 것부터 (14일 보관, 무시한 것 포함). 규칙 설명과 코드 연결(라우트·관련 발견)을 붙여 준다."""
    site = _site(repo_id)
    known = catalog.rules()
    return [{**a, "rule": {k: known[a["rule_id"]][k] for k in RULE_TEXT}}
            for a in correlate.link_alerts(repo_id, history.list_alerts(site["id"])) if a["rule_id"] in known]


@router.get("/repos/{repo_id}/site/timeline")
def site_timeline(repo_id: str):
    """코드 검사 · 배포 · 사이트 점검 · 공격을 시각 순으로 (최근 100개)."""
    site = _site(repo_id)
    return correlate.timeline(repo_id, site["id"], {r: text["title_ko"] for r, text in catalog.rules().items()})


@router.get("/alerts/{alert_id}/events")
def alert_events(alert_id: str):
    """이 알림에 든 로그 줄 전체 (시각 순, 많으면 앞에서부터 MAX_ALERT_EVENTS줄)."""
    alert = history.get_alert(alert_id)
    if alert is None:
        raise HTTPException(404, "알림을 찾을 수 없어요")
    events = scan.alert_events(alert)
    return {"total": len(events), "events": events[:MAX_ALERT_EVENTS]}


@router.post("/alerts/told", status_code=204)
def alerts_told(body: ToldIn):
    """관제 캐릭터의 말풍선을 닫거나 [알림 보기]를 눌렀다: 이 알림들은 다시 말하지 않는다."""
    history.mark_told(body.ids)
    return Response(status_code=204)


@router.post("/alerts/{alert_id}/dismiss", status_code=204)
def dismiss_alert(alert_id: str):
    return _set_alert(alert_id, "dismissed")


@router.delete("/alerts/{alert_id}/dismiss", status_code=204)
def reopen_alert(alert_id: str):
    return _set_alert(alert_id, "open")


def _set_alert(alert_id: str, status: str) -> Response:
    if not history.set_alert_status(alert_id, status):
        raise HTTPException(404, "알림을 찾을 수 없어요")
    return Response(status_code=204)


@router.delete("/repos/{repo_id}/site", status_code=204)
def remove_site(repo_id: str):
    get_or_404(repo_id)
    if history.get_site(repo_id) is None:
        raise HTTPException(404, "등록된 사이트가 없어요")
    history.remove_site(repo_id)
    return Response(status_code=204)


def _url(text: str) -> str:
    url = text.strip()
    try:
        parts = urlsplit(url)
        parts.port                                     # 숫자가 아니거나 범위 밖이면 ValueError
    except ValueError:
        raise HTTPException(400, "사이트 주소를 해석할 수 없어요") from None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise HTTPException(400, "http:// 또는 https://로 시작하는 사이트 주소를 입력하세요")
    if parts.username or parts.password:
        raise HTTPException(400, "주소에 사용자 이름·암호를 넣지 마세요 (We-Scope는 로그인하지 않아요)")
    if parts.fragment:
        raise HTTPException(400, "주소에서 # 뒤 부분을 빼 주세요")
    return url


def _ssh(ssh: SshIn) -> dict:
    if not HOST.fullmatch(ssh.host):
        raise HTTPException(400, "SSH 호스트는 도메인 이름이나 IP 주소로 입력하세요")
    if not USER.fullmatch(ssh.user):
        raise HTTPException(400, "SSH 사용자 이름에 쓸 수 없는 글자가 있어요")
    key = ssh.key_path.strip() if ssh.key_path else None
    if key:
        path = Path(key)
        # 내용은 열지 않는다: 경로가 맞는지만 보고 ssh -i에 넘긴다
        if key.startswith("-") or any(c in key for c in "\0\r\n") or not path.is_absolute():
            raise HTTPException(400, "SSH 키는 PC의 개인키 파일 전체 경로로 입력하세요 (비우면 ssh-agent를 써요)")
        if not path.is_file():
            raise HTTPException(400, f"SSH 키 파일을 찾을 수 없어요: {key}")
    return {"host": ssh.host, "port": ssh.port, "user": ssh.user, "key_path": key}


def _server_path(text: str, label: str) -> str:
    path = text.strip()
    if not SERVER_PATH.fullmatch(path) or ".." in path.split("/"):
        raise HTTPException(400, f"{label}는 /로 시작하는 서버의 전체 경로로, 글자·숫자·._/-만 써 주세요: {path}")
    return path
