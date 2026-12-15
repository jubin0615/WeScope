"""자동 감시: 서버가 켜져 있는 동안 로그를 N분마다 가져오고(배포 감지 포함), 사이트 점검을 하루 한 번 한다.

작업은 모두 작업 큐(jobs.py)에 넣기만 한다. 서버를 켜면 바로 한 번 가져와 꺼져 있던 동안의 로그를 채운다.
새 배포를 감지했을 때의 사이트 점검은 작업 큐가 넣는다. 커밋은 배포가 아니라서 트리거로 쓰지 않는다.
"""
import logging
import threading
from datetime import datetime, timedelta, timezone

from wescope.store import config, history
from wescope.taxonomy import catalog

TICK = 30                          # 초. 시각은 매번 다시 보므로 PC가 잠들었다 깨도 밀린 것을 바로 한다
CHECK_EVERY = timedelta(days=1)
CHECK_RETRY = timedelta(hours=1)   # 사이트 점검이 실패했을 때 (결과가 남지 않아 '마지막 점검'이 갱신되지 않는다)


class Watch:
    def __init__(self, jobs, *, now=lambda: datetime.now(timezone.utc), tick=TICK):
        self._jobs = jobs
        self._now = now
        self._tick = tick
        self._tried: dict[tuple[str, str], datetime] = {}   # (repo_id, kind) → 이 서버가 마지막으로 큐에 넣은 시각
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="wescope-watch", daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.run_due()
            except Exception:   # DB가 잠깐 잠긴 것 같은 오류로 감시가 멈추면 안 된다
                logging.getLogger(__name__).exception("자동 감시 중 오류 (다음 차례에 다시 해요)")
            self._stop.wait(self._tick)

    def run_due(self):
        """때가 된 작업을 큐에 넣는다."""
        settings = config.load()
        if not settings["auto_watch"]:
            return
        every = timedelta(minutes=settings["watch_minutes"])
        now = self._now()
        for repo in history.list_repos():
            repo_id, site = repo["id"], history.get_site(repo["id"])
            if site is None:
                continue
            if site["ssh"] and (site["logs"] or site["deploy"]):
                tried = self._tried.get((repo_id, "logs"))
                pulled = (site["last_pull"] or {}).get("pulled_at")
                if tried is None or now - max(tried, _time(pulled) or tried) >= every:
                    self._submit(repo_id, "logs", now)
            tried = self._tried.get((repo_id, "live"))
            last = history.scans(repo_id, limit=1, kind="live")
            checked = _time(last[0]["scanned_at"]) if last and last[0]["site_id"] == site["id"] else None
            if (checked is None or now - checked >= CHECK_EVERY) and (tried is None or now - tried >= CHECK_RETRY):
                self._submit(repo_id, "live", now)

    def _submit(self, repo_id: str, kind: str, now: datetime):
        if not self._jobs.active(repo_id, kind):
            self._jobs.submit(repo_id, "schedule", kind=kind)
            self._tried[repo_id, kind] = now


def _time(iso: str | None) -> datetime | None:
    return datetime.fromisoformat(iso) if iso else None


def news(jobs) -> list[dict]:
    """관제 캐릭터가 말할 것: 아직 말하지 않은 MEDIUM 이상 알림(사이트마다 하나로 묶음)과 관제 실패. 모든 프로젝트를 본다."""
    rules, found = catalog.rules(), []
    for repo in history.list_repos():
        site = history.get_site(repo["id"])
        if site is None:
            continue
        base = {"repo_id": repo["id"], "repo": repo["name"]}
        alerts = [a for a in history.untold_alerts(site["id"]) if a["rule_id"] in rules]
        if alerts:
            top = alerts[0]
            found.append({**base, "kind": "alert", "ids": [a["id"] for a in alerts], "verdict": top["verdict"],
                          "severity": top["severity"], "title_ko": rules[top["rule_id"]]["title_ko"],
                          "path": top["path"], "count": top["count"]})
        pull = site["last_pull"] if site["ssh"] else None
        error = pull and (pull["error"] or next((f"{f['path']}: {f['error']}" for f in pull["files"] if f["error"]), None))
        if error:
            found.append({**base, "kind": "pull_failed", "error": error})
        if check := jobs.errors.get((repo["id"], "live")):
            found.append({**base, "kind": "check_failed", "error": check})
    return found
