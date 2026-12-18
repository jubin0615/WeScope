"""~/.wescope/history.sqlite — 연결한 저장소·프로젝트 설정·검사 이력·발견 이력·오탐 표시·사이트·로그 이벤트·알림(14일).

코드 원문은 저장하지 않는다 (발견은 지문·규칙·위치·상태만).
"""
import json
import sqlite3
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from wescope.collector.snapshot import Target
from wescope.paths import home

# 목록의 i번째 스크립트가 user_version i+1을 만든다. 스키마를 바꿀 때는 기존 항목을 고치지 말고 뒤에 추가한다.
# 문장은 ';'로 나눠 실행하므로 문자열 안에 ';'를 쓰지 않는다.
MIGRATIONS = [
    """
    CREATE TABLE repos (
        id TEXT PRIMARY KEY, kind TEXT NOT NULL, location TEXT NOT NULL, branch TEXT, name TEXT NOT NULL,
        disabled_rules TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL);
    CREATE TABLE scans (
        id TEXT PRIMARY KEY, repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
        scanned_at TEXT NOT NULL, trigger TEXT NOT NULL, commit_sha TEXT, baseline TEXT,
        risk_score INTEGER NOT NULL, summary TEXT NOT NULL);
    CREATE INDEX scans_by_repo ON scans(repo_id);
    CREATE TABLE findings (
        scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE, fingerprint TEXT NOT NULL,
        rule_id TEXT NOT NULL, severity TEXT NOT NULL, file TEXT NOT NULL, line INTEGER NOT NULL,
        change TEXT NOT NULL, status TEXT NOT NULL, introduced_in TEXT, PRIMARY KEY (scan_id, fingerprint));
    CREATE TABLE ignores (
        repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE, fingerprint TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, PRIMARY KEY (repo_id, fingerprint));
    """,
    "ALTER TABLE repos ADD COLUMN excludes TEXT NOT NULL DEFAULT '[]';",   # v2: 프로젝트별 제외 패턴
    # v3: 프로젝트마다 사이트 0~1개 (ARCHITECTURE §4-2). ssh·logs·deploy는 JSON
    """
    CREATE TABLE sites (
        id TEXT PRIMARY KEY, repo_id TEXT NOT NULL UNIQUE REFERENCES repos(id) ON DELETE CASCADE,
        url TEXT NOT NULL, ssh TEXT, logs TEXT NOT NULL DEFAULT '[]', deploy TEXT,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    """,
    # v4: 사이트 점검 결과도 scans에 (kind = code / live). 직전 결과는 같은 kind·사이트에서만 찾는다
    """
    ALTER TABLE scans ADD COLUMN kind TEXT NOT NULL DEFAULT 'code';
    ALTER TABLE scans ADD COLUMN site_id TEXT;
    """,
    # v5: 로그 가져오기 (S3). 커서는 로그 파일마다, 이벤트는 14일 보관, 배포 감지 기록, 사이트별 마지막 가져오기 결과
    """
    CREATE TABLE log_cursors (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, kind TEXT NOT NULL, path TEXT NOT NULL,
        inode INTEGER NOT NULL, offset_bytes INTEGER NOT NULL, last_ts TEXT, PRIMARY KEY (site_id, path));
    CREATE TABLE log_events (
        id INTEGER PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, kind TEXT NOT NULL,
        ts TEXT NOT NULL, ip TEXT, method TEXT, path TEXT, query TEXT, status INTEGER, bytes INTEGER, ua TEXT,
        referer TEXT, extra TEXT NOT NULL DEFAULT '{}');
    CREATE INDEX log_events_by_site ON log_events(site_id, ts);
    CREATE TABLE deploys (
        site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, seen_at TEXT NOT NULL, commit_sha TEXT,
        page_hash TEXT);
    CREATE INDEX deploys_by_site ON deploys(site_id, seen_at);
    ALTER TABLE sites ADD COLUMN last_pull TEXT;
    """,
    # v6: 로그 알림 (S4). detected = 알림을 계산했는지 (id는 지운 뒤 다시 쓰일 수 있어 기준으로 못 쓴다)
    """
    CREATE TABLE alerts (
        id TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE, rule_id TEXT NOT NULL,
        severity TEXT NOT NULL, verdict TEXT NOT NULL, verdict_reason_ko TEXT NOT NULL, ip TEXT, method TEXT, path TEXT,
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, count INTEGER NOT NULL, observed TEXT NOT NULL,
        deploy_commit TEXT, status TEXT NOT NULL DEFAULT 'open');
    CREATE INDEX alerts_by_site ON alerts(site_id, last_seen);
    ALTER TABLE log_events ADD COLUMN detected INTEGER NOT NULL DEFAULT 0;
    CREATE INDEX log_events_undetected ON log_events(site_id, ts) WHERE detected = 0;
    CREATE INDEX log_events_by_path ON log_events(site_id, path);
    ALTER TABLE sites ADD COLUMN learned_until TEXT;
    """,
    # v7: 관제 캐릭터가 이미 말한 알림 (S7). 전부터 있던 알림은 말하지 않는다
    """
    ALTER TABLE alerts ADD COLUMN told INTEGER NOT NULL DEFAULT 0;
    UPDATE alerts SET told = 1;
    """,
]
EVENT_DAYS = 14


def _migrate(db):
    """마이그레이션과 버전 기록을 쓰기 잠금 안에서 한 트랜잭션으로 한다.
    동시에 처음 연 두 프로세스 중 하나만 실행하고, 중간에 죽으면 통째로 되돌아간다."""
    if db.execute("PRAGMA user_version").fetchone()[0] >= len(MIGRATIONS):
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        version = db.execute("PRAGMA user_version").fetchone()[0]   # 잠금을 잡은 뒤 다시 읽는다
        for number, script in enumerate(MIGRATIONS[version:], version + 1):
            for statement in script.split(";"):    # executescript는 먼저 commit해 버려서 문장별로 실행한다
                if statement.strip():
                    db.execute(statement)
            db.execute(f"PRAGMA user_version={number}")
        db.commit()
    except BaseException:
        db.rollback()
        raise


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def _db():
    path = home() / "history.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=30)) as db:
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA journal_mode=WAL")   # 파일에 남는 설정: 다른 연결이 바꾸는 중이라 잠겨 있으면 그쪽에 맡긴다
        except sqlite3.OperationalError:
            pass
        db.execute("PRAGMA foreign_keys=ON")
        _migrate(db)
        with db:          # 블록이 정상 종료되면 commit, 예외면 rollback
            yield db


def _repo(row) -> dict | None:
    if not row:
        return None
    return {**dict(row), "disabled_rules": json.loads(row["disabled_rules"]), "excludes": json.loads(row["excludes"])}


def add_repo(target: Target, name: str | None = None) -> dict:
    """저장소를 연결한다. 이미 연결돼 있으면 기존 것을 돌려준다. 폴더는 절대 경로로 맞춘다."""
    if target.kind == "folder":
        folder = Path(target.location).expanduser().resolve()
        if not folder.is_dir():
            raise ValueError(f"폴더를 찾을 수 없어요: {folder}")
        target = Target("folder", str(folder))
    elif target.kind != "github":
        raise ValueError(f"알 수 없는 종류: {target.kind}")
    default_name = Path(target.location.rstrip("/\\")).name.removesuffix(".git")
    with _db() as db:
        db.execute("INSERT OR IGNORE INTO repos (id, kind, location, branch, name, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                   (target.repo_id, target.kind, target.location, target.branch, name or default_name, _now()))
    repo = get_repo(target.repo_id)
    if (repo["kind"], repo["location"]) != (target.kind, target.location):   # 해시가 겹쳐도 남의 기록을 쓰지 않게
        raise ValueError(f"다른 저장소가 같은 id로 이미 연결돼 있어요: {repo['location']}")
    return repo


def get_repo(repo_id: str) -> dict | None:
    with _db() as db:
        return _repo(db.execute("SELECT * FROM repos WHERE id = ?", (repo_id,)).fetchone())


def list_repos() -> list[dict]:
    with _db() as db:
        return [_repo(r) for r in db.execute("SELECT * FROM repos ORDER BY created_at, id")]


def update_settings(repo_id: str, *, disabled_rules: list[str] | None = None, excludes: list[str] | None = None):
    """프로젝트 설정. None인 항목은 그대로 둔다."""
    with _db() as db:
        if disabled_rules is not None:
            db.execute("UPDATE repos SET disabled_rules = ? WHERE id = ?", (json.dumps(sorted(set(disabled_rules))), repo_id))
        if excludes is not None:
            db.execute("UPDATE repos SET excludes = ? WHERE id = ?", (json.dumps(excludes, ensure_ascii=False), repo_id))


def remove_repo(repo_id: str):
    """연결 해제. 검사·발견·오탐 이력이 함께 지워진다 (결과 JSON은 results.purge)."""
    with _db() as db:
        db.execute("DELETE FROM repos WHERE id = ?", (repo_id,))


def record_scan(result):
    with _db() as db:
        # ChatGPT를 쓴 검사는 정적 결과를 먼저 기록하고 끝나면 같은 id로 다시 기록한다 (scan.scan_repo)
        db.execute("DELETE FROM findings WHERE scan_id = ?", (result.scan_id,))
        db.execute("DELETE FROM scans WHERE id = ?", (result.scan_id,))
        db.execute("INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (result.scan_id, result.repo, result.scanned_at, result.trigger, result.commit, result.baseline_scan,
                    result.summary["risk_score"], json.dumps(result.summary, ensure_ascii=False), result.kind,
                    result.site_id))
        db.executemany("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       [(result.scan_id, f.fingerprint, f.rule_id, f.severity, f.location.file, f.location.line,
                         f.change, f.status, f.introduced_in) for f in result.findings])


def drop_old_scans(repo_id: str, kind: str, keep: int) -> list[str]:
    """이 저장소·종류의 검사를 최근 keep개만 남기고 지운다 (발견 이력도 함께). 지운 id를 돌려준다."""
    with _db() as db:
        ids = [r["id"] for r in db.execute("SELECT id FROM scans WHERE repo_id = ? AND kind = ? ORDER BY rowid DESC "
                                           "LIMIT -1 OFFSET ?", (repo_id, kind, keep))]
        db.executemany("DELETE FROM scans WHERE id = ?", [(i,) for i in ids])
    return ids


def repo_of_scan(scan_id: str) -> str | None:
    with _db() as db:
        row = db.execute("SELECT repo_id FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return row["repo_id"] if row else None


def last_scanned_repo() -> str | None:
    """첫 화면이 보여 줄 '마지막으로 본 프로젝트'."""
    with _db() as db:
        row = db.execute("SELECT repo_id FROM scans ORDER BY rowid DESC LIMIT 1").fetchone()
        return row["repo_id"] if row else None


def latest_scan_id(repo_id: str | None = None, kind: str = "code", site_id: str | None = None) -> str | None:
    """저장소의 마지막 검사 (kind: code / live, live는 그 사이트의 것만).
    repo_id가 없으면 모든 저장소·종류 중 마지막 (열린 대시보드가 다른 트리거의 검사를 알아채는 근거)."""
    with _db() as db:
        if repo_id is None:
            row = db.execute("SELECT id FROM scans ORDER BY rowid DESC LIMIT 1").fetchone()
        else:
            row = db.execute("SELECT id FROM scans WHERE repo_id = ? AND kind = ? AND (? IS NULL OR site_id = ?) "
                             "ORDER BY rowid DESC LIMIT 1", (repo_id, kind, site_id, site_id)).fetchone()
        return row["id"] if row else None


def scans(repo_id: str, limit: int = 50, kind: str = "code") -> list[dict]:
    """최근 검사부터: 시각·트리거·커밋·점수·요약."""
    with _db() as db:
        rows = db.execute("SELECT * FROM scans WHERE repo_id = ? AND kind = ? ORDER BY rowid DESC LIMIT ?",
                          (repo_id, kind, limit))
        return [{**dict(r), "summary": json.loads(r["summary"])} for r in rows]


def ignore(repo_id: str, fingerprint: str, reason: str = ""):
    with _db() as db:
        db.execute("INSERT OR REPLACE INTO ignores VALUES (?, ?, ?, ?)", (repo_id, fingerprint, reason, _now()))


def unignore(repo_id: str, fingerprint: str):
    with _db() as db:
        db.execute("DELETE FROM ignores WHERE repo_id = ? AND fingerprint = ?", (repo_id, fingerprint))


def ignores(repo_id: str) -> list[dict]:
    """오탐 표시 목록: 지문·이유·시각 (표시한 순서)."""
    with _db() as db:
        rows = db.execute("SELECT fingerprint, reason, created_at FROM ignores WHERE repo_id = ? ORDER BY created_at, rowid",
                          (repo_id,))
        return [dict(r) for r in rows]


def ignored(repo_id: str) -> frozenset[str]:
    with _db() as db:
        return frozenset(r["fingerprint"] for r in db.execute("SELECT fingerprint FROM ignores WHERE repo_id = ?",
                                                               (repo_id,)))


def _site(row) -> dict | None:
    if not row:
        return None
    site = {**dict(row), **{key: json.loads(row[key]) if row[key] else None for key in ("ssh", "deploy", "last_pull")},
            "logs": json.loads(row["logs"])}
    del site["learned_until"]      # 알림 계산용 (learned_until()로 읽는다)
    return site


def save_site(repo_id: str, url: str, ssh: dict | None, logs: list[dict], deploy: dict | None) -> dict:
    """프로젝트의 사이트를 등록하거나 바꾼다 (id·created_at은 유지). 검증은 부르는 쪽(API)이 한다."""
    now = _now()
    with _db() as db:
        db.execute("INSERT INTO sites (id, repo_id, url, ssh, logs, deploy, created_at, updated_at) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(repo_id) DO UPDATE SET "
                   "url = excluded.url, ssh = excluded.ssh, logs = excluded.logs, deploy = excluded.deploy, "
                   "updated_at = excluded.updated_at",
                   (uuid.uuid4().hex[:12], repo_id, url, json.dumps(ssh) if ssh else None,
                    json.dumps(logs, ensure_ascii=False), json.dumps(deploy) if deploy else None, now, now))
    return get_site(repo_id)


def get_site(repo_id: str) -> dict | None:
    with _db() as db:
        return _site(db.execute("SELECT * FROM sites WHERE repo_id = ?", (repo_id,)).fetchone())


def remove_site(repo_id: str):
    with _db() as db:
        db.execute("DELETE FROM sites WHERE repo_id = ?", (repo_id,))


# ---------- 로그 (S3) ----------

def log_cursors(site_id: str) -> dict[str, dict]:
    """로그 경로 → {path, kind, inode, offset, last_ts}."""
    with _db() as db:
        rows = db.execute("SELECT * FROM log_cursors WHERE site_id = ?", (site_id,))
        return {r["path"]: {"path": r["path"], "kind": r["kind"], "inode": r["inode"], "offset": r["offset_bytes"],
                            "last_ts": r["last_ts"]} for r in rows}


def save_log_batch(site_id: str, events: list[dict], cursor: dict):
    """이벤트와 커서를 한 트랜잭션으로 (중간에 끊겨도 같은 줄을 두 번 넣거나 빠뜨리지 않는다)."""
    with _db() as db:
        db.executemany("INSERT INTO log_events (site_id, kind, ts, ip, method, path, query, status, bytes, ua, referer, "
                       "extra) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       [(site_id, e["kind"], e["ts"], e["ip"], e["method"], e["path"], e["query"], e["status"],
                         e["bytes"], e["ua"], e["referer"], json.dumps(e["extra"], ensure_ascii=False)) for e in events])
        db.execute("INSERT INTO log_cursors VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(site_id, path) DO UPDATE SET "
                   "kind = excluded.kind, inode = excluded.inode, offset_bytes = excluded.offset_bytes, "
                   "last_ts = excluded.last_ts",
                   (site_id, cursor["kind"], cursor["path"], cursor["inode"], cursor["offset"], cursor["last_ts"]))


def finish_pull(site_id: str, report: dict, paths: list[str], now: str | None = None):
    """마지막 가져오기 결과를 사이트에 남기고, 등록에서 뺀 로그의 커서와 14일 지난 이벤트·알림을 지운다."""
    cutoff = (datetime.fromisoformat(now) if now else datetime.now(timezone.utc)) - timedelta(days=EVENT_DAYS)
    with _db() as db:
        db.execute("UPDATE sites SET last_pull = ? WHERE id = ?", (json.dumps(report, ensure_ascii=False), site_id))
        marks = ",".join("?" * len(paths))
        db.execute(f"DELETE FROM log_cursors WHERE site_id = ? AND path NOT IN ({marks or 'SELECT NULL WHERE 0'})", (site_id, *paths))
        old = (site_id, cutoff.isoformat(timespec="seconds"))
        db.execute("DELETE FROM log_events WHERE site_id = ? AND ts < ?", old)
        db.execute("DELETE FROM alerts WHERE site_id = ? AND last_seen < ?", old)


def _event(row) -> dict:
    return {**{k: row[k] for k in row.keys() if k not in ("id", "site_id", "detected")}, "extra": json.loads(row["extra"])}


def recent_events(site_id: str, limit: int = 50) -> list[dict]:
    with _db() as db:
        rows = db.execute("SELECT * FROM log_events WHERE site_id = ? ORDER BY ts DESC, id DESC LIMIT ?", (site_id, limit))
        return [_event(r) for r in rows]


def count_events(site_id: str) -> int:
    with _db() as db:
        return db.execute("SELECT COUNT(*) FROM log_events WHERE site_id = ?", (site_id,)).fetchone()[0]


def last_deploy(site_id: str) -> dict | None:
    with _db() as db:
        row = db.execute("SELECT * FROM deploys WHERE site_id = ? ORDER BY rowid DESC LIMIT 1", (site_id,)).fetchone()
        return {"seen_at": row["seen_at"], "commit": row["commit_sha"], "page_hash": row["page_hash"]} if row else None


def deploys(site_id: str) -> list[dict]:
    """감지한 배포 (오래된 것부터)."""
    with _db() as db:
        return [{"seen_at": r["seen_at"], "commit": r["commit_sha"]} for r in
                db.execute("SELECT * FROM deploys WHERE site_id = ? ORDER BY rowid", (site_id,))]


def add_deploy(site_id: str, commit: str | None, page_hash: str | None) -> dict:
    deploy = {"seen_at": _now(), "commit": commit, "page_hash": page_hash}
    with _db() as db:
        db.execute("INSERT INTO deploys VALUES (?, ?, ?, ?)", (site_id, deploy["seen_at"], commit, page_hash))
    return deploy


# ---------- 로그 알림 (S4) ----------

def oldest_undetected(site_id: str) -> str | None:
    """아직 알림을 계산하지 않은 이벤트 중 가장 이른 시각 (14일 안). 없으면 None."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=EVENT_DAYS)).isoformat(timespec="seconds")
    with _db() as db:
        return db.execute("SELECT MIN(ts) FROM log_events WHERE site_id = ? AND detected = 0 AND ts >= ?",
                          (site_id, cutoff)).fetchone()[0]


def events_since(site_id: str, ts: str, until: str = "9") -> list[dict]:
    """ts 이상 until 미만의 이벤트를 시각 순으로."""
    with _db() as db:
        return [_event(r) for r in db.execute("SELECT * FROM log_events WHERE site_id = ? AND ts >= ? AND ts < ? ORDER BY ts, id",
                                              (site_id, ts, until))]


def learned_until(site_id: str) -> str | None:
    with _db() as db:
        return db.execute("SELECT learned_until FROM sites WHERE id = ?", (site_id,)).fetchone()[0]


def ok_responses(site_id: str, path: str) -> list[dict]:
    """이 경로에 200으로 답한 접근 로그 (최근 500개)."""
    with _db() as db:
        return [_event(r) for r in db.execute(
            "SELECT * FROM log_events WHERE site_id = ? AND path = ? AND kind = 'access' AND status = 200 "
            "AND bytes > 0 ORDER BY ts DESC, id DESC LIMIT 500", (site_id, path))]


def first_logins(site_id: str) -> dict[str, str]:
    with _db() as db:
        return dict(db.execute("SELECT ip, MIN(ts) FROM log_events WHERE site_id = ? AND kind = 'auth' "
                               "AND json_extract(extra, '$.result') = 'accepted' GROUP BY ip", (site_id,)).fetchall())


def errors_by_hour(site_id: str) -> dict[str, int]:
    """시간(UTC, "2026-12-15T02") → 5xx 수."""
    with _db() as db:
        return dict(db.execute("SELECT substr(ts, 1, 13), COUNT(*) FROM log_events WHERE site_id = ? "
                               "AND kind = 'access' AND status >= 500 GROUP BY 1", (site_id,)).fetchall())


def _commit_at(db, site_id: str, ts: str) -> str | None:
    """그때 배포돼 있던 커밋. 배포는 로그를 가져올 때 알아채므로, 마지막으로 확인한 뒤에 커밋이 바뀌었으면
    그 사이의 일은 어느 쪽이었는지 알 수 없다 (None)."""
    known = db.execute("SELECT commit_sha FROM deploys WHERE site_id = ? AND seen_at <= ? ORDER BY rowid DESC LIMIT 1",
                       (site_id, ts)).fetchone()
    after = db.execute("SELECT commit_sha FROM deploys WHERE site_id = ? AND seen_at > ? ORDER BY rowid LIMIT 1",
                       (site_id, ts)).fetchone()
    if not known or not after or known[0] == after[0]:
        return known[0] if known else None
    pulled = json.loads(db.execute("SELECT last_pull FROM sites WHERE id = ?", (site_id,)).fetchone()[0] or "{}")
    return known[0] if not pulled.get("error") and ts <= pulled.get("pulled_at", "") else None


def save_alerts(site_id: str, alerts: list[dict]) -> list[str]:
    """알림을 넣거나 고치고 이벤트를 '계산함'으로 표시한다 (한 트랜잭션). 돌려주는 값: 새로 생긴 알림 id.
    무시한·이미 말한 알림은 그대로 두되, 시도만 보이던 것에 성공 정황이 생기면 다시 열고 다시 말한다."""
    with _db() as db:
        known = {r[0] for r in db.execute("SELECT id FROM alerts WHERE site_id = ?", (site_id,))}
        for a in alerts:
            db.execute(
                "INSERT INTO alerts (id, site_id, rule_id, severity, verdict, verdict_reason_ko, ip, method, path, first_seen, "
                "last_seen, count, observed, deploy_commit) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET status = CASE WHEN alerts.verdict = 'attempt' AND "
                "excluded.verdict != 'attempt' THEN 'open' ELSE alerts.status END, told = CASE WHEN alerts.verdict = 'attempt' AND "
                "excluded.verdict != 'attempt' THEN 0 ELSE alerts.told END, severity = excluded.severity, "
                "verdict = excluded.verdict, verdict_reason_ko = excluded.verdict_reason_ko, first_seen = excluded.first_seen, "
                "last_seen = excluded.last_seen, count = excluded.count, observed = excluded.observed, "
                "path = excluded.path, method = excluded.method",
                (a["id"], site_id, a["rule_id"], a["severity"], a["verdict"], a["verdict_reason_ko"], a["ip"], a["method"],
                 a["path"], a["first_seen"], a["last_seen"], a["count"], json.dumps(a["observed"], ensure_ascii=False),
                 _commit_at(db, site_id, a["first_seen"])))
        db.execute("UPDATE sites SET learned_until = COALESCE(learned_until, (SELECT MAX(ts) FROM log_events WHERE site_id = ?)) "
                   "WHERE id = ?", (site_id, site_id))
        db.execute("UPDATE log_events SET detected = 1 WHERE site_id = ? AND detected = 0", (site_id,))
    return [a["id"] for a in alerts if a["id"] not in known]


def list_alerts(site_id: str) -> list[dict]:
    """최근 것부터 (14일 보관)."""
    with _db() as db:
        return [{**dict(r), "observed": json.loads(r["observed"])} for r in db.execute(
            "SELECT * FROM alerts WHERE site_id = ? ORDER BY last_seen DESC, id", (site_id,))]


def get_alert(alert_id: str) -> dict | None:
    with _db() as db:
        row = db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return {**dict(row), "observed": json.loads(row["observed"])} if row else None


def set_alert_status(alert_id: str, status: str) -> bool:
    with _db() as db:
        return db.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id)).rowcount > 0


def untold_alerts(site_id: str) -> list[dict]:
    """아직 말하지 않은 열린 MEDIUM 이상 알림: 판정이 확실한 것, 심한 것, 최근 것부터."""
    with _db() as db:
        return [dict(r) for r in db.execute(
            "SELECT id, rule_id, severity, verdict, path, count FROM alerts WHERE site_id = ? AND status = 'open' AND told = 0 "
            "AND severity IN ('CRITICAL', 'HIGH', 'MEDIUM') ORDER BY "
            "CASE verdict WHEN 'confirmed' THEN 0 WHEN 'suspected_success' THEN 1 ELSE 2 END, "
            "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 ELSE 2 END, last_seen DESC, id", (site_id,))]


def mark_told(alert_ids: list[str]):
    with _db() as db:
        db.executemany("UPDATE alerts SET told = 1 WHERE id = ?", [(i,) for i in alert_ids])


def pulls_marker() -> str:
    """사이트별 마지막 가져오기 시각을 이은 값. 열린 대시보드가 자동으로 가져온 로그를 알아채는 근거."""
    with _db() as db:
        rows = db.execute("SELECT last_pull FROM sites WHERE last_pull IS NOT NULL ORDER BY id")
        return " ".join(json.loads(r["last_pull"])["pulled_at"] for r in rows)
