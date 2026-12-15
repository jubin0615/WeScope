"""LogEvent → 알림 (RULES.md §10). 같은 규칙·IP·경로를 시계의 한 시간마다 하나로 묶고, 정황을 보고 판정한다.

저장소를 모른다: 지난 기록은 Past로 받는다. 같은 이벤트를 다시 넣으면 같은 id의 알림이 나온다 (나눠 가져와도 결과가 같게).
판정은 attempt(시도만 봄) / suspected_success(정황 있음)까지. 성공을 확정하지 않는다.
"""
import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from statistics import median
from typing import Callable

from wescope.logs import sigma
from wescope.models.finding import SEVERITIES
from wescope.taxonomy import catalog

MAX_PATHS = 20                 # 한 IP가 한 시간에 만드는 경로별 알림 수. 넘으면 경로 없는 알림 하나로 (퍼징으로 알림이 쏟아지지 않게)
BIGGER, MIN_GROWTH, MIN_USUAL = 10, 4096, 5     # 응답이 평소의 10배·4KB 이상 클 때만, 평소 표본이 5개는 있어야
SPIKE_MIN, SPIKE_TIMES = 20, 5                  # 5xx가 시간당 20건 이상이고 앞 24시간 평균의 5배 이상
AFTER_ATTACK = timedelta(seconds=60)
INJECTIONS = {"log-sqli-attempt", "log-path-traversal", "log-cmd-injection", "modsec-sqli", "modsec-rce", "modsec-lfi"}
ATTACKS = INJECTIONS | {"log-xss-attempt", "modsec-xss"}
_APP_ERROR = re.compile(r"prematurely closed|timed out|sent in stderr|Traceback|Exception|Fatal error", re.I)
# CRS 규칙 id 앞 세 자리 → 알림 종류. 949·959·980은 점수 합계라 따로 알리지 않는다
_CRS = {"942": "modsec-sqli", "941": "modsec-xss", "930": "modsec-lfi", "931": "modsec-lfi",
        "932": "modsec-rce", "933": "modsec-rce", "934": "modsec-rce", "944": "modsec-rce",
        "949": None, "959": None, "980": None}


@dataclass
class Past:
    """지난 기록에서 알아야 하는 것. 저장소가 채운다."""
    sizes: Callable[[str], list[int]] = lambda path: []      # 같은 경로의 200 응답 크기 (공격 요청은 빼고: is_attack)
    first_logins: dict[str, str] = field(default_factory=dict)                # IP → 처음 로그인한 시각
    learned_until: str | None = None      # 이 시각까지의 로그인 IP는 원래 있던 것으로 본다. None이면 이번이 처음
    errors_by_hour: dict[str, int] = field(default_factory=dict)              # "2026-12-15T02" → 5xx 수


def is_attack(event: dict) -> bool:
    """접근 로그 한 줄이 공격 규칙에 걸리는가. 평소 응답 크기에서 뺀다 (IP로 빼면 방문자가 적은 사이트는 비교할 것이 없다)."""
    return any(rule.id in ATTACKS and rule.matches(event) for rule in sigma.rules())


def _time(event) -> datetime:
    return datetime.fromisoformat(event["ts"])


def _weight(event) -> int:
    return event["extra"].get("repeat", 1)


def bursts(events: list[dict], gte: int, seconds: int) -> list[dict]:
    """seconds초 안에 gte건 이상 모인 구간에 든 이벤트 (시각 순으로 받는다)."""
    flagged, left, total, done = [], 0, 0, 0
    times = [_time(e) for e in events]
    for i, event in enumerate(events):
        total += _weight(event)
        while (times[i] - times[left]).total_seconds() >= seconds:
            total -= _weight(events[left])
            left += 1
        if total >= gte:
            flagged += events[max(left, done):i + 1]
            done = i + 1
    return flagged


def _hits(events: list[dict], past: Past) -> list[tuple[str, dict, str | None, str | None]]:
    """[(rule_id, 이벤트, 묶을 IP, 묶을 경로)]"""
    by_kind = defaultdict(list)
    for event in events:
        by_kind[event["kind"]].append(event)
    hits = []
    for rule in sigma.rules():
        matched = [e for e in by_kind[rule.kind] if rule.matches(e)]
        if rule.gte is None:
            hits += [(rule.id, e, e["ip"], e["path"]) for e in matched]
            continue
        by_ip = defaultdict(list)
        for event in matched:
            by_ip[event["ip"]].append(event)
        hits += [(rule.id, e, ip, None) for ip, group in by_ip.items() for e in bursts(group, rule.gte, rule.timespan)]
    for event in by_kind["modsec"]:
        kinds = {_CRS.get(r["id"][:3], "modsec-other") for r in event["extra"].get("rules", [])}
        hits += [(kind, event, event["ip"], event["path"]) for kind in sorted(kinds - {None})]
    hits += _errors_after_attack(hits, by_kind["error"])
    hits += _new_logins(by_kind["auth"], past)
    hits += _error_spikes(by_kind["access"], past)
    return hits


def _errors_after_attack(hits, errors):
    attacks = defaultdict(list)
    for rule_id, event, ip, path in hits:
        if rule_id in INJECTIONS:
            attacks[ip, path].append(_time(event))
    # error.log는 응답이 끝나기 전에 적히기도 해서 5초 앞까지 본다
    return [("log-app-error-after-attack", e, e["ip"], e["path"]) for e in errors
            if _APP_ERROR.search(e["extra"].get("message", ""))
            and any(timedelta(seconds=-5) <= _time(e) - at <= AFTER_ATTACK for at in attacks.get((e["ip"], e["path"]), ()))]


def _new_logins(auth, past: Past):
    if past.learned_until is None:
        return []
    return [("log-ssh-new-login", e, e["ip"], None) for e in auth
            if e["extra"].get("result") == "accepted" and e["ts"] > past.learned_until
            and e["ts"] == past.first_logins.get(e["ip"])]


def _usual_errors(hour: str, past: Past) -> float:
    start = datetime.fromisoformat(hour + ":00:00")
    return sum(past.errors_by_hour.get((start - timedelta(hours=n)).isoformat()[:13], 0) for n in range(1, 25)) / 24


def _error_spikes(access, past: Past):
    by_hour = defaultdict(list)
    for event in access:
        if (event["status"] or 0) >= 500:
            by_hour[event["ts"][:13]].append(event)
    return [("log-error-spike", e, None, None) for hour, group in by_hour.items()
            if len(group) >= max(SPIKE_MIN, SPIKE_TIMES * _usual_errors(hour, past)) for e in group]


def _ok(event) -> bool:
    return 200 <= (event["status"] or 0) < 300


def judge(rule_id: str, events: list[dict], past: Past) -> tuple[str, str, str]:
    """(판정, 심각도, 근거 문장). 관측한 사실만 근거로 쓴다."""
    severity = catalog.rule(rule_id)["severity"]
    raised = "HIGH" if SEVERITIES.index(severity) > SEVERITIES.index("HIGH") else severity
    paths = {e["path"] for e in events}
    sizes = [e["bytes"] for e in events if _ok(e) and e["bytes"]]
    if rule_id == "log-sensitive-file-served":
        if sizes and set(sizes) <= set(past.sizes("/")):
            return "attempt", "LOW", "응답 크기가 첫 화면과 같아요. 없는 주소에도 첫 화면을 보여 주는 사이트라 파일이 나간 것은 아닌 것 같아요."
        return "suspected_success", severity, f"서버가 이 파일 요청에 성공(200)으로 답했어요 (가장 큰 응답 {max(sizes, default=0):,}바이트)."
    if rule_id == "log-app-error-after-attack":
        return "suspected_success", severity, "같은 IP가 이 경로에 주입 공격을 보낸 뒤 1분 안에 앱 오류가 기록됐어요."
    if rule_id == "log-ssh-new-login":
        return "suspected_success", severity, "보관 중인 로그(최대 14일)에 없던 IP가 로그인에 성공했어요. 본인인지 확인하세요."
    if rule_id == "log-error-spike":
        usual = _usual_errors(events[0]["ts"][:13], past)
        return "attempt", severity, (f"한 시간 동안 서버 오류가 {len(events)}건이에요 (앞 24시간 평균은 시간당 {usual:.1f}건). "
                                     "공격인지 장애인지는 로그로 알 수 없어요.")
    if rule_id in ATTACKS:
        failed = [e["status"] for e in events if (e["status"] or 0) >= 500]
        if failed and rule_id in INJECTIONS:
            return "suspected_success", raised, f"공격 문자열을 보낸 요청에 서버 오류({failed[0]})가 났어요. 입력값이 코드 안쪽까지 들어갔을 수 있어요."
        usual = past.sizes(*paths) if sizes and len(paths) == 1 else []
        if len(usual) >= MIN_USUAL:
            typical = max(median(usual), 1)
            if max(sizes) >= BIGGER * typical and max(sizes) - typical >= MIN_GROWTH:
                return "suspected_success", raised, f"응답이 평소 이 경로보다 {max(sizes) / typical:.0f}배 커요. 데이터가 나갔을 수 있어요."
        if rule_id == "log-path-traversal" and sizes:
            if not set(sizes) <= set(usual) | set(past.sizes("/")):
                compared = "응답 크기가 평소와 달라요" if usual else "비교할 평소 응답은 아직 없어요"
                return "suspected_success", raised, f"파일을 읽으려는 요청에 서버가 성공(200)으로 답했어요. {compared}."
    seen = sorted({str(e["status"]) for e in events if e["status"]})
    return "attempt", severity, "시도만 봤어요. " + (
        f"응답 코드({', '.join(seen)})만으로는 성공했는지 알 수 없어요." if seen else "성공했는지는 이 로그로 알 수 없어요.")


def _line(event) -> str:
    extra = event["extra"]
    if event["kind"] == "auth":
        return f"{extra.get('result')} {extra.get('user')} ({extra.get('method') or '-'})"
    text = f"{event['method'] or ''} {event['path'] or ''}{'?' + event['query'] if event['query'] else ''}".strip()[:300]
    if event["kind"] == "error":
        return f"{text} → {extra.get('message', '')[:200]}"
    rules = "".join(f" [{r['id']}] {r['message'][:80]}" for r in extra.get("rules", [])[:3])
    size = f" · {event['bytes']:,}바이트" if event["bytes"] is not None else ""
    return f"{text} → {event['status'] or '-'}{size}{rules}"


def samples(events: list[dict]) -> list[dict]:
    """최대 3개. 처음 3줄이 아니라 응답이 다른 것부터: 성공(2xx) · 서버 오류(5xx) · 가장 큰 응답 · 나머지 응답 코드 · 다른 요청."""
    order = [next((e for e in events if _ok(e)), None), next((e for e in events if (e["status"] or 0) >= 500), None),
             max((e for e in events if e["bytes"]), key=lambda e: e["bytes"], default=None)]
    statuses = {}
    for event in events:
        statuses.setdefault(event["status"], event)
    order += [*statuses.values(), *events]
    picked, lines = [], set()
    for event in order:
        if event is not None and len(picked) < 3 and _line(event) not in lines:
            picked.append(event)
            lines.add(_line(event))
    return [{"ts": e["ts"], "line": _line(e)} for e in sorted(picked, key=lambda e: e["ts"])]


def grouped(site_id: str, events: list[dict], past: Past, *, since_hour: str = "", disabled=frozenset()) -> dict[str, tuple]:
    """알림 id → (rule_id, ip, path, 그 알림에 든 이벤트들)."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    paths: dict[tuple, set] = defaultdict(set)
    mine = [e for e in events if not e["extra"].get("own")]      # We-Scope 자신의 로그인·사이트 점검은 공격이 아니다
    for rule_id, event, ip, path in sorted(_hits(mine, past), key=lambda hit: hit[1]["ts"]):
        hour = event["ts"][:13]
        if hour < since_hour or rule_id in disabled:
            continue
        seen = paths[rule_id, ip, hour]
        if path not in seen and len(seen) >= MAX_PATHS:
            path = None
        seen.add(path)
        groups[rule_id, ip, path, hour].append(event)
    found = {}
    for (rule_id, ip, path, hour), group in groups.items():
        key = "|".join([site_id, rule_id, ip or "", path or "", hour])
        if path is None and len({e["path"] for e in group}) == 1:
            path = group[0]["path"]       # 개수 규칙도 한 경로에만 몰렸으면 그 경로를 알린다 (로그인·AI 호출 → 코드 위치)
        found[hashlib.sha256(key.encode()).hexdigest()[:16]] = rule_id, ip, path, group
    return found


def detect(site_id: str, events: list[dict], past: Past, *, since_hour: str = "", disabled=frozenset()) -> list[dict]:
    """since_hour("2026-12-15T02") 이후 시간대의 알림. events는 그보다 1시간 앞부터 시각 순으로 (개수 규칙이 앞을 보게)."""
    alerts = []
    for alert_id, (rule_id, ip, path, group) in grouped(site_id, events, past, since_hour=since_hour, disabled=disabled).items():
        verdict, severity, reason = judge(rule_id, group, past)
        methods = {"GET" if e["method"] == "HEAD" else e["method"] for e in group}
        statuses = defaultdict(int)
        for event in group:
            if event["status"]:
                statuses[str(event["status"])] += 1
        alerts.append({
            "id": alert_id, "rule_id": rule_id, "severity": severity,
            "verdict": verdict, "verdict_reason_ko": reason, "ip": ip, "path": path,
            "method": group[0]["method"] if path and len(methods) == 1 else None, "first_seen": group[0]["ts"], "last_seen": group[-1]["ts"],
            "count": sum(map(_weight, group)),
            "observed": {"source": group[0]["kind"], "samples": samples(group), "statuses": dict(statuses),
                         "bytes": max((e["bytes"] for e in group if e["bytes"]), default=None)}})
    return alerts
