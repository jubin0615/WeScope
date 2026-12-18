"""run_scan(): 파이프라인 조립. 서버 작업 큐·hook·테스트가 모두 이 함수를 부른다.

엔진은 저장소(store)·설정 파일을 모른다. 직전 결과·오탐 지문·꺼 둔 규칙은 scan_repo()가 store에서 읽어 넘긴다.
검사에는 ChatGPT를 쓰지 않는다. 수정안은 사용자가 대시보드에서 누를 때만 fix_group()이 만든다.
llm은 탐지기를 모르므로 수정안 재검사 함수(_rescanner)를 여기서 넘긴다.
"""
import threading
from collections import defaultdict
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from functools import cache
from types import SimpleNamespace

from wescope.analyzers.registry import analyzers
from wescope.collector.context import collect
from wescope.collector.inventory import AppProfile
from wescope.collector.snapshot import Target
from wescope.engine.aggregate import aggregate
from wescope.engine.compare import compare
from wescope.engine.normalize import code_identity, fingerprint, normalize
from wescope.engine.runner import run_all
from wescope.live import run_checks
from wescope.live.deploy import page_hash
from wescope.live.http import USER_AGENT, LiveError, SiteHTTP
from wescope.logs.detect import Past, detect, grouped, is_attack
from wescope.logs.parse import mask_query
from wescope.logs.pull import pull_site
from wescope.logs.source import SourceError
from wescope.logs.ssh import SSHSource
from wescope.llm import fixer
from wescope.llm import client as llm_client
from wescope.llm.cache import Session
from wescope.llm.client import LLMError
from wescope.models.finding import RawHit
from wescope.models.scan_result import ScanResult
from wescope.store import history, results
from wescope.store.lock import scan_lock

# 진행 단계 (대시보드 상태 문장 자리에 표시). 검사: collect → analyze → organize → save, 수정안: fix → save
OWN_CHECKS = 5                        # 자기 요청으로 볼 최근 사이트 점검 수 (가져오기 사이에 점검이 여러 번 돌았을 때)
OWN_WINDOW = timedelta(minutes=2)     # 점검이 보낸 시각과 로그 시각의 차이 (PC·서버 시계 차이와 응답 시간)


def _quiet(stage: str):
    pass


def scan_repo(repo_id: str, *, trigger="manual", strict=False, scan_id=None, progress=_quiet) -> ScanResult:
    """연결한 저장소를 검사하고 저장한다: 직전 결과와 비교, 오탐·꺼 둔 규칙·제외 패턴 반영, 결과 JSON·이력 기록."""
    repo = history.get_repo(repo_id)
    if repo is None:
        raise KeyError(f"연결되지 않은 저장소: {repo_id}")
    target = Target(repo["kind"], repo["location"], repo["branch"], tuple(repo["excludes"]))
    with scan_lock():
        result = run_scan(target, previous=results.latest(repo_id), ignored=history.ignored(repo_id),
                          disabled=frozenset(repo["disabled_rules"]), trigger=trigger, strict=strict,
                          scan_id=scan_id, progress=progress)
        progress("save")
        results.save(result)
        history.record_scan(result)
        results.prune(result.repo, result.kind)
    return result


def check_site(repo_id: str, *, trigger="manual", scan_id=None, progress=_quiet, http=None) -> ScanResult:
    """프로젝트에 등록한 사이트를 점검하고 저장한다 (진행: check → organize → save). http는 테스트가 바꿔 끼운다."""
    repo, site = history.get_repo(repo_id), history.get_site(repo_id)
    if repo is None or site is None:
        raise KeyError("점검할 사이트를 먼저 등록하세요")
    http = http or SiteHTTP(site["url"])
    progress("check")
    hits, statuses, secrets = run_checks(http, frozenset(repo["disabled_rules"]))
    progress("organize")
    ctx = SimpleNamespace(source={"kind": "site", "url": site["url"], "commit": None, "requests": http.log},
                          secrets=secrets, profile=AppProfile(), routes=[], skipped={}, text=lambda path: None,
                          rule_languages={s.id: {s.id: {"*"}} for s in statuses})
    previous = results.latest(repo_id, "live", site["id"])
    if previous and previous.source.get("url") != site["url"]:
        previous = None             # 주소를 바꿨으면 다른 사이트: 예전 발견을 '고쳐짐'으로 만들지 않는다
    ran = {s.id for s in statuses if s.status == "ok"}   # 실패·건너뛴 점검의 예전 발견은 고쳐짐이 아니라 확인 불가
    findings = compare(normalize(hits, ctx), previous, set(), None, unchecked=lambda f: f.rule_id not in ran)
    result = aggregate(findings, statuses, ctx, ignored=history.ignored(repo_id), trigger=trigger, repo=repo_id,
                       baseline_scan=previous.scan_id if previous else None, scan_id=scan_id, kind="live",
                       site_id=site["id"])
    progress("save")
    with scan_lock():
        results.save(result)
        history.record_scan(result)
        results.prune(result.repo, result.kind)
    return result


def pull_logs(repo_id: str, *, trigger="manual", scan_id=None, progress=_quiet, source=None, http=None):
    """사이트 로그의 새 줄을 가져와 저장하고, 배포를 감지하고, 공격 시도를 찾는다 (진행: pull → deploy → detect).
    돌려주는 값의 summary는 사이트의 last_pull로도 남는다. deploy_changed면 작업 큐가 사이트 점검을 넣는다.
    접속 자체가 실패하면 그 사유를 last_pull에 남기고 SourceError를 그대로 올린다 (커서는 그대로 → 다음에 이어 읽기)."""
    site = history.get_site(repo_id)
    if site is None or not site["ssh"]:
        raise KeyError("SSH로 접속할 서버를 먼저 등록하세요")
    source = source or SSHSource(site["ssh"])
    summary = {"pulled_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "trigger": trigger, "error": None,
               "new": 0, "broken": 0, "files": [], "deploy": None, "deploy_changed": False, "alerts": 0}
    progress("pull")
    try:
        my_ip, sent = source.client_ip(), _sent_requests(repo_id, site["id"])
        unused = {}   # 로그 종류 → 아직 짝짓지 않은 점검 요청 (같은 요청이 접근 로그와 ModSecurity 로그에 한 번씩 남는다)

        def save(events, cursor, report):
            for event in events:
                if event.kind not in unused:
                    unused[event.kind] = {key: list(times) for key, times in sent.items()}
                if _is_own(event, my_ip, site["ssh"]["user"], unused[event.kind]):
                    event.extra["own"] = True
            history.save_log_batch(site["id"], [asdict(e) for e in events], cursor)
        reports = pull_site(source, site, history.log_cursors(site["id"]), save)
    except SourceError as error:
        summary["error"] = str(error)
        history.finish_pull(site["id"], summary, [log["path"] for log in site["logs"]])
        raise
    summary.update(new=sum(r.new for r in reports), broken=sum(r.broken for r in reports),
                   files=[asdict(r) for r in reports])
    progress("deploy")
    summary["deploy"], summary["deploy_changed"] = _detect_deploy(site, source, http)
    progress("detect")
    summary["alerts"] = len(detect_alerts(site, frozenset(history.get_repo(repo_id)["disabled_rules"])))
    history.finish_pull(site["id"], summary, [log["path"] for log in site["logs"]])
    return SimpleNamespace(summary=summary)


def _sent_requests(repo_id: str, site_id: str) -> dict[tuple, list[datetime]]:
    """최근 사이트 점검이 보낸 요청: (메서드, 경로, 로그에 적히는 모양의 쿼리) → 보낸 시각들.
    쿼리까지 맞춘다: 경로만 보면 점검이 연 `/`에 공격 쿼리를 붙인 요청도 자기 요청이 된다."""
    sent = defaultdict(list)
    checks = [s for s in history.scans(repo_id, limit=100, kind="live") if s["site_id"] == site_id][:OWN_CHECKS]
    for s in checks:
        try:
            result = results.load(repo_id, s["id"])
        except (OSError, ValueError):      # 결과 하나를 못 읽어도 로그 가져오기는 계속한다
            continue
        for r in result.source.get("requests", []) if result else []:
            try:
                path, _, query = r["path"].partition("?")
                sent[r["method"], path, mask_query(query)[:2000] or None].append(datetime.fromisoformat(r["at"]))
            except (KeyError, TypeError, AttributeError, ValueError):   # 모양이 깨진 기록 한 줄은 건너뛴다
                continue
    return sent


def _is_own(event, my_ip, user, sent=None) -> bool:
    """We-Scope가 남긴 줄인가: 이 PC의 IP에서 온 로그 가져오기 로그인·사이트 점검 요청. IP까지 봐서 이름만 흉내 낸 공격은 남는다.
    점검 요청은 SSH와 다른 IP로 나갈 수 있어서(배스천·VPN·IPv6·CDN) 점검이 보낸 경로·시각과도 맞춰 본다.
    sent에서 짝지은 요청은 지운다: 점검 요청 하나는 로그 한 줄만 가린다 (흉내 낸 같은 요청을 여러 번 보내면 나머지는 남는다)."""
    if my_ip and event.ip == my_ip and (
            event.ua == USER_AGENT or event.extra.get("result") == "accepted" and event.extra.get("user") == user):
        return True
    if event.ua != USER_AGENT or not sent:
        return False
    times, ts = sent.get((event.method, event.path, event.query), []), datetime.fromisoformat(event.ts)
    near = next((i for i, at in enumerate(times) if abs(ts - at) <= OWN_WINDOW), None)
    if near is None:
        return False
    times.pop(near)
    return True


def detect_alerts(site: dict, disabled=frozenset()) -> list[str]:
    """새 이벤트가 든 시간대부터 알림을 다시 계산한다. 새로 생긴 알림 id를 돌려준다.
    1시간 앞까지 다시 내는 이유: 개수 규칙은 앞 시간대의 줄과 합쳐져야 조건을 채울 수 있다."""
    oldest = history.oldest_undetected(site["id"])
    if oldest is None:
        return []
    start = datetime.fromisoformat(oldest).replace(minute=0, second=0) - timedelta(hours=1)
    events = history.events_since(site["id"], (start - timedelta(hours=1)).isoformat(timespec="seconds"))
    alerts = detect(site["id"], events, _past(site["id"]), since_hour=start.isoformat()[:13], disabled=disabled)
    return history.save_alerts(site["id"], alerts)


def _past(site_id: str) -> Past:
    sizes = cache(lambda path: [e["bytes"] for e in history.ok_responses(site_id, path) if not is_attack(e)])
    return Past(sizes, history.first_logins(site_id), history.learned_until(site_id), history.errors_by_hour(site_id))


def alert_events(alert: dict) -> list[dict]:
    """[이 알림의 요청 전체 보기]: 알림에 든 로그 줄을 시각 순으로. 알림을 만들 때와 같은 계산으로 다시 찾는다.
    앞뒤 한 시간씩 더 읽는다: 정각에 걸친 개수 규칙은 다음 시간대의 줄까지 합쳐져야 조건을 채운다 (timespan은 1시간 이하)."""
    hour = datetime.fromisoformat(alert["first_seen"]).replace(minute=0, second=0)
    events = history.events_since(alert["site_id"], (hour - timedelta(hours=1)).isoformat(), (hour + timedelta(hours=2)).isoformat())
    found = grouped(alert["site_id"], events, _past(alert["site_id"]), since_hour=hour.isoformat()[:13])
    return found[alert["id"]][3] if alert["id"] in found else []


def _detect_deploy(site, source, http):
    """배포 커밋(SSH)과 첫 화면 지문. 둘 중 하나라도 직전 기록과 달라지면 새 배포. 처음엔 기록만 한다."""
    commit = None
    if site["deploy"]:
        try:
            commit = source.deploy_commit(site["deploy"])
        except SourceError:
            pass
    try:
        page = page_hash(http or SiteHTTP(site["url"], limit=2))
    except LiveError:
        page = None
    last = history.last_deploy(site["id"])
    if last is None:
        return (history.add_deploy(site["id"], commit, page) if commit or page else None), False
    pairs = ((commit, last["commit"]), (page, last["page_hash"]))
    changed = any(new is not None and old is not None and new != old for new, old in pairs)
    learned = any(new is not None and old is None for new, old in pairs)   # 전에 몰랐던 값을 처음 알게 됨
    if changed or learned:   # 잠깐 못 읽은 값(None)은 기록하지 않는다: 사이트가 잠시 내려가도 배포로 보지 않게
        return history.add_deploy(site["id"], commit or last["commit"], page or last["page_hash"]), changed
    return last, False


def run_scan(target: Target, *, previous: ScanResult | None = None, ignored=frozenset(), disabled=frozenset(),
             trigger="manual", strict=False, scan_id=None, progress=_quiet) -> ScanResult:
    """저장 없이 검사만 한다 (테스트·수정안 검증용)."""
    progress("collect")
    with collect(target) as ctx:
        progress("analyze")
        hits, statuses = run_all(ctx, analyzers(), strict=strict)
        progress("organize")
        findings = normalize(hits, ctx)

        def unchecked(old):   # 값이 실행할 때 정해지는 쿠키 설정은 사라져도 고쳐짐이 아니라 확인 불가
            return (old.rule_id == "config-cookie-flags" and old.location.line > 0
                    and (old.location.file, old.extra.get("kind")) in ctx.uncertain_settings)

        findings = compare(findings, previous, ctx.partial_files, ctx.source.get("commit"), ctx.excluded, unchecked=unchecked)
        return aggregate(findings, statuses, ctx, ignored=ignored, disabled=disabled, trigger=trigger,
                         repo=target.repo_id, baseline_scan=previous.scan_id if previous else None, scan_id=scan_id)


def fix_group(repo_id: str, scan_id: str, rule_id: str, *, retry=False, progress=_quiet) -> ScanResult:
    """대시보드의 [수정안 만들기]·[다른 수정안]: 그 검사의 한 묶음에 수정안을 만들어 결과 JSON에 붙여 다시 저장한다.
    지금 파일 기준으로 만든다 (서버가 최신 검사에서만 받는다)."""
    client = llm_client.connected()
    if client is None:
        raise LLMError("ChatGPT에 연결하지 않았어요", "login")
    repo = history.get_repo(repo_id)
    result = results.load(repo_id, scan_id)
    ignored = history.ignored(repo_id)   # 오탐으로 표시한 위치는 다음 검사 전에도 고치라고 보내지 않는다
    group = next((g for g in fixer.groups(result.findings, skip=lambda f: f.fingerprint in ignored)
                  if g[0].rule_id == rule_id), None)
    if repo is None or group is None:
        raise KeyError(f"수정할 위험 후보가 없어요: {rule_id}")
    # 오탐 표시로 대표 발견이 바뀌었을 수 있다: 이전 수정안은 그 규칙의 어느 발견에 있든 찾아 넘기고, 새 수정안 하나만 남긴다
    same = [f for f in result.findings if f.rule_id == rule_id]
    previous = next((f.fix for f in same if f.fix), None)
    rejected = previous["diff"] if retry and previous else None
    progress("fix")
    with collect(Target(repo["kind"], repo["location"], repo["branch"], tuple(repo["excludes"]))) as ctx:
        # 보내기 전에 가릴 비밀값을 다시 찾는다. config도 약한 서명 키를 등록하므로 검사 때와 같은 값이 가려진다
        run_all(ctx, [a for a in analyzers() if a.id in ("secrets", "config")])
        if changed := _changed_since_scan(ctx, group):
            raise ValueError(f"검사한 뒤에 바뀐 파일이 있어요({', '.join(changed)}). 다시 검사한 뒤 수정안을 만드세요")
        rescan = _rescanner(result.analyzers, ctx.source["git"])
        fix = fixer.make_fix(Session(client), ctx, group, result.findings, rescan, rejected=rejected)
    for f in same:
        f.fix = fix if f is group[0] else None
    progress("save")
    with scan_lock():
        results.save(result)
    return result


def _changed_since_scan(ctx, group) -> list[str]:
    """검사 뒤에 바뀐 파일. 발견 줄의 지금 코드로 다시 만든 지문이 검사 때와 다르면 줄이 밀렸거나 코드가 바뀐 것이다:
    그대로 보내면 ChatGPT가 엉뚱한 줄을 고치고, 검증도 옛 줄 번호를 기준으로 한다. 파일 단위 발견(줄 0)은 줄을 쓰지 않는다.
    확인 불가(unknown)는 예전 검사에서 넘어온 발견이라 다시 검사해도 지문이 맞지 않으므로 보지 않는다 (막으면 영영 못 만든다)."""
    changed = set()
    for f in group:
        file, line = f.location.file, f.location.line
        if line <= 0 or f.change == "unknown":
            continue
        if not (ctx.root / file).is_file():   # 검사 뒤에 지운 파일
            changed.add(file)
            continue
        identity = code_identity(ctx, RawHit(f.rule_id, file, line, evidence=f.evidence))   # 줄이 없으면 검사 때처럼 증거로
        if suffix := f.extra.get("identity_suffix"):
            identity = f"{identity}|{suffix}"
        if fingerprint(f.rule_id, file, identity) != f.fingerprint:
            changed.add(file)
    return sorted(changed)


def _rescanner(statuses, git: bool):
    """수정안을 적용한 사본을 같은 탐지기로 다시 검사하는 함수 (llm.verify가 부른다).
    끝까지 돈(ok) 탐지기가 이번에 실패·일부만 돌면 그 id를 돌려준다. 값이 미확정인 쿠키 설정도 별도로 넘긴다.
    git: 원래 대상이 Git 저장소였는지. 사본에는 .git이 없어 넘기지 않으면 .gitignore 검사가 아예 돌지 않는다.
    shortcut: 하위 폴더 연결이면 루트 쪽 .gitignore를 사본에서 볼 수 없어 이미 막은 패턴도 빠졌다고 보고 partial이 될 수 있다."""
    finished = {s.id for s in statuses if s.status == "ok"}
    one_at_a_time = threading.Lock()   # 수정안은 동시에 만들지만, 사본 전체 재검사(Semgrep 포함)는 무거워 하나씩

    def rescan(folder):
        with one_at_a_time, collect(Target("folder", str(folder))) as ctx:
            ctx.source["git"] = git
            hits, after = run_all(ctx, analyzers())
            incomplete = sorted(s.id for s in after if s.id in finished and s.status != "ok")
            return normalize(hits, ctx), incomplete, ctx.uncertain_settings
    return rescan
