"""run_scan(): 파이프라인 조립. 서버 작업 큐·hook·테스트가 모두 이 함수를 부른다.

엔진은 저장소(store)·설정 파일을 모른다. 직전 결과·오탐 지문·꺼 둔 규칙은 scan_repo()가 store에서 읽어 넘긴다.
ChatGPT 보완 탐지(심층)는 compare 앞(새 발견도 직전 결과와 비교), 의심 확인 → 수정안은 compare 뒤·aggregate 앞
(ARCHITECTURE §2의 5·8번). 체인(6번)은 B8-4.
llm은 탐지기를 모르므로 수정안 재검사 함수(_rescanner)를 여기서 넘긴다.
"""
import copy
import hashlib
import threading

from wescope.analyzers.registry import analyzers
from wescope.collector.context import collect
from wescope.collector.snapshot import Target
from wescope.engine.aggregate import aggregate, new_scan_id
from wescope.engine.compare import compare
from wescope.engine.normalize import normalize, sort_key
from wescope.engine.runner import run_all
from wescope.llm import analyze, fixer, review
from wescope.llm import client as llm_client
from wescope.llm.cache import Session
from wescope.llm.client import LLMError
from wescope.models.scan_result import ScanResult
from wescope.store import config, history, results
from wescope.store.lock import scan_lock

# 진행 단계 (대시보드 상태 문장 자리에 표시): 파일 수집 → 정적 분석 → 정리 → ChatGPT 분석(연결했을 때) → 저장
STAGES = ("collect", "analyze", "organize", "ai", "save")


def _quiet(stage: str, **detail):
    pass


def _fix_inputs(ctx, findings):
    """수정안 검증의 기준 파일만 기록한다. 민감 파일은 내용을 읽지 않고 수집기가 본 상태만 기록한다."""
    paths = {f.location.file for f in findings if f.change not in {"unknown", "fixed"}}
    copied, present = set(ctx.files), set(ctx.all_files)
    inputs = {}
    for path in sorted(paths):
        state = (ctx.git_status or {}).get(path, "-")
        if path in copied:
            with (ctx.root / path).open("rb") as stream:
                content = hashlib.file_digest(stream, "sha256").hexdigest()
        else:
            content = "metadata" if path in present else "absent"
        inputs[path] = f"{state}:{content}"
    return inputs


def ai_client(trigger: str):
    """이번 검사에 쓸 ChatGPT. 설정에서 껐거나, 커밋 자동 검사인데 동의하지 않았거나, 로그인 전이면 None."""
    settings = config.load()
    if settings["ai_level"] == "off" or (trigger == "hook" and not settings["ai_on_hook"]):
        return None
    return llm_client.connected()


def scan_repo(repo_id: str, *, trigger="manual", strict=False, scan_id=None, progress=_quiet) -> ScanResult:
    """연결한 저장소를 검사하고 저장한다: 직전 결과와 비교, 오탐·꺼 둔 규칙·제외 패턴 반영, 결과 JSON·이력 기록."""
    repo = history.get_repo(repo_id)
    if repo is None:
        raise KeyError(f"연결되지 않은 저장소: {repo_id}")
    target = Target(repo["kind"], repo["location"], repo["branch"], tuple(repo["excludes"]))
    def save(result):
        results.save(result)
        history.record_scan(result)

    # ChatGPT를 쓰면 정적 결과를 먼저 저장한다: 대시보드가 ai 단계에서 바로 보여 주고, 끝나면(done) 같은 id로 덮어쓴 것을 다시 읽는다.
    # 서버 작업(progress를 넘김)일 때만: 서버 없이 도는 커밋 자동 검사는 끝을 알릴 작업이 없어, 그사이 연 화면이 같은 id의
    # 정적 결과에 머문다 (state의 latest_scan이 바뀌지 않음)
    tracked = progress is not _quiet
    with scan_lock():
        result = run_scan(target, previous=results.latest(repo_id), ignored=history.ignored(repo_id),
                          disabled=frozenset(repo["disabled_rules"]), trigger=trigger, strict=strict,
                          scan_id=scan_id, progress=progress, ai=ai_client(trigger),
                          ai_level=config.load()["ai_level"], on_static=save if tracked else None)
        progress("save")
        save(result)
    return result


def run_scan(target: Target, *, previous: ScanResult | None = None, ignored=frozenset(), disabled=frozenset(),
             trigger="manual", strict=False, scan_id=None, progress=_quiet, ai=None, ai_level="deep",
             on_static=None) -> ScanResult:
    """저장 없이 검사만 한다 (테스트·수정안 검증용). ai가 있으면 의심 발견을 확인하고 CRITICAL·HIGH 묶음에 수정안을 붙인다.
    on_static(결과): ai가 있을 때 ChatGPT 분석 전에 정적 검사만의 결과(같은 scan_id)로 한 번 부른다."""
    progress("collect")
    with collect(target) as ctx:
        progress("analyze")
        hits, statuses = run_all(ctx, analyzers(), strict=strict)
        progress("organize")
        findings = normalize(hits, ctx)
        run = analyze.Run(ai, ai_level) if ai is not None else None

        def unchecked(old):
            if old.source == "ai":
                return run is None or not run.saw(old.location.file, old.location.line)
            return (old.rule_id == "config-cookie-flags" and old.location.line > 0
                    and (old.location.file, old.extra.get("kind")) in ctx.uncertain_settings)

        if run is not None and on_static is not None:
            scan_id = scan_id or new_scan_id()      # 먼저 넘기는 결과와 최종 결과가 같은 id여야 덮어쓴다
            # ChatGPT 분석은 수 분 걸린다: 정적 결과를 먼저 넘겨 화면에 띄운다. 직전 AI 발견은 아직 확인 전이라 unknown.
            # aggregate·compare가 발견을 고치므로 사본으로 만든다
            early = compare(copy.deepcopy(findings), previous, ctx.partial_files, ctx.source.get("commit"), ctx.excluded,
                            unchecked=unchecked)
            ctx.source["fix_inputs"] = _fix_inputs(ctx, early)
            on_static(aggregate(early, statuses, ctx, ignored=ignored, disabled=disabled, trigger=trigger,
                                repo=target.repo_id, baseline_scan=previous.scan_id if previous else None,
                                scan_id=scan_id))
        if run is not None:
            progress("ai")
            ai_hits = run.review(findings, ctx, progress=progress)
            findings = sorted(findings + review.adopt(normalize(ai_hits, ctx)), key=sort_key)
        # 직전 AI 발견은 이번에 그 줄을 모델에 보냈을 때만 고쳐짐·그대로를 판단한다. 아니면 확인 불가
        findings = compare(findings, previous, ctx.partial_files, ctx.source.get("commit"), ctx.excluded,
                           unchecked=unchecked)
        summary = None
        if run is not None:
            progress("ai")
            summary = run.check_and_fix(findings, ctx, _rescanner(statuses, ctx.source["git"]), progress=progress,
                                        skip=lambda f: f.fingerprint in ignored or f.rule_id in disabled)
        ctx.source["fix_inputs"] = _fix_inputs(ctx, findings)
        result = aggregate(findings, statuses, ctx, ignored=ignored, disabled=disabled, trigger=trigger,
                           repo=target.repo_id, baseline_scan=previous.scan_id if previous else None, scan_id=scan_id)
        result.ai_coverage = run.coverage if run else []
        result.ai = summary
        return result


def fix_group(repo_id: str, scan_id: str, rule_id: str, *, retry=False, fingerprints=None, progress=_quiet) -> ScanResult:
    """대시보드의 [수정안 만들기]·[다른 수정안]: 그 검사의 한 묶음에 수정안을 만들어 결과 JSON에 붙여 다시 저장한다.
    지금 파일 기준으로 만든다 (서버가 최신 검사에서만 받는다)."""
    client = llm_client.connected()
    if client is None:
        raise LLMError("ChatGPT에 연결하지 않았어요", "login")
    repo = history.get_repo(repo_id)
    result = results.load(repo_id, scan_id)
    ignored = history.ignored(repo_id)   # 오탐으로 표시한 위치는 다음 검사 전에도 고치라고 보내지 않는다
    if repo is None or result is None:
        raise KeyError(f"수정할 위험 후보가 없어요: {rule_id}")
    if history.latest_scan_id(repo_id) != scan_id:
        raise ValueError("가장 최근 검사에서 다시 선택하세요")
    group = fixer.requested_group(result.findings, rule_id, ignored, fingerprints)
    selected = [f.fingerprint for f in group] if fingerprints is not None else None
    # 오탐 표시로 대표 발견이 바뀌었을 수 있다: 이전 수정안은 그 규칙의 어느 발견에 있든 찾아 넘기고, 새 수정안 하나만 남긴다
    same = [f for f in result.findings if f.rule_id == rule_id]
    previous = next((f.fix for f in same if f.fix), None)
    rejected = previous["diff"] if retry and previous and previous.get("selected_fingerprints") == selected else None
    progress("ai", task="fix", done=0, total=1)
    with collect(Target(repo["kind"], repo["location"], repo["branch"], tuple(repo["excludes"]))) as ctx:
        if selected is not None:
            baseline = result.source.get("fix_inputs", {})
            # 같은 규칙의 선택하지 않은 경고도 재검사 표의 비교 대상이다.
            if any(baseline.get(path) != value for path, value in _fix_inputs(ctx, same).items()):
                raise ValueError("검사 당시의 파일 상태를 확인할 수 없어요. 다시 스캔한 뒤 위치를 선택하세요")
        run_all(ctx, [a for a in analyzers() if a.id == "secrets"])   # 보내기 전에 가릴 비밀값을 다시 찾는다
        rescan = _rescanner(result.analyzers, ctx.source["git"])
        fix = fixer.make_fix(Session(client), ctx, group, result.findings, rescan, rejected=rejected,
                             selected_only=selected is not None)
    if selected is not None:
        fix["selected_fingerprints"] = selected
    for f in same:
        f.fix = fix if f is group[0] else None
    progress("save")
    with scan_lock():
        results.save(result)
    return result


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
