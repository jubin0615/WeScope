"""검사 중 ChatGPT 단계 (ARCHITECTURE §2): 보완 탐지(④, 심층만) → [엔진의 비교] → 의심 확인(③) → 수정안(①).

한 Session으로 요청 수·캐시 적중을 함께 센다. 로그인·자격·한도 문제(login·plan·limit)가 나면 다음 요청도 실패하므로
남은 일을 모두 멈추고, 그때까지의 결과는 둔다. 그 밖의 오류(error)는 그 항목만 건너뛴다.
"""
import threading
from concurrent.futures import ThreadPoolExecutor

from wescope.llm import fixer, review, triage
from wescope.llm.cache import Session
from wescope.llm.client import LLMError
from wescope.llm.guards import Redactor


CONCURRENCY = 3    # 동시에 보내는 요청 수 (AI.md §7). 많으면 구독 사용량 한도(429)에 걸리기 쉽다
_SKIPPED = object()   # 멈춘 뒤라 보내지 않은 항목


def _each(items, task, work, apply, summary, progress) -> bool:
    """items마다 work(item)를 CONCURRENCY개씩 동시에 하고, 그 결과로 apply(item, 결과)를 items 순서대로 한다.
    work는 요청과 그 항목만의 처리, apply는 여러 항목이 함께 쓰는 값(개수·발견 목록)을 바꾸는 일 — apply는 이 스레드에서만
    돌아 잠금이 필요 없고, 순서가 같아 결과도 같다. 멈춰야 하면 False. 하나가 실패해도 나머지는 계속한다."""
    going = True
    stop = threading.Event()

    def run(item):
        # 로그인·자격·한도 오류는 난 스레드에서 바로 알린다: 결과는 순서대로 읽으므로, 앞 요청이 느리면 거기서 알아챌 때까지
        # 대기열의 요청이 계속 나간다
        if stop.is_set():
            return _SKIPPED
        try:
            return work(item)
        except LLMError as error:
            if error.kind != "error":
                stop.set()
            raise

    progress("ai", task=task, done=0, total=len(items))
    with ThreadPoolExecutor(CONCURRENCY) as pool:
        futures = [pool.submit(run, item) for item in items]
        for done, (item, future) in enumerate(zip(items, futures), 1):
            if future.cancelled():
                continue
            try:
                result = future.result()
                if result is _SKIPPED:
                    continue
                apply(item, result)
            except LLMError as error:
                # 멈춘 뒤에 끝난 요청의 오류는 덮어쓰지 않는다: 화면이 보여 줄 '왜 멈췄는지'(로그인·구독·한도)가 남아야 한다
                if going:
                    summary["error"] = {"kind": error.kind, "message": str(error)}
                if error.kind != "error" and going:
                    # 로그인·자격·한도 문제면 다음 요청도 실패한다: 아직 안 보낸 것은 취소하고, 이미 받은 답은 그대로 쓴다
                    going = False
                    for rest in futures:
                        rest.cancel()
            except Exception as error:
                # 응답 형식을 놓친 곳이 있어도 이 항목만 실패로 남긴다. 검사가 통째로 멈추면 정적 결과도 저장되지 않고,
                # 그 응답은 캐시에 있어 다시 스캔해도 똑같이 멈춘다. 오류 종류 이름은 남겨 버그를 찾을 수 있게 한다
                if going:
                    summary["error"] = {"kind": "error", "message": f"ChatGPT 결과를 처리하지 못했어요 ({type(error).__name__})"}
            if going:
                progress("ai", task=task, done=done, total=len(items))
    return going


class Run:
    """한 검사의 ChatGPT 작업. 보완 탐지는 새 발견을 더하므로 엔진이 직전 결과와 비교(compare)하기 전에,
    의심 확인·수정안은 비교가 끝난 발견에 한다 (scan.run_scan이 순서를 잡는다). 한 Session으로 요청 수·캐시를 함께 센다."""

    def __init__(self, client, level: str):
        self.session = Session(client)
        self.level = level
        self.going = True
        self.reviewed: set[str] = set()          # 이번에 보완 탐지를 끝까지 한 대상 파일 (검사 범위 표)
        # 실제로 모델에 보낸 줄 {파일: 줄 번호들, 파일 전체면 None}. 직전 AI 발견을 '고쳐짐'으로 판단해도 되는 곳
        # (큰 파일은 발췌만 보내므로 파일 단위로 보면 모델이 못 본 발견까지 고쳐짐이 된다)
        self.seen: dict[str, set[int] | None] = {}
        self.coverage = []                       # 검사 범위 표의 AI 검토 행 (심층일 때만)
        self.summary = {"level": level, "model": None, "requests": 0, "cache_hits": 0, "review": None,
                        "triage": {"confirmed": 0, "protected": 0, "unclear": 0, "remaining": 0},
                        "fixes": {"verified": 0, "partial": 0, "failed": 0},
                        "budget_exceeded": False, "remaining_groups": 0, "error": None}

    def review(self, findings, ctx, *, progress=lambda *a, **k: None, limit: int | None = None) -> list:
        """보완 탐지 → 새 AI 발견 RawHit들. findings(정적 발견)에는 'ChatGPT도 지적' 근거를 붙일 수 있다."""
        if self.level != "deep":
            return []
        limit = review.AUTO_TARGETS if limit is None else limit
        candidates = review.targets(ctx)
        counts = self.summary["review"] = {"targets": 0, "found": 0, "merged": 0, "discarded": 0,
                                           "remaining": max(len(candidates) - limit, 0)}
        redactor = Redactor(ctx.secrets.values())
        hits = []

        def look(target):
            payload, suspects = review.review_payload(ctx, target, findings, redactor)
            answer, key = self.session.ask(review.INSTRUCTIONS, review.PROMPT_VERSION, payload, review.EFFORT,
                                           valid=review.well_formed)
            return payload, suspects, answer, key

        def adopt(target, asked):
            # 정적 발견에 'ChatGPT도 지적'을 붙이므로(여러 대상이 같은 발견을 볼 수 있음) 순서대로 여기서만 한다
            payload, suspects, answer, key = asked
            new, merged, dropped = review.check_answer(ctx, answer, {f["path"] for f in payload["files"]}, findings,
                                                       redactor, suspects, key)
            hits.extend(new)
            counts["found"] += len(new)
            counts["merged"] += merged
            counts["discarded"] += dropped
            counts["targets"] += 1
            self.reviewed.add(target["path"])
            for sent in payload["files"]:
                lines = review.sent_line_numbers(sent)
                old = self.seen.get(sent["path"], set())
                self.seen[sent["path"]] = None if lines is None or old is None else old | lines

        self.going = _each(candidates[:limit], "review", look, adopt, self.summary, progress)
        self.coverage = review.coverage(candidates, self.reviewed, hits)
        return hits

    def saw(self, path: str, line: int) -> bool:
        """이번 보완 탐지에서 그 줄을 모델에 보냈는가."""
        return path in self.seen and (self.seen[path] is None or line in self.seen[path])

    def check_and_fix(self, findings, ctx, rescan, *, skip=lambda f: False, progress=lambda *a, **k: None,
                      checks: int | None = None, groups: int | None = None) -> dict:
        """의심 확인 → 수정안. → 결과 JSON의 `ai` 요약. checks·groups: 스캔당 예산 (없으면 각 모듈의 AUTO_*)."""
        summary, session = self.summary, self.session
        checks = triage.AUTO_CHECKS if checks is None else checks
        groups = fixer.AUTO_GROUPS if groups is None else groups
        to_check = triage.targets(findings, skip)
        summary["triage"]["remaining"] = max(len(to_check) - checks, 0)

        # 확인·수정안은 자기 발견(묶음)만 바꾸므로 스레드에서 끝까지 하고, 개수만 순서대로 센다
        def count_verdict(finding, verdict):
            summary["triage"][verdict] += 1

        if self.going:
            self.going = _each(to_check[:checks], "triage", lambda f: triage.check(session, ctx, f), count_verdict,
                               summary, progress)

        # ChatGPT가 보호 코드를 찾은(오탐 제안) 발견에는 수정안을 만들지 않는다
        proposed = lambda f: skip(f) or (f.triage or {}).get("suggested") == "dismiss"
        candidates = [g for g in fixer.groups(findings, proposed) if g[0].severity in fixer.AUTO_SEVERITIES]
        summary["remaining_groups"] = max(len(candidates) - groups, 0)

        def attach(group, fix):
            group[0].fix = fix
            summary["fixes"][fix["verification"]] += 1

        if self.going:
            _each(candidates[:groups], "fix", lambda g: fixer.make_fix(session, ctx, g, findings, rescan), attach,
                  summary, progress)
        summary["budget_exceeded"] = bool(summary["triage"]["remaining"] or summary["remaining_groups"]
                                          or (summary["review"] or {}).get("remaining"))
        summary.update(session.stats, model=session.model)
        return summary
