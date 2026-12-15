"""사이트 점검 (v2 S2): 배포된 사이트에 GET·HEAD만 보내 응답을 본다. 결과 조립(지문·비교·저장)은 scan.check_site가 한다.

점검 하나가 실패해도 나머지는 돈다 (그 점검만 failed). 첫 화면을 못 받으면 점검 전체가 실패한다.
"""
import time

from wescope.collector.context import SecretRegistry
from wescope.live.checks import CHECKS, Probe, random_path
from wescope.live.http import LiveError, SiteHTTP
from wescope.models.scan_result import AnalyzerStatus
from wescope.taxonomy import catalog


def run_checks(http: SiteHTTP, disabled=frozenset()):
    """(RawHit 목록, AnalyzerStatus 목록, SecretRegistry). 점검 id = 규칙 id."""
    home = http.get(http.base_url)                     # LiveError면 점검 전체 실패
    if home.redirected_out:
        raise LiveError(f"첫 화면이 등록한 사이트 밖({home.redirected_out})으로 보내요. 실제 주소로 다시 등록하세요")
    probe = Probe(http, home, [http.get(random_path(), follow=False) for _ in range(2)], SecretRegistry())
    hits, statuses = [], []
    for rule_id, check in CHECKS:
        status = AnalyzerStatus(rule_id, [catalog.rule(rule_id)["category"]], ["*"], "ok")
        statuses.append(status)
        if rule_id in disabled:
            status.status, status.note = "skipped", "꺼 둔 규칙"
            continue
        started = time.monotonic()
        try:
            hits += check(probe)
        except LiveError as error:
            status.status, status.note = ("skipped" if "한도" in str(error) else "failed"), str(error)
        except Exception as error:   # 점검 코드의 실수가 다른 점검을 멈추지 않게
            status.status, status.note = "failed", f"{type(error).__name__}: {error}"
        status.elapsed = round(time.monotonic() - started, 2)
    return hits, statuses, probe.secrets
