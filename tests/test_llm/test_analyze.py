"""ChatGPT 단계의 속도: 요청을 동시에 보내도 결과 순서는 같고, 정적 결과를 먼저 넘긴다 (llm/analyze.py·scan.py)."""
import threading
import time

import pytest

from conftest import materialize
from fake_chatgpt import FakeChatGPT, answer
from wescope.collector.snapshot import Target
from wescope.llm import analyze
from wescope.llm.client import LLMError
from wescope.scan import run_scan


@pytest.fixture(autouse=True)
def no_semgrep(monkeypatch):
    monkeypatch.setattr("wescope.analyzers.semgrep.find_semgrep", lambda: None)


def test_requests_run_together_but_results_keep_order():
    running, peak, lock = 0, 0, threading.Lock()

    def work(item):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.05 * (8 - item))        # 뒤 항목이 먼저 끝나게
        with lock:
            running -= 1
        return item * 10

    applied, summary = [], {"error": None}
    assert analyze._each(range(8), "triage", work, lambda item, got: applied.append(got), summary, lambda *a, **k: None)
    assert applied == [item * 10 for item in range(8)]
    assert peak == analyze.CONCURRENCY


def test_limit_error_cancels_what_was_not_sent_yet():
    def work(item):
        if item == 1:
            time.sleep(0.05)
            raise LLMError("사용량 한도", "limit")
        time.sleep(0 if item == 0 else 0.5)
        return item

    applied, summary = [], {"error": None}
    going = analyze._each(range(8), "triage", work, lambda item, got: applied.append(got), summary, lambda *a, **k: None)
    assert not going and summary["error"]["kind"] == "limit"
    assert 0 in applied and 1 not in applied
    assert not {6, 7} & set(applied)         # 아직 보내지 않은 요청은 취소된다 (이미 받은 답은 쓴다)


def test_limit_error_stops_new_requests_even_behind_a_slow_one():
    started = []

    def work(item):
        started.append(item)
        if item == 1:
            raise LLMError("사용량 한도", "limit")
        time.sleep(0.3)                     # 앞 항목이 느려도 한도 오류를 기다리지 않고 알아채야 한다
        return item

    summary = {"error": None}
    going = analyze._each(range(20), "triage", work, lambda item, got: None, summary, lambda *a, **k: None)
    assert not going and summary["error"]["kind"] == "limit"
    assert len(started) <= analyze.CONCURRENCY + 1, started


def test_stop_reason_is_not_overwritten_by_a_later_ordinary_error():
    def work(item):
        if item == 0:
            time.sleep(0.05)                # 셋 다 이미 보낸 뒤에 한도 오류
            raise LLMError("사용량 한도", "limit")
        time.sleep(0.2)                     # 멈춘 뒤에 끝나는 요청
        if item == 1:
            raise LLMError("형식이 틀린 응답")
        raise ValueError("처리 실패")

    summary = {"error": None}
    assert not analyze._each(range(3), "triage", work, lambda item, got: None, summary, lambda *a, **k: None)
    assert summary["error"]["kind"] == "limit"     # 화면이 보여 줄 '왜 멈췄는지'가 남는다


def test_static_result_comes_first_with_the_same_scan_id(tmp_path):
    root = materialize("vuln_flask", tmp_path)[0]
    fake = FakeChatGPT(lambda p: answer("고칠 수 없어요"))
    early = []
    final = run_scan(Target("folder", str(root)), ai=fake, scan_id="S-1", on_static=early.append)
    assert len(early) == 1
    first = early[0]
    assert first.scan_id == final.scan_id == "S-1"
    assert first.ai is None and final.ai is not None
    assert {f.fingerprint for f in first.findings} == {f.fingerprint for f in final.findings}
    assert all(f.fix is None for f in first.findings)      # 먼저 넘긴 결과는 이후 분석에 바뀌지 않는다


def test_no_early_result_without_chatgpt(tmp_path):
    root = materialize("vuln_flask", tmp_path)[0]
    early = []
    run_scan(Target("folder", str(root)), on_static=early.append)
    assert early == []
