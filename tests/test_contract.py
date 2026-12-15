"""결과 JSON 형식 동결 (B6). tests/fixtures/results/*.json은 대시보드가 엔진 없이 화면을 만드는 기준이다.

형식을 바꿔야 하면: 문서(ARCHITECTURE §4) → schema_version → 샘플 재생성 순서로 바꾼다. 이 테스트가 깨지면 프론트도 깨진다.
키를 빼기만 하면 schema_version은 그대로 두고 from_json이 예전 키를 버린다 (예: ChatGPT 분석의 ai·ai_coverage·triage).
with-fix.json에는 예전 ChatGPT 보완 탐지 발견(source "ai")이 남아 있다: 저장된 예전 결과도 화면이 그대로 그려야 한다.
"""
import json
import re
from pathlib import Path

import pytest

from wescope.analyzers.secrets.patterns import PROVIDERS
from wescope.models.scan_result import SCHEMA_VERSION, ScanResult

SAMPLES = sorted((Path(__file__).parent / "fixtures" / "results").glob("*.json"))
TOP_LEVEL = ["scan_id", "scanned_at", "trigger", "source", "commit", "baseline_scan", "profile", "analyzers", "coverage",
             "owasp_coverage", "findings", "summary", "repo", "kind", "site_id", "schema_version"]
FINDING = ["rule_id", "category", "cwe", "owasp", "severity", "confidence", "title_ko", "tech_name_ko", "why_ko", "fix_ko",
           "avoid_ko", "fix_example", "limitations_ko", "location", "evidence", "fingerprint", "id", "owasp_ai", "source",
           "confidence_source", "scope", "extra", "change", "introduced_in", "status", "fix", "chain", "related"]


def test_samples_exist():
    assert {p.stem for p in SAMPLES} == {"first-scan", "rescan-new-fixed-dismissed", "secrets-git", "clean",
                                         "semgrep-skipped", "with-fix", "live-check"}


@pytest.mark.parametrize("path", SAMPLES, ids=lambda p: p.stem)
def test_sample_matches_current_schema(path):
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    assert data["schema_version"] == SCHEMA_VERSION
    assert list(data) == TOP_LEVEL
    for finding in data["findings"]:
        assert list(finding) == FINDING
    assert json.loads(ScanResult.from_json(text).to_json()) == data      # 읽고 다시 써도 같다
    for _, pattern, _ in PROVIDERS:
        assert not pattern.search(text), "샘플에 원문 형식의 비밀값이 있어요"
    assert not re.search(r"[A-Za-z]:\\\\Users|/tmp/|AppData", text), "샘플에 실제 PC 경로가 남았어요"


OBSERVED = ["method", "url", "status", "size", "signature_match", "headers"]


def test_live_sample_keeps_observation_apart_from_verdict():
    """사이트 점검 결과 (ARCHITECTURE §4-2): 관측(observed)과 판단(verdict)을 따로, 응답 본문은 없이."""
    data = json.loads((Path(__file__).parent / "fixtures/results/live-check.json").read_text("utf-8"))
    assert data["kind"] == "live" and data["site_id"] and data["commit"] is None
    for f in data["findings"]:
        assert f["source"] == "live" and f["location"]["line"] == 0 and f["rule_id"].startswith("live-")
        assert list(f["extra"]["observed"]) == OBSERVED
        assert f["extra"]["verdict"] in ("confirmed", "needs_review") and f["extra"]["verdict_reason_ko"]
        assert len(f["evidence"]) <= 200
    assert {r["code"] for r in data["owasp_coverage"]} >= {"A01:2025", "A02:2025"}


ROUTE = ["methods", "path", "file", "line", "span", "function", "prefix_unknown", "methods_guessed"]


def test_profile_routes_carry_location_but_no_code():
    """profile.routes: 알림 경로를 코드 위치로 잇는 라우트 목록. 핸들러 원문·가드는 싣지 않는다."""
    data = json.loads((Path(__file__).parent / "fixtures/results/first-scan.json").read_text("utf-8"))
    assert data["profile"]["routes"] and all(list(r) == ROUTE for r in data["profile"]["routes"])


def test_rescan_sample_covers_change_states():
    data = json.loads((Path(__file__).parent / "fixtures/results/rescan-new-fixed-dismissed.json").read_text("utf-8"))
    assert {f["change"] for f in data["findings"]} == {"new", "existing", "fixed"}
    assert {f["status"] for f in data["findings"]} == {"open", "dismissed"}
    assert data["baseline_scan"]


FIX = ["summary_ko", "diff", "files", "behavior_change_ko", "follow_ups", "new_dependencies", "test_hint_ko", "confidence",
       "verification", "checks", "attempts", "cache_key", "instruction_suspect"]


def test_fix_sample_matches_fixer_output_shape():
    """B8: 수정안(fix) 형식. llm/fixer.py가 만드는 키와 같아야 한다 (AI.md §3-3·§3-4)."""
    from wescope.llm import fixer
    data = json.loads((Path(__file__).parent / "fixtures/results/with-fix.json").read_text("utf-8"))
    fixes = [f["fix"] for f in data["findings"] if f["fix"]]
    assert {f["verification"] for f in fixes} == {"verified", "failed"}
    for fix in fixes:
        assert list(fix) == FIX and list(fix["checks"]) == ["apply", "syntax", "rescan", "reasons"]
    assert FIX[:8] == list(fixer._FIELDS)


def test_old_result_with_chatgpt_analysis_still_loads():
    """ChatGPT 분석(분류·리뷰)을 없애기 전에 저장한 결과도 읽힌다."""
    text = (Path(__file__).parent / "fixtures/results/with-fix.json").read_text("utf-8")
    old = json.loads(text)
    old["ai"], old["ai_coverage"] = {"level": "deep"}, [{"code": "AI-AUTHZ", "state": "reviewed", "findings": 0, "notes": []}]
    old["findings"][0]["triage"] = {"verdict": "confirmed"}
    assert json.loads(ScanResult.from_json(json.dumps(old)).to_json()) == json.loads(text)
