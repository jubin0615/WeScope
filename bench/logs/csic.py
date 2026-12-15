"""CSIC 2010 HTTP 데이터셋을 접근 로그로 바꿔 We-Scope 로그 규칙의 탐지율·오탐률을 잰다.

    python bench/logs/csic.py <데이터 폴더>     → bench/logs/csic.json

데이터는 저장소에 넣지 않는다 (받는 곳과 조건은 REPORT.md). 요청 원문을 nginx combined 한 줄로 바꿔서
제품과 같은 길(parse.access → Sigma 규칙)로 넣는다. 접근 로그에 없는 본문·쿠키는 그대로 빠진다.
"""
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from wescope.logs import parse, sigma

FILES = {"normal": ("normalTrafficTraining.txt", "normalTrafficTest.txt"), "anomalous": ("anomalousTrafficTest.txt",)}
_START = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS) (\S.*) HTTP/1\.[01]$", re.M)
START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def requests(text: str) -> list[dict]:
    """[{method, target, ua, body}] — target은 호스트를 뗀 경로?쿼리."""
    marks = list(_START.finditer(text))
    found = []
    for mark, end in zip(marks, [m.start() for m in marks[1:]] + [len(text)]):
        head, _, body = text[mark.end():end].partition("\n\n")
        ua = re.search(r"^User-Agent: (.*)$", head, re.M)
        found.append({"method": mark[1], "target": re.sub(r"^https?://[^/]+", "", mark[2]) or "/", "ua": ua[1] if ua else "-",
                      "body": body.strip()})
    return found


def escape(value: str) -> str:
    """nginx가 접근 로그에 적는 방식: 따옴표·역슬래시·제어 문자·ASCII 밖의 바이트를 \\xHH로."""
    return "".join(chr(b) if 32 <= b < 127 and b not in b'"\\' else f"\\x{b:02X}" for b in value.encode("utf-8"))


def line(request: dict, n: int = 0, gap: float = 1.0, start: datetime = START) -> str:
    # 응답이 데이터에 없어 상태·크기는 200·0으로 둔다 → 판정(성공 의심)은 이 벤치로 재지 않는다
    when = (start + timedelta(seconds=int(n * gap))).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (f'10.0.{n % 200}.1 - - [{when}] "{request["method"]} {escape(request["target"])} HTTP/1.1" 200 0 "-" '
            f'"{escape(request["ua"])}"')


def matched(request: dict) -> set[str]:
    """이 요청 하나로 걸리는 규칙. 개수 규칙은 IP·시각이 만들어 낸 값이라 빼고 잰다."""
    event = asdict(parse.access(line(request), "bench"))
    return {r.id for r in sigma.rules() if r.kind == "access" and r.gte is None and r.matches(event)}


def with_body(request: dict) -> dict:
    """본문까지 보인다면: 본문을 쿼리에 붙인 같은 요청 (지금 규칙이 본문을 봤을 때의 상한)."""
    joined = "&".join(filter(None, [request["target"].partition("?")[2], request["body"]]))
    return {**request, "target": request["target"].partition("?")[0] + ("?" + re.sub(r"\s", "+", joined) if joined else "")}


def measure(found: list[dict], normal_paths: set[str]) -> dict:
    groups = {"all": found, "get": [r for r in found if r["method"] == "GET"], "post": [r for r in found if r["method"] == "POST"],
              "known_path": [r for r in found if r["target"].partition("?")[0] in normal_paths],
              "new_path": [r for r in found if r["target"].partition("?")[0] not in normal_paths]}
    hits = {id(r): matched(r) for r in found}
    return {"groups": {name: {"requests": len(rs), "detected": sum(bool(hits[id(r)]) for r in rs),
                              "detected_if_body_visible": sum(bool(matched(with_body(r))) for r in rs)} for name, rs in groups.items()},
            "rules": dict(Counter(rule for found_rules in hits.values() for rule in found_rules).most_common())}


def speed(found: list[dict], lines: int = 100_000) -> dict:
    """하루치 로그 10만 줄을 실제 가져오기·저장·탐지 과정에 넣는 시간 (네트워크 없이 로컬 파일)."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        os.environ["WESCOPE_HOME"] = folder + "/home"
        from wescope import scan
        from wescope.live.http import LiveError
        from wescope.collector.snapshot import Target
        from wescope.logs.source import LocalSource
        from wescope.store import history
        (Path(folder) / "app").mkdir()
        repo = history.add_repo(Target("folder", folder + "/app"))["id"]
        history.save_site(repo, "http://127.0.0.1/", {"host": "h", "port": 22, "user": "u", "key_path": None},
                          [{"kind": "access", "path": "/access.log"}], None)
        log, source = Path(folder) / "access.log", LocalSource(folder)

        class Offline:                                       # 첫 화면을 요청하지 않는다
            base_url = ""

            def get(self, *_, **__):
                raise LiveError("bench")
        first = line(found[0]) + "\n"
        log.write_text(first, "utf-8", newline="\n")
        scan.pull_logs(repo, source=source, http=Offline())  # 커서를 만들어 둔다 (첫 회차는 끝 1MB만 읽어서)
        start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=24)     # 14일 보관에 걸리지 않게
        log.write_text(first + "".join(line(found[n % len(found)], n, 86400 / lines, start) + "\n" for n in range(lines)), "utf-8", newline="\n")
        started, total, rounds = time.perf_counter(), 0, 0
        while new := scan.pull_logs(repo, source=source, http=Offline()).summary["new"]:
            total, rounds = total + new, rounds + 1
        assert total == lines, f"{lines}줄 중 {total}줄만 들어갔어요"
        return {"lines": total, "rounds": rounds, "megabytes": round(log.stat().st_size / 1e6, 1),
                "seconds": round(time.perf_counter() - started, 1)}


def main(folder: str):
    data = {kind: [r for name in names for r in requests((Path(folder) / name).read_text("utf-8", "replace").replace("\r\n", "\n"))]
            for kind, names in FILES.items()}
    normal_paths = {r["target"].partition("?")[0] for r in data["normal"]}
    result = {kind: measure(found, normal_paths) for kind, found in data.items()}
    result["speed"] = speed(data["normal"])
    (Path(__file__).parent / "csic.json").write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", "utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
