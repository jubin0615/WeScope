"""apps.yml의 앱을 고정 커밋으로 받아 모두 검사·비교하고 results/SUMMARY.md 한 표로 모은다.

    python -I -X utf8 bench/all.py <앱 폴더>            → 받아 둔 앱을 다시 검사·비교
    python -I -X utf8 bench/all.py <앱 폴더> --fetch    → 없는 앱은 받고(고정 커밋), 있는 앱은 그 커밋으로 맞춘 뒤

<앱 폴더>는 이 저장소 밖에 둔다 (취약한 앱 코드를 We-Scope 저장소에 넣지 않는다). 앱은 받기만 하고 실행하지 않는다.
"""
import json
import subprocess
import sys
from pathlib import Path

import yaml

BENCH = Path(__file__).parent
sys.path.insert(0, str(BENCH))
import compare  # noqa: E402
import run  # noqa: E402


def fetch(app, folder: Path):
    if not folder.exists():
        subprocess.run(["git", "-c", "core.longpaths=true", "clone", "--quiet", "--filter=blob:none", "--no-checkout", app["repo"], str(folder)], check=True)
    subprocess.run(["git", "-C", str(folder), "fetch", "--quiet", "--depth", "1", "origin", app["commit"]], check=True)
    subprocess.run(["git", "-c", "core.longpaths=true", "-C", str(folder), "checkout", "--quiet", "--force", app["commit"]], check=True)


def head(folder: Path) -> str:
    return subprocess.run(["git", "-C", str(folder), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def dirty(folder: Path) -> list[str]:
    """고친 파일·추가 파일(ignore된 것 포함). 검사는 폴더의 지금 파일을 읽으므로 하나라도 있으면 고정 커밋의 결과가 아니다."""
    out = subprocess.run(["git", "-C", str(folder), "status", "--porcelain", "--ignored", "--untracked-files=all"],
                         capture_output=True, text=True, check=True).stdout
    return out.splitlines()


def coverage_row(app):
    """지원하지 않는 언어 앱: 검사 범위가 '검사함 · 미발견'(clean)이면 정직하지 않다."""
    data = json.loads((BENCH / "results" / f"{app['name']}.json").read_text(encoding="utf-8"))
    timing = json.loads((BENCH / "results" / f"{app['name']}.timing.json").read_text(encoding="utf-8"))
    states = data["coverage"]
    clean = sorted(code for group in ("ws", "owasp") for code, state in states[group].items() if state == "clean")
    return {"app": app["name"], "files": timing["files_scanned"], "elapsed_sec": timing["elapsed_sec"],
            "findings": len(data["findings"]), "languages": states["languages"], "clean_areas": clean}


def main(apps_dir: str, *flags):
    apps = yaml.safe_load((BENCH / "apps.yml").read_text(encoding="utf-8"))["apps"]
    root = Path(apps_dir).resolve()
    assert BENCH.parent.resolve() not in (root, *root.parents), "앱 폴더는 We-Scope 저장소 밖에 두세요"
    rows, coverage = [], []
    for app in apps:
        folder = root / app["name"]
        if "--fetch" in flags:
            fetch(app, folder)
        assert head(folder) == app["commit"], f"{app['name']}: 커밋이 apps.yml과 다름 ({head(folder)})"
        changes = dirty(folder)
        assert not changes, (f"{app['name']}: 고정 커밋과 다른 파일이 있어요 ({len(changes)}개, 예: {changes[0]}). "
                             f"`git -C {folder} checkout -- . && git -C {folder} clean -fdx`로 정리하세요")
        print(f"== {app['name']}", flush=True)
        run.main(str(folder), app["name"])
        if app.get("coverage_only"):
            coverage.append(coverage_row(app))
        else:
            rows.append({**compare.compare(app["name"], str(folder)), "stack": app["stack"]})
    (BENCH / "results" / "SUMMARY.md").write_text(render(rows, coverage), encoding="utf-8")
    print((BENCH / "results" / "SUMMARY.md").read_text(encoding="utf-8"))


def pct(value):
    return "-" if value is None else f"{value:.0%}"


def render(rows, coverage):
    out = ["# We-Scope 정적 검사 벤치마크 요약", "",
           "ChatGPT 분석 없이 정적 검사만. 탐지율 = 정답지의 '정적 탐지 가능' 항목 중 찾은 비율, "
           "정밀도 = (정답지 일치 + 정답지 밖 실제 문제) / (그것 + 오탐). 앱별 표는 results/<앱>.compare.md.", "",
           "| 앱 | 스택 | 파일 | 시간(초) | 정답지 항목 | 정적 탐지 가능 | 찾음 | 탐지율 | 발견 | 오탐 | 정밀도 |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['app']} | {r['stack']} | {r['files']} | {r['elapsed_sec']} | {r['items']} | {r['static_items']} | "
                   f"{r['static_found']} | {pct(r['recall'])} | {r['findings']} | {r['fp']} | {pct(r['precision'])} |")
    static = sum(r["static_items"] for r in rows)
    found = sum(r["static_found"] for r in rows)
    tp = sum(r["matched"] + r["real_outside"] for r in rows)
    fp = sum(r["fp"] for r in rows)
    out.append(f"| **합계** | | {sum(r['files'] for r in rows)} | {round(sum(r['elapsed_sec'] for r in rows), 1)} | "
               f"{sum(r['items'] for r in rows)} | {static} | {found} | **{pct(found / static)}** | "
               f"{sum(r['findings'] for r in rows)} | {fp} | **{pct(tp / (tp + fp))}** |")
    if coverage:
        out += ["", "## 지원하지 않는 언어 앱: 검사 범위가 정직한가", "",
                "| 앱 | 언어(파일 수) | 발견 | '검사함 · 미발견'으로 나온 영역 |", "|---|---|---|---|"]
        for c in coverage:
            langs = ", ".join(f"{k} {v}" for k, v in sorted(c["languages"].items(), key=lambda kv: -kv[1]))
            out.append(f"| {c['app']} | {langs} | {c['findings']} | {', '.join(c['clean_areas']) or '없음 ✓'} |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    main(*sys.argv[1:])
