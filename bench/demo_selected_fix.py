"""FS-21 축소 표본으로 위치별 선택과 두 사본의 검증 결과를 재현한다."""
import argparse
from difflib import unified_diff
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory

from wescope.analyzers.config import ConfigAnalyzer
from wescope.collector.context import collect
from wescope.collector.snapshot import Target
from wescope.engine.normalize import normalize
from wescope.llm.guards import Redactor
from wescope.llm.verify import verify

SOURCE = '''from flask import Flask
app = Flask(__name__)

# FaultShop의 쿠키 설정 3줄을 같은 위치에 놓은 정적분석 표본.
# 선택할 두 속성은 FS-21, 가운데 속성은 FS-07이다.


app.config["SESSION_COOKIE_HTTPONLY"] = False
app.config["SESSION_COOKIE_SAMESITE"] = None
app.config["SESSION_COOKIE_SECURE"] = False
'''
DOC = Path(__file__).resolve().parents[1] / "docs/demos/selected-fix.html"
LABELS = {"resolved": "경고 해결", "unchanged": "기존 경고 유지", "changed": "선택 밖 변경",
          "remaining": "경고 남음", "unknown": "확인 불가"}
FLAGS = {"SESSION_COOKIE_HTTPONLY": "HttpOnly", "SESSION_COOKIE_SAMESITE": "SameSite",
         "SESSION_COOKIE_SECURE": "Secure"}


def scan(folder):
    with collect(Target("folder", str(folder))) as ctx:
        result = ConfigAnalyzer().run(ctx)
        return normalize(result.hits, ctx), ([] if result.status == "ok" else ["config"]), ctx.uncertain_settings


def cases():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        app = root / "app.py"
        app.write_text(SOURCE, encoding="utf-8")
        before, _, _ = scan(root)
        group = [f for f in before if f.location.line in (8, 10)]
        result = []
        for extra, expected in ((False, "verified"), (True, "partial")):
            revised = SOURCE.replace("= False", "= True")
            if extra:
                revised = revised.replace("= None", '= "Lax"')
            # git apply에는 문맥이 있는 표준 diff를 보낸다. 화면에서도 같은 diff를 보여 준다.
            diff = "".join(unified_diff(SOURCE.splitlines(True), revised.splitlines(True),
                                        "a/app.py", "b/app.py", n=1))
            checks = verify(root, diff, Redactor([]), group, before, scan, selected_only=True)
            rows = sorted(checks["selection"], key=lambda r: r["line"])
            assert checks["status"] == expected and app.read_text(encoding="utf-8") == SOURCE, checks
            assert [(r["line"], r["selected"], r["status"]) for r in rows] == [
                (8, True, "resolved"), (9, False, "changed" if extra else "unchanged"), (10, True, "resolved")]
            result.append((rows, diff, checks))
        return result


def render(cases):
    rows = []
    for first, second in zip(cases[0][0], cases[1][0], strict=True):
        cells = [f'<th scope="row">app.py · {first["line"]}행</th>',
                 f'<td>{FLAGS[first["kind"]]}</td>', f'<td>{"선택" if first["selected"] else "선택 안 함"}</td>']
        for item in (first, second):
            cells.append(f'<td class="{item["status"]}">{LABELS[item["status"]]}</td>')
        rows.append("<tr>" + "".join(cells) + "</tr>")
    panels = []
    for title, (_, diff, checks) in zip(("A · 선택한 두 줄 변경", "B · 9행도 변경"), cases, strict=True):
        lines = []
        for line in diff.splitlines():
            css = "meta" if line.startswith(("---", "+++", "@@")) else {"+": "add", "-": "del"}.get(line[:1], "")
            lines.append(f'<span class="{css}">{escape(line) or " "}</span>')
        verdict = "검증됨" if checks["status"] == "verified" else "부분 검증"
        notes = " ".join(checks["reasons"]) or "선택한 두 경고가 해결됐고 9행은 그대로입니다."
        panels.append(f'<section><h2>{title}</h2><p><strong>{verdict}</strong> · {escape(notes)}</p>'
                      f'<pre><code>{"".join(lines)}</code></pre></section>')
    return f"""<!doctype html><html lang="ko"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>WeScope · FS-21 수정안 검토</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#eef2f7;color:#1b293c;font:16px/1.55 system-ui,sans-serif}}
main{{max-width:1160px;margin:auto;padding:30px 22px}}header,section,.table{{background:white;border:1px solid #ccd6e2;border-radius:12px;padding:18px 20px}}
h1,h2,p{{margin:0 0 7px}}h1{{font-size:clamp(22px,3vw,34px)}}h2{{font-size:18px}}small,footer{{color:#445871}}
.table{{margin:12px 0;overflow:auto}}table{{width:100%;border-collapse:collapse;white-space:nowrap}}td,th{{padding:7px 12px;text-align:left;border-bottom:1px solid #dee5ef}}thead th{{font-size:14px}}
.resolved{{color:#146044}}.changed{{color:#9d3529;font-weight:bold}}.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}}
section{{min-width:0}}section p{{font-size:14px;min-height:42px}}pre{{overflow-x:auto;background:#162334;color:#e0e8f3;border-radius:7px;padding:10px;margin:6px 0 0;font:13px/1.55 ui-monospace,monospace}}
code span{{display:block}}.add{{color:#97e4b0}}.del{{color:#ffb6a7}}.meta{{color:#b3c3dc}}footer{{margin-top:12px;font-size:14px}}
@media(max-width:760px){{.grid{{grid-template-columns:1fr}}main{{padding:12px}}}}
</style><main><header><small>WeScope / FaultShop FS-21 / 사본 정적 재검사</small>
<h1>8행과 10행만 고치도록 요청했습니다</h1>
<p>같은 세 경고에서 HttpOnly와 Secure를 선택했습니다. 두 수정안의 차이는 선택하지 않은 9행을 그대로 두었는지입니다.</p></header>
<div class="table"><table aria-label="수정안별 재검사 결과"><thead><tr><th>소스 위치</th><th>속성</th><th>개발자 선택</th><th>수정안 A</th><th>수정안 B</th></tr></thead><tbody>
{"".join(rows)}</tbody></table></div><div class="grid">{"".join(panels)}</div>
<footer>재현 기록 · 축소 표본과 미리 작성한 diff 두 개를 WeScope 설정 분석기와 수정안 검증기로 검사했습니다. ChatGPT 호출과 앱 실행은 하지 않았습니다. 원본 코드는 유지됩니다.</footer></main></html>
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", action="store_true", help="대시보드에서 검사할 app.py 내용을 출력")
    args = parser.parse_args()
    if args.sample:
        print(SOURCE, end="")
    else:
        DOC.write_text(render(cases()), encoding="utf-8")
        print(DOC)
