"""알림 ↔ 코드 연결 (RULES.md §10 대응표): 배포 커밋 → 검사 결과, 경로 → 라우트 → 핸들러 안의 코드 발견. 타임라인도 여기서 엮는다.

저장하지 않고 읽을 때마다 계산한다: 다시 검사하거나 오탐으로 표시하면 연결도 바로 바뀐다.
shortcut: 핸들러 함수 안의 발견만 잇는다. 핸들러가 부르는 다른 함수·템플릿은 호출 관계를 분석하게 되면 넓힌다.
"""
import re
from collections import defaultdict
from urllib.parse import unquote

from wescope.models.finding import SEVERITIES
from wescope.store import history, results

# 알림 → 앞에 세우는 코드 발견 (앞부분이 같으면 같은 종류: inject-xss는 inject-xss-template도)
SAME_KIND = {
    "log-sqli-attempt": ("inject-sql",), "modsec-sqli": ("inject-sql",),
    "log-xss-attempt": ("inject-xss",), "modsec-xss": ("inject-xss",),
    "log-path-traversal": ("inject-path",), "modsec-lfi": ("inject-path",),
    "log-cmd-injection": ("inject-command", "inject-code"), "modsec-rce": ("inject-command", "inject-code"),
    "log-app-error-after-attack": ("inject-",),
}
MAX_PATH = 500

_TOKEN = re.compile(
    r"(?P<group>\((?:\\.|[^()\\]|\((?:\\.|[^()\\])*\))*\)[?*+]?)"         # Django re_path의 (?P<pk>\d+)
    r"|<(?:(?P<converter>\w+)(?:\([^)]*\))?:)?\w+>"                          # Flask·Django <int:id>
    r"|\{\w+(?::(?P<type>[^{}]+))?\}"                                        # FastAPI {id} · {p:path}
    r"|(?P<param>:\w+(?:\((?:\\.|[^()\\])*\))?(?P<optional>[?*])?)"         # Express :id · :id? · :id(\d+)
    r"|(?P<star>\.?\*\w*|\.\+)"                                              # Express * · *rest, re_path .*
    r"|(?P<chars>(?:\\[dwDWsS]|\[[^\]]*\])(?:[*+?]|\{[\d,]+\})?)"            # re_path \d+ · [\w-]+
    r"|(?P<slash>/\?)|\\(?P<escaped>.)|(?P<text>.)", re.S)
STATIC, NUMBER, ANY, REST = range(4)      # 조각이 얼마나 구체적인가 (작을수록 먼저)


def route_pattern(route: dict) -> tuple[re.Pattern, tuple[int, ...]]:
    """라우트 경로 → (정규식, 조각마다의 구체성). 코드 속 정규식은 그대로 쓰지 않고 '한 조각'으로 바꾼다 (느린 정규식 방지)."""
    javascript = not route["file"].endswith(".py")
    path = re.sub(r"\{/:(\w+)\}", r"/:\1?", route["path"]) if javascript else route["path"]     # Express 5 {/:id}
    out, ranks = "", [STATIC]
    for m in _TOKEN.finditer("/" + path.strip("/")):
        if m["slash"] or m["text"] == "/":
            out += "/?" if m["slash"] else "/"
            ranks.append(STATIC)
            continue
        if m["escaped"] or m["text"]:
            out += re.escape(m["escaped"] or m["text"])
            continue
        convert = m["converter"] or m["type"]
        rank = REST if m["star"] or convert == "path" else NUMBER if convert == "int" else ANY
        piece = {REST: ".*", NUMBER: r"\d+", ANY: "[^/]+"}[rank]
        if m["optional"] and out.endswith("/"):                        # /users/:id? 는 /users도 받는다
            out, piece = out[:-1], f"(?:/{piece})?"
        out += piece
        ranks[-1] = max(ranks[-1], rank)
    prefix = ".*" if route["prefix_unknown"] else ""
    return re.compile(f"{prefix}{out.rstrip('/')}/?", re.I if javascript else 0), tuple(ranks[1:])


class Routes:
    """한 검사 결과의 라우트 목록에서 경로에 맞는 것 찾기."""

    def __init__(self, routes: list[dict]):
        self._routes = [(r, *route_pattern(r)) for r in routes]

    def match(self, path: str, method: str | None) -> dict | None:
        """이 요청을 처리하는 가장 구체적인 라우트. 그 메서드를 받지 않는 라우트는 실행되지 않으므로(405) 뺀다.
        method가 None이면(알림에 여러 메서드가 섞임) 경로만 보고, 함수가 여럿이면 고르지 않는다. 접두어를 모르는 라우트는 끝부분만 맞춰 보고 맨 나중에 쓴다.
        서로 다른 파일의 라우트가 똑같이 맞으면 어느 쪽인지 알 수 없으므로 잇지 않는다."""
        path = re.sub(r"/+", "/", "/" + unquote(path)[:MAX_PATH])
        method = "GET" if method == "HEAD" else method
        found = []
        for route, pattern, ranks in self._routes:
            if route["prefix_unknown"] and not re.search(r"\w", re.sub(_TOKEN, lambda m: m["text"] or "", route["path"])):
                continue                                                # 글자가 없는 끝부분(/<id>)은 무엇에나 맞는다
            listed = method is None or method in route["methods"]
            if (listed or route.get("methods_guessed")) and pattern.fullmatch(path):
                found.append(((route["prefix_unknown"], not listed, ranks), route))
        if not found:
            return None
        best = min(key for key, _ in found)
        tied = [route for key, route in found if key == best]
        same = {(r["file"], r["function"] if method is None else None) for r in tied}
        return tied[0] if len(same) == 1 else None


def _same_commit(a: str | None, b: str | None) -> bool:
    return bool(a and b) and (a.startswith(b) or b.startswith(a))       # 배포 파일에는 짧은 커밋이 적히기도 한다


def _pick_scan(repo_id: str, scans: list[dict], commit: str | None):
    """(검사 결과, version_match). 배포 커밋을 검사한 결과, 없으면 최신 검사. 라우트가 없는 예전 결과는 쓸 수 없다."""
    def usable(scan):
        result = results.load(repo_id, scan["id"])
        return result if result and "routes" in result.profile else None

    unsure = None
    for scan in scans:
        if _same_commit(scan["commit_sha"], commit) and (result := usable(scan)):
            if result.source.get("dirty") is False:
                return result, True
            unsure = unsure or result                                   # 커밋하지 않은 변경이 섞였거나 알 수 없다
    if unsure:
        return unsure, None
    result = usable(scans[0]) if scans else None
    return result, None if result is None or not (commit and result.commit) else False


def link_alerts(repo_id: str, alerts: list[dict]) -> list[dict]:
    """알림마다 scan_id · scan_commit · version_match · route · related를 붙인다 (ARCHITECTURE §4-2)."""
    scans, ignored = history.scans(repo_id, limit=500), history.ignored(repo_id)
    picked = {}
    linked = []
    for alert in alerts:
        commit = alert["deploy_commit"]
        if commit not in picked:
            result, match = _pick_scan(repo_id, scans, commit)
            picked[commit] = result, match, Routes(result.profile["routes"]) if result else None
        result, match, routes = picked[commit]
        route = routes.match(alert["path"], alert["method"]) if routes and alert["path"] else None
        linked.append({**alert, "scan_id": result.scan_id if result else None, "scan_commit": result.commit if result else None,
                       "version_match": match,
                       "route": {"file": route["file"], "line": route["line"], "function": route["function"],
                                 "label": f"{'/'.join(route['methods'])} {route['path']}",
                                 "prefix_unknown": route["prefix_unknown"]} if route else None,
                       "related": _related(alert["rule_id"], route, result, ignored) if route else []})
    return linked


def _related(rule_id: str, route: dict, result, ignored) -> list[dict]:
    """핸들러 안의 열린 코드 발견. 알림과 같은 종류를 앞에, 그다음 심한 순."""
    first, last = min(route["line"], route["span"][0]), route["span"][1]
    kinds = SAME_KIND.get(rule_id, ())
    found = [{"fingerprint": f.fingerprint, "rule_id": f.rule_id, "title_ko": f.title_ko, "severity": f.severity,
              "file": f.location.file, "line": f.location.line, "same_kind": bool(kinds) and f.rule_id.startswith(kinds)}
             for f in result.findings
             if f.status == "open" and f.change != "fixed" and f.fingerprint not in ignored
             and f.location.file == route["file"] and first <= f.location.line <= last]
    return sorted(found, key=lambda f: (not f["same_kind"], SEVERITIES.index(f["severity"]), f["line"]))


# ---------- 타임라인 ----------

def timeline(repo_id: str, site_id: str, titles: dict[str, str], limit: int = 100) -> list[dict]:
    """코드 검사 · 배포 · 사이트 점검 · 공격을 시각 순으로 (최근 것부터). 공격은 같은 IP의 한 시간을 한 줄로 묶는다."""
    items = [{"kind": kind, "ts": s["scanned_at"], "scan_id": s["id"], "commit": s["commit_sha"], "trigger": s["trigger"],
              "first": s["baseline"] is None, "new": s["summary"]["new"], "fixed": s["summary"]["fixed"],
              "severity": s["summary"]["severity"]}
             for kind, scans in (("scan", history.scans(repo_id, limit)), ("check", history.scans(repo_id, limit, "live")))
             for s in scans if kind == "scan" or s["site_id"] == site_id]
    items += [{"kind": "deploy", "ts": d["seen_at"], "commit": d["commit"], "first": i == 0}
              for i, d in enumerate(history.deploys(site_id))]
    bursts = defaultdict(list)
    for alert in history.list_alerts(site_id):
        if alert["status"] == "open" and alert["rule_id"] in titles:
            bursts[alert["ip"], alert["first_seen"][:13]].append(alert)
    for (ip, _), group in bursts.items():
        group.sort(key=lambda a: SEVERITIES.index(a["severity"]))
        items.append({"kind": "attack", "ts": max(a["last_seen"] for a in group), "ip": ip, "severity": group[0]["severity"],
                      "alerts": [a["id"] for a in group],
                      "titles": list(dict.fromkeys(titles[a["rule_id"]] for a in group))})
    return sorted(items, key=lambda i: i["ts"], reverse=True)[:limit]
