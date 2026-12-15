"""사이트 점검 12종 (RULES.md §9). 점검 하나 = 함수 하나, RawHit 목록을 돌려준다.

관측과 판단을 나눈다: extra.observed는 보낸 요청과 받은 응답 그대로, extra.verdict는 그래서 내린 판단이다.
응답 코드 하나로 결론 내리지 않는다. 노출 파일은 내용 서명이 맞아야 confirmed, 없는 경로(기준선)와 같은 응답은 발견이 아니다.
응답 본문은 저장하지 않는다. 증거는 마스킹한 짧은 문장만 남긴다.
"""
import json
import re
import secrets as token
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from wescope.analyzers.secrets import patterns as P
from wescope.collector.context import SecretRegistry
from wescope.live.http import LiveError, Response, SiteHTTP
from wescope.models.finding import RawHit, Scope

CHECK_ORIGIN = "https://wescope-check.invalid"   # 존재할 수 없는 도메인 (.invalid는 예약됨)
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
_SCRIPT = re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.I)
_SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)\s*$", re.M)
_VERSION = re.compile(r"\d+\.\d+")


@dataclass
class Probe:
    """점검들이 함께 쓰는 것: 출구, 첫 화면, 없는 경로 기준선, 찾은 비밀값."""
    http: SiteHTTP
    home: Response
    baseline: list[Response]
    secrets: SecretRegistry
    scripts: dict[str, Response] | None = None
    scripts_error: LiveError | None = None

    def is_baseline(self, r: Response) -> bool:
        """없는 경로에 주는 응답과 같은 모양인가 (모든 경로에 첫 화면·200을 주는 SPA 대비)."""
        return any(r.status == b.status and _title(r) == _title(b) and abs(r.size - b.size) <= max(64, b.size // 10)
                   for b in self.baseline)

    def found(self, r: Response) -> bool:
        return r.status == 200 and not r.redirected_out and not self.is_baseline(r)


def _title(r: Response) -> bytes:
    m = _TITLE.search(r.body[:20_000])
    return m.group(1).strip() if m else b""


def _path(r: Response) -> str:
    parts = urlsplit(r.url)
    return parts.path + (f"?{parts.query}" if parts.query else "") or "/"


def hit(rule_id: str, r: Response, evidence: str, reason: str, *, verdict="confirmed", kind="", severity=None,
        headers=(), match=True, path=None) -> RawHit:
    """path: 발견 위치(지문에 들어감). 기본은 요청 경로. 매번 바뀌는 경로(무작위 기준선)는 고정 이름으로 넘긴다."""
    observed = {"method": "GET", "url": _path(r), "status": r.status, "size": r.size, "signature_match": match,
                "headers": {h: r.headers[h][:200] for h in headers if h in r.headers}}
    path = path or _path(r)
    return RawHit(rule_id, path, 0, evidence=evidence[:200], severity=severity, source="live", scope=Scope(route=f"GET {path}"),
                  confidence="Likely" if verdict == "confirmed" else "Potential",
                  extra={"kind": kind, "observed": observed, "verdict": verdict, "verdict_reason_ko": reason})


# ---------- 첫 화면만 보는 점검 ----------

def https_redirect(p: Probe) -> list[RawHit]:
    scheme, host = urlsplit(p.http.base_url).scheme, urlsplit(p.http.base_url).hostname
    if scheme == "http":
        return [hit("live-https-redirect", p.home, "http://로만 열려요", "등록한 주소가 HTTPS가 아니에요", kind="no-https")]
    hits = []
    if "strict-transport-security" not in p.home.headers:
        hits.append(hit("live-https-redirect", p.home, "Strict-Transport-Security 헤더 없음",
                        "HTTPS 응답에 HSTS 헤더가 없어요", kind="hsts", severity="LOW"))
    try:
        plain = p.http.get(f"http://{host}/", follow=False)
    except LiveError:
        return hits           # 80 포트가 닫혀 있으면 평문으로 열 수 없다 (문제 아님)
    location = plain.headers.get("location", "")
    if not (300 <= plain.status < 400 and location.startswith(f"https://{host}")):
        hits.append(hit("live-https-redirect", plain, f"http:// 요청에 {plain.status} 응답 (HTTPS로 보내지 않음)",
                        "평문 HTTP 요청을 HTTPS로 넘기지 않아요", kind="no-redirect", headers=("location",)))
    return hits


_HEADERS = [  # (kind, 있는지 확인, 심각도, 설명)
    ("content-security-policy", lambda h: "content-security-policy" in h, "MEDIUM", "Content-Security-Policy"),
    ("x-content-type-options", lambda h: h.get("x-content-type-options", "").lower() == "nosniff", "LOW",
     "X-Content-Type-Options: nosniff"),
    ("frame-ancestors", lambda h: "x-frame-options" in h or "frame-ancestors" in h.get("content-security-policy", ""),
     "MEDIUM", "X-Frame-Options 또는 CSP frame-ancestors"),
    ("referrer-policy", lambda h: "referrer-policy" in h, "LOW", "Referrer-Policy"),
]


def header_missing(p: Probe) -> list[RawHit]:
    if "html" not in p.home.headers.get("content-type", "html"):
        return []
    return [hit("live-header-missing", p.home, f"{label} 헤더 없음", "첫 화면 응답에 이 보안 헤더가 없어요",
                kind=kind, severity=severity)
            for kind, present, severity, label in _HEADERS if not present(p.home.headers)]


def version_exposed(p: Probe) -> list[RawHit]:
    return [hit("live-version-exposed", p.home, f"{name}: {p.home.headers[name]}", "응답 헤더에 서버 소프트웨어 버전이 보여요",
                kind=name, headers=(name,))
            for name in ("server", "x-powered-by") if _VERSION.search(p.home.headers.get(name, ""))]


def cookie_flags(p: Probe) -> list[RawHit]:
    https = urlsplit(p.http.base_url).scheme == "https"
    hits = []
    for cookie in p.home.cookies:
        name, *attrs = [part.strip() for part in cookie.split(";")]
        name = name.split("=", 1)[0]
        flags = {a.split("=", 1)[0].lower() for a in attrs}
        missing = [label for flag, label in (("secure", "Secure"), ("httponly", "HttpOnly"), ("samesite", "SameSite"))
                   if flag not in flags and (flag != "secure" or https)]
        if missing:
            hits.append(hit("live-cookie-flags", p.home, f"쿠키 {name}: {'·'.join(missing)} 없음",
                            "첫 화면이 내려준 Set-Cookie에 이 속성이 없어요", kind=name))
    return hits


def cors_reflect(p: Probe) -> list[RawHit]:
    r = p.http.get(p.http.base_url, headers={"Origin": CHECK_ORIGIN})
    allowed = r.headers.get("access-control-allow-origin", "")
    if allowed == CHECK_ORIGIN and r.headers.get("access-control-allow-credentials", "").lower() == "true":
        return [hit("live-cors-reflect", r, f"Origin: {CHECK_ORIGIN} → 그대로 허용 + 쿠키 허용",
                    "없는 도메인을 Origin으로 보냈는데 그대로 허용하고 인증 정보까지 허용해요",
                    headers=("access-control-allow-origin", "access-control-allow-credentials"))]
    return []


# ---------- 정해진 경로를 GET 하는 점검 ----------

def _env(body: bytes) -> list[str]:
    if body.lstrip()[:1] == b"<":
        return []
    return re.findall(r"^([A-Z][A-Z0-9_]{1,63})=", body.decode("utf-8", "replace"), re.M)


_FILES = [  # (경로, 서명 확인 → 증거 또는 None, 심각도)
    ("/.env", lambda b: (f"KEY= 줄 {len(k)}개: {', '.join(k[:3])} … (값은 저장하지 않음)" if (k := _env(b)) else None),
     "CRITICAL"),
    ("/.git/HEAD", lambda b: "Git 저장소의 HEAD 파일 (ref: …)" if re.match(rb"ref: refs/|[0-9a-f]{40}\s*$", b) else None,
     "CRITICAL"),
    ("/.git/config", lambda b: "Git 저장소의 설정 파일 ([core])" if b.lstrip().startswith(b"[core]") else None, "CRITICAL"),
    ("/.DS_Store", lambda b: "macOS 폴더 목록 파일 (파일 이름이 드러남)" if b[4:8] == b"Bud1" else None, "LOW"),
    ("/backup.zip", lambda b: "ZIP 압축 파일" if b.startswith(b"PK\x03\x04") else None, "HIGH"),
    ("/backup.sql", lambda b: "SQL 덤프 (CREATE TABLE·INSERT INTO)" if re.search(rb"CREATE TABLE|INSERT INTO", b[:200_000])
     else None, "HIGH"),
    ("/db.sql", lambda b: "SQL 덤프 (CREATE TABLE·INSERT INTO)" if re.search(rb"CREATE TABLE|INSERT INTO", b[:200_000])
     else None, "HIGH"),
]


def exposed_file(p: Probe) -> list[RawHit]:
    hits = []
    for path, signature, severity in _FILES:
        r = p.http.get(path, follow=False)
        if r.status == 200 and not p.is_baseline(r) and (evidence := signature(r.body)):
            hits.append(hit("live-exposed-file", r, evidence, "응답 내용이 이 파일의 형식과 맞아요 (내용 서명 일치)",
                            kind=path, severity=severity))
    return hits


def directory_listing(p: Probe) -> list[RawHit]:
    hits = []
    for r in [p.home] + [p.http.get(path) for path in ("/uploads/", "/static/", "/files/")]:
        if r.status == 200 and re.search(rb"<title>\s*Index of /|Directory listing for /", r.body[:5000], re.I):
            hits.append(hit("live-directory-listing", r, "폴더 안 파일 목록이 그대로 보여요",
                            "응답이 웹 서버의 자동 폴더 목록 화면이에요", kind=_path(r)))
    return hits


_DEBUG = [  # (서명, 설명)
    (rb"Werkzeug Debugger|The debugger caught an exception", "Flask(Werkzeug) 디버거 화면"),
    (rb"You(?:'|&#x27;|&#39;)re seeing this error because you have <code>DEBUG = True</code>", "Django DEBUG 화면"),
    (rb"Traceback \(most recent call last\)", "Python 스택 트레이스"),
    (rb"\n\s+at [\w.<>$]+ \((?:/|[A-Z]:\\)[^)]+\.js:\d+:\d+\)", "Node.js 스택 트레이스"),
    (rb"Whoops, looks like something went wrong|Action Controller: Exception caught", "프레임워크 오류 화면"),
]


def debug_page(p: Probe) -> list[RawHit]:
    for r in p.baseline:            # 없는 경로를 이미 요청했다: 그 응답을 본다 (요청을 더 보내지 않음)
        for signature, label in _DEBUG:
            if re.search(signature, r.body[:200_000]):
                return [hit("live-debug-page", r, f"없는 경로 요청에 {label}가 보여요",
                            "오류 응답에 디버그·스택 트레이스 화면의 서명이 있어요", kind="debug", path="/(없는 경로)")]
    return []


_DOCS = [
    ("/openapi.json", lambda r: _json_has(r.body, ("openapi", "swagger")), "OpenAPI 명세 JSON"),
    ("/swagger.json", lambda r: _json_has(r.body, ("openapi", "swagger")), "Swagger 명세 JSON"),
    ("/docs", lambda r: re.search(rb"swagger-ui|redoc", r.body[:50_000], re.I), "API 문서 화면 (Swagger UI·ReDoc)"),
    ("/swagger", lambda r: re.search(rb"swagger-ui", r.body[:50_000], re.I), "Swagger UI"),
    ("/graphql", lambda r: re.search(rb"graphiql|graphql-playground|Must provide query string|\"errors\"\s*:",
                                     r.body[:50_000], re.I), "GraphQL 엔드포인트"),
]


def _json_has(body: bytes, keys) -> bool:
    try:
        data = json.loads(body)
    except ValueError:
        return False
    return isinstance(data, dict) and any(k in data for k in keys)


def api_docs(p: Probe) -> list[RawHit]:
    hits = []
    for path, signature, label in _DOCS:
        r = p.http.get(path)
        # GraphQL은 쿼리 없는 GET에 400을 주는 게 보통이다
        if (r.status == 200 or (path == "/graphql" and r.status == 400)) and not r.redirected_out \
                and not p.is_baseline(r) and signature(r):
            hits.append(hit("live-api-docs", r, f"{label}가 로그인 없이 열려요", "응답이 API 문서·명세의 형식이에요", kind=path))
    return hits


def admin_path(p: Probe) -> list[RawHit]:
    r = p.http.get("/admin")
    if p.found(r) and not re.search(rb"type\s*=\s*[\"']?password", r.body[:100_000], re.I):
        return [hit("live-admin-path", r, "/admin이 로그인 화면 없이 200으로 열려요",
                    "응답 코드와 화면만 봤어요. 실제 관리 기능이 열리는지는 확인하지 않았어요", verdict="needs_review",
                    match=False)]
    return []


def _scripts(p: Probe) -> dict[str, Response]:
    """첫 화면이 부르는 같은 사이트 JS (최대 5개). 소스맵·번들 비밀값 점검이 함께 쓴다.
    상대 경로는 리다이렉트 뒤 실제 첫 화면 주소 기준으로 푼다. 모으다 실패하면 두 점검 모두 실패로 남긴다
    (반쯤 모은 목록으로 '정상'이라 하면 예전 발견이 고쳐짐으로 보인다)."""
    if p.scripts_error:
        raise p.scripts_error
    if p.scripts is None:
        found = {}
        try:
            for src in _SCRIPT.findall(p.home.text())[:5]:
                url = urljoin(p.home.url, src)
                if p.http.in_scope(url):
                    r = p.http.get(url)
                    if r.status == 200:
                        found[url] = r
        except LiveError as error:
            p.scripts_error = error
            raise
        p.scripts = found
    return p.scripts


def source_map(p: Probe) -> list[RawHit]:
    hits = []
    for url, script in list(_scripts(p).items())[:3]:
        ref = script.headers.get("sourcemap") or script.headers.get("x-sourcemap")
        if not ref and (m := _SOURCE_MAP.search(script.text()[-2000:])):
            ref = m.group(1)
        if not ref or ref.startswith("data:"):
            continue
        map_url = urljoin(script.url, ref)
        if not p.http.in_scope(map_url):
            continue
        r = p.http.get(map_url)
        if r.status == 200 and _json_has(r.body, ("mappings",)):
            hits.append(hit("live-source-map", r, "소스맵 파일이 열려요 (원본 소스 코드가 드러남)",
                            "응답이 소스맵 JSON(mappings) 형식이에요", kind=_path(r)))
    return hits


def bundle_secret(p: Probe) -> list[RawHit]:
    hits = []
    for url, script in _scripts(p).items():
        text = script.text()
        for kind, pattern, critical in P.PROVIDERS:
            for match in pattern.finditer(text):
                value = match.group(0)
                if P.is_placeholder(value) or (kind == "jwt" and P.jwt_role(value) == "anon"):
                    continue          # Supabase anon 키는 공개용
                masked = p.secrets.register(value)   # 원문은 메모리에만. 결과에는 마스킹한 값만 남는다
                hits.append(hit("live-bundle-secret", script, f"{kind} 키 {masked}", "브라우저가 받는 JS 파일 안에 키 형식의 값이 있어요",
                                kind=f"{kind}:{masked}",
                                severity="CRITICAL" if critical or kind in P.HIGH_PRIVILEGE else "HIGH"))
    return hits


# 실행 순서 = 결과의 검사기 목록 순서. rule_id가 곧 점검 id다
CHECKS = [("live-https-redirect", https_redirect), ("live-header-missing", header_missing),
          ("live-version-exposed", version_exposed), ("live-cookie-flags", cookie_flags),
          ("live-exposed-file", exposed_file), ("live-directory-listing", directory_listing),
          ("live-debug-page", debug_page), ("live-api-docs", api_docs), ("live-admin-path", admin_path),
          ("live-source-map", source_map), ("live-bundle-secret", bundle_secret), ("live-cors-reflect", cors_reflect)]


def random_path() -> str:
    return f"/wescope-{token.token_hex(6)}"
