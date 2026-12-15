"""로그 한 줄 → LogEvent (ARCHITECTURE §4-2). 종류: access(nginx·Apache combined) · error(nginx) · auth(sshd) · modsec(JSON).

있는 사실만 옮긴다. 판단은 S4 규칙이 한다. 쿼리의 토큰·비밀번호 같은 값은 가리고, ModSecurity 본문은 버린다.
깨진 줄은 None (pull이 개수만 센다). 관심 없는 줄(sshd의 다른 메시지)은 IGNORED.
"""
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode

IGNORED = object()

_ACCESS = re.compile(r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
                     r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?')
_REQUEST = re.compile(r"(?P<method>[A-Z]{3,10}) (?P<target>\S+)(?: HTTP/[\d.]+)?")
_ERROR = re.compile(r"(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] \d+#\d+: (?:\*\d+ )?(?P<message>.*)")
_ERROR_FIELD = re.compile(r', (client|server|request|upstream|host|referrer): (?:"([^"]*)"|([^",]*))')   # 따옴표 안의 쉼표는 값
_SYSLOG = re.compile(r"(?:(?P<old>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2})|(?P<iso>\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})))"
                     r" \S+ sshd(?:-session)?\[\d+\]: (?P<message>.*)")
_SSH = [
    ("failed", re.compile(r"Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")),
    ("accepted", re.compile(r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+)")),
    ("invalid_user", re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)")),
]
_ESCAPED = re.compile(r'\\(?:x([2-6][0-9A-Fa-f]|7[0-9A-Ea-e])|(["\\]))')   # nginx는 "를 \x22로, Apache는 \"로 적는다
_REPEATED = re.compile(r"message repeated (\d+) times: \[")      # rsyslog가 같은 줄을 합친 것
# 붙여 쓴 이름(PHPSESSID·userpass·authkey)도 가린다. 낱말 끝의 pass·sid는 비밀값으로 본다 (inside·passage는 아님)
_SECRET_PART = re.compile(r"passw|passphrase|passcode|passkey|pwd|secret|token|apikey|accesskey|authkey|oauth|jwt|sigv|"
                          r"signature|credential|session|(auth|reset|verify|verification|login|invite)code|(pass|sid)$")
_SECRET_WORDS = {"pass", "pwd", "auth", "authorization", "sid", "code", "sig", "key", "otp"}


@dataclass
class LogEvent:
    site_id: str
    kind: str                         # access / error / auth / modsec
    ts: str                           # UTC ISO
    ip: str | None = None
    method: str | None = None
    path: str | None = None
    query: str | None = None
    status: int | None = None
    bytes: int | None = None
    ua: str | None = None
    referer: str | None = None
    extra: dict = field(default_factory=dict)


def _secret(key: str) -> bool:
    """긴 낱말은 어디에 있든, 짧은 낱말은 따로 떨어져 있을 때만. author·postcode까지 가리면 그 칸의 공격을 못 본다."""
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+", key)
    return bool(_SECRET_PART.search("".join(words).lower())) or any(w.lower() in _SECRET_WORDS for w in words)


def mask_query(query: str) -> str:
    """토큰·비밀번호처럼 보이는 키의 값은 ***로. 공격 문자열은 남긴다 (탐지에 필요)."""
    if not query:
        return query
    pairs = parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return query
    if not any(_secret(k) for k, _ in pairs):
        return query                  # 바꿀 것이 없으면 원문 그대로 (인코딩 차이를 만들지 않게)
    return urlencode([(k, "***" if _secret(k) else v) for k, v in pairs], safe="/:'\"<>()*;,=")


def _mask_url(url: str | None) -> str | None:
    base, mark, query = (url or "").partition("?")
    return base + mark + mask_query(query) if url else None


def _unescape(value: str | None) -> str | None:
    """로그가 바꿔 적은 글자를 되돌린다 (안 하면 따옴표를 그대로 보낸 주입을 놓친다). 제어 문자·깨진 바이트는 적힌 그대로 둔다."""
    return None if value in (None, "-") else _ESCAPED.sub(lambda m: chr(int(m[1], 16)) if m[1] else m[2], value)


def _field(value: str | None, limit: int) -> str | None:
    value = _unescape(value)
    return value[:limit] if value else None


def _utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def access(line: str, site_id: str) -> LogEvent | None:
    m = _ACCESS.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    request = _unescape(m["request"]) or ""
    r = _REQUEST.fullmatch(request)
    method, target = (r["method"], r["target"]) if r else (None, request[:2000])   # TLS 핸드셰이크 같은 깨진 요청 줄
    path, _, query = target.partition("?")
    return LogEvent(site_id, "access", _utc(ts), ip=m["ip"], method=method, path=path[:2000] or None,
                    query=mask_query(query)[:2000] or None, status=int(m["status"]),
                    bytes=None if m["bytes"] == "-" else int(m["bytes"]),
                    ua=_field(m["ua"], 500), referer=_mask_url(_field(m["referer"], 500)))


def error(line: str, site_id: str, tz=timezone.utc) -> LogEvent | None:
    """nginx error.log. 시각에 시간대가 없어 서버 시간대(tz)로 읽는다 (pull이 접근 로그에서 본 시간대를 넘긴다)."""
    m = _ERROR.match(line)
    if not m:
        return None
    ts = datetime.strptime(m["ts"], "%Y/%m/%d %H:%M:%S").replace(tzinfo=tz)
    fields = {name: quoted or bare for name, quoted, bare in _ERROR_FIELD.findall(m["message"])}
    message = _ERROR_FIELD.split(m["message"], 1)[0][:500]
    method = path = query = None
    if r := _REQUEST.fullmatch(fields.get("request", "")):
        method, (path, _, query) = r["method"], r["target"].partition("?")
    return LogEvent(site_id, "error", _utc(ts), ip=fields.get("client"), method=method, path=path,
                    query=mask_query(query or "") or None, extra={"level": m["level"], "message": message})


def auth(line: str, site_id: str, tz=timezone.utc, now: datetime | None = None) -> LogEvent | None | object:
    """sshd 줄만 본다. 옛 syslog 형식(Ubuntu 22.04)은 연도·시간대가 없어 지금 연도·서버 시간대(tz)로 읽고, 미래가 되면 작년으로."""
    m = _SYSLOG.match(line)
    if not m:
        return IGNORED if re.match(r"([A-Z][a-z]{2} [ \d]\d |\d{4}-\d{2}-\d{2}T)", line) else None
    if m["iso"]:
        ts = datetime.fromisoformat(m["iso"].replace("Z", "+00:00"))
    else:
        now = now or datetime.now(timezone.utc)
        ts = datetime.strptime(f"{now.year} {m['old']}", "%Y %b %d %H:%M:%S").replace(tzinfo=tz)
        if ts - now > timedelta(days=1):
            ts = ts.replace(year=now.year - 1)
        # shortcut: 서버 시간대는 접근 로그에서 알아낸다. 접근 로그를 등록하지 않으면 UTC로 봐서 몇 시간 어긋날 수 있다
    for result, pattern in _SSH:
        if s := pattern.search(m["message"]):
            extra = {"result": result, "user": s["user"][:64], "method": s.groupdict().get("method")}
            if repeated := _REPEATED.match(m["message"]):
                extra["repeat"] = int(repeated[1])
            return LogEvent(site_id, "auth", _utc(ts), ip=s["ip"], extra=extra)
    return IGNORED


def modsec(line: str, site_id: str, tz=timezone.utc) -> LogEvent | None:
    """ModSecurity v3 JSON audit log (한 줄 = 거래 하나). 시각은 서버 시간대로 적힌다(ctime). 본문은 저장하지 않고,
    헤더는 User-Agent만 본다 (We-Scope 자신의 사이트 점검을 가려내려고)."""
    try:
        tx = json.loads(line)["transaction"]
        ts = datetime.strptime(tx["time_stamp"], "%a %b %d %H:%M:%S %Y").replace(tzinfo=tz)
    except (ValueError, KeyError, TypeError):
        return None
    request, response = tx.get("request", {}), tx.get("response", {})
    path, _, query = str(request.get("uri", "")).partition("?")
    ua = next((str(v)[:500] for k, v in (request.get("headers") or {}).items() if k.lower() == "user-agent"), None)
    rules = [{"id": str(m.get("details", {}).get("ruleId", "")), "message": str(m.get("message", ""))[:200],
              "severity": str(m.get("details", {}).get("severity", ""))} for m in tx.get("messages", [])][:20]
    return LogEvent(site_id, "modsec", _utc(ts), ip=tx.get("client_ip"), method=request.get("method"), path=path[:2000] or None,
                    query=mask_query(query)[:2000] or None, status=response.get("http_code"), ua=ua,
                    extra={"rules": rules})


PARSERS = {"access": access, "error": error, "auth": auth, "modsec": modsec}
