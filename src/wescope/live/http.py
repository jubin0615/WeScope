"""사이트 점검의 유일한 HTTP 출구. 점검 코드는 이 클래스로만 요청한다 (ARCHITECTURE §5, IMPLEMENTATION 안전 설계).

- 등록한 주소의 스킴·호스트·포트에만 요청한다. https 사이트는 같은 호스트의 http:80도 허용한다 (HTTPS 리다이렉트 확인용).
- 리다이렉트는 직접 따라가며 매번 확인하고, 밖으로 가면 따라가지 않고 그 응답을 돌려준다.
- GET·HEAD만, 요청 본문 없음. 호스트당 초당 2건, 한 번 점검에 최대 100건.
- 등록 주소가 공인 호스트인데 DNS가 사설·루프백 주소를 주면 막는다 (DNS 리바인딩).
  shortcut: 확인과 실제 연결 사이에 DNS가 바뀌는 경우는 못 막는다. 연결한 IP를 고정하려면 소켓 단계에서 확인으로 바꾼다.
- 보낸 요청(메서드·경로·상태·시각)은 log에 남아 점검 결과에 실린다.
"""
import ipaddress
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

USER_AGENT = "We-Scope site check (GET only)"
MAX_REDIRECTS = 5


class LiveError(Exception):
    """요청을 보내지 못함 (연결 실패·시간 초과·인증서 오류·대상 밖·한도 초과). 메시지는 한국어."""


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]           # 이름은 소문자. 같은 이름이 여럿이면 ", "로 이음 (Set-Cookie는 cookies에)
    cookies: list[str]
    body: bytes                       # 최대 max_body까지만 읽는다
    size: int                         # Content-Length 또는 읽은 바이트 수
    redirected_out: str | None = None  # 대상 밖으로 가는 리다이렉트를 따라가지 않았으면 그 주소

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None                   # 3xx를 그대로 받아 직접 판단한다


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)


def _private(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return host == "localhost" or host.endswith(".localhost")
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified


@dataclass
class SiteHTTP:
    base_url: str
    rate: float = 2.0                 # 초당 요청 수 (설정으로 낮추기만)
    limit: int = 100
    timeout: float = 10.0
    max_body: int = 2_000_000
    resolve: object = socket.getaddrinfo
    clock: object = time.monotonic
    sleep: object = time.sleep
    log: list[dict] = field(default_factory=list)

    def __post_init__(self):
        scheme, host, port = _origin(self.base_url)
        self.allowed = {(scheme, host, port)}
        if scheme == "https" and port == 443:
            self.allowed.add(("http", host, 80))
        self.private_target = _private(host)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        self._last = None

    def url(self, path: str) -> str:
        return urljoin(self.base_url, path)

    def in_scope(self, url: str) -> bool:
        return _origin(url) in self.allowed and urlsplit(url).scheme in ("http", "https")

    def get(self, path: str, *, method: str = "GET", headers: dict | None = None, follow: bool = True) -> Response:
        url = self.url(path)
        for _ in range(MAX_REDIRECTS + 1):
            response = self._send(url, method, headers or {})
            location = response.headers.get("location")
            if not (follow and 300 <= response.status < 400 and location):
                return response
            nxt = urljoin(url, location)
            if not self.in_scope(nxt):
                response.redirected_out = nxt
                return response
            url = nxt
        raise LiveError("리다이렉트가 너무 많아요")

    def _send(self, url: str, method: str, headers: dict) -> Response:
        if method not in ("GET", "HEAD"):
            raise LiveError(f"보낼 수 없는 요청 방식: {method}")
        if not self.in_scope(url):
            raise LiveError(f"등록한 사이트 밖 주소라 요청하지 않았어요: {url}")
        if len(self.log) >= self.limit:
            raise LiveError(f"한 번 점검의 요청 한도({self.limit}건)에 닿았어요")
        self._check_dns(url)
        if self._last is not None:
            wait = 1 / self.rate - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
        self._last = self.clock()
        entry = {"method": method, "path": urlsplit(url)._replace(scheme="", netloc="").geturl() or "/",
                 "status": None, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        self.log.append(entry)
        request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT, **headers})
        try:
            raw = self._opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as error:       # 3xx·4xx·5xx도 응답이다
            raw = error
        except (urllib.error.URLError, OSError, ValueError) as error:
            reason = getattr(error, "reason", error)
            entry["status"] = "error"
            raise LiveError(f"사이트에 연결하지 못했어요: {reason}") from None
        with raw:
            body = raw.read(self.max_body) if method == "GET" else b""
            length = raw.headers.get("Content-Length")
            headers_out: dict[str, str] = {}
            for name, value in raw.headers.items():
                if name.lower() != "set-cookie":
                    key = name.lower()
                    headers_out[key] = f"{headers_out[key]}, {value}" if key in headers_out else value
            entry["status"] = raw.status if hasattr(raw, "status") else raw.code
            return Response(url, entry["status"], headers_out, raw.headers.get_all("Set-Cookie") or [], body,
                            int(length) if length and length.isdigit() else len(body))

    def _check_dns(self, url: str):
        if self.private_target:
            return
        host = _origin(url)[1]
        try:
            addresses = {info[4][0] for info in self.resolve(host, None)}
        except OSError:
            raise LiveError(f"사이트 주소를 찾지 못했어요: {host}") from None
        if any(_private(a) for a in addresses):
            raise LiveError(f"{host}가 내부망 주소로 바뀌어 요청하지 않았어요")
