"""배포 감지용 첫 화면 지문 (ARCHITECTURE §4-2 Deploy.page_hash).

첫 화면이 부르는 JS·CSS 파일 이름과 ETag·Last-Modified로 만든다. 번들 이름에 해시가 붙는 빌드는 배포마다 바뀌고,
정적 사이트는 ETag·Last-Modified가 바뀐다. 본문 전체는 쓰지 않는다 (CSRF 토큰·시각처럼 요청마다 바뀌는 값 때문에).
"""
import hashlib
import re

from wescope.live.http import SiteHTTP

_ASSET = re.compile(r"<(?:script|link)\b[^>]*\b(?:src|href)\s*=\s*[\"']([^\"']+\.(?:js|mjs|css)(?:\?[^\"']*)?)[\"']", re.I)


def page_hash(http: SiteHTTP) -> str | None:
    """오류 응답(4xx·5xx)이면 None: 잠깐 내려간 사이트의 오류 화면을 새 배포로 보지 않게."""
    home = http.get(http.base_url)
    if home.status >= 400:
        return None
    parts = sorted(set(_ASSET.findall(home.text())))
    parts += [f"{name}={home.headers.get(name, '')}" for name in ("etag", "last-modified")]
    return hashlib.sha256("\n".join([str(home.status), *parts]).encode()).hexdigest()[:16]
