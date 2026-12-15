from dataclasses import dataclass


@dataclass
class Route:
    methods: list[str]
    path: str
    file: str
    line: int                 # 라우트를 등록한 줄 (데코레이터·app.get)
    span: tuple[int, int]     # 핸들러 함수 범위 (체인 상관에 사용)
    function: str
    guards: str               # 데코레이터·미들웨어·의존성·전역 가드 원문 (가드 단서 검색용)
    body: str                 # 핸들러 원문 (핸들러가 다른 곳에 정의되면 빈 문자열)
    evidence: str
    owner: str = ""           # 라우트를 건 객체 변수 (app·bp·router) — 접두어를 찾는 열쇠
    prefix_unknown: bool = False   # 접두어를 정하지 못함: path는 아는 데까지만 붙인 것

    methods_guessed: bool = False  # methods는 추정: 다른 메서드로 온 요청도 이 핸들러가 받을 수 있다

    @property
    def label(self) -> str:
        return f"{'/'.join(self.methods)} {self.path}"

    def to_result(self) -> dict:
        """결과 JSON의 routes 항목. 핸들러 원문·가드는 싣지 않는다 (코드·비밀값이 결과에 남지 않게)."""
        return {"methods": self.methods, "path": self.path, "file": self.file, "line": self.line,
                "span": list(self.span), "function": self.function, "prefix_unknown": self.prefix_unknown,
                "methods_guessed": self.methods_guessed}


def join(prefix: str, path: str) -> str:
    """'/api' + '/users' → '/api/users'. 접두어와 경로 사이 '/'는 하나만."""
    if not prefix:
        return path
    return prefix.rstrip("/") + "/" + path.lstrip("/") if path else prefix

