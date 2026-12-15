"""Express(app.get / router.post + 미들웨어 인자) 라우트 추출.

shortcut: 정규식 + 괄호 짝 맞추기로 읽는다. 핸들러를 다른 파일에서 가져오면 본문을 못 본다 → body가 비어 판정하지 않음.
라우트 체이닝(router.route("/x").get(...))이나 정규식 리터럴 안의 괄호가 문제되면 tree-sitter로 바꾼다.
"""
import posixpath
import re

from wescope.analyzers.routes.model import Route, join

_ROUTE = re.compile(r"\b(?P<owner>app|router|\w+Router|api|server)\s*\.\s*(get|post|put|patch|delete|all)\s*(\()\s*(['\"`])([^'\"`]+)\4")
_GLOBAL_USE = re.compile(r"\.use\(\s*(?:['\"`][^'\"`]*['\"`]\s*,\s*)?[^)]*?(?:auth|protect|passport\.authenticate|requireUser"
                         r"|verifyToken|isAuthenticated|ensureLoggedIn|jwt)", re.I)
_HANDLER_START = re.compile(r"=>|\bfunction\b")


def routes(path: str, text: str) -> list[Route]:
    uses = [m.start() for m in _GLOBAL_USE.finditer(text)]
    found = []
    for m in _ROUTE.finditer(text):
        open_at = m.start(3)
        close_at = _matching_paren(text, open_at)
        call = text[open_at:close_at + 1]
        after_path = call[m.end() - open_at:]
        handler = _HANDLER_START.search(after_path)
        guards = after_path[:handler.start()] if handler else after_path
        global_guard = "app.use(auth)" if any(u < m.start() for u in uses) else ""
        line = text.count("\n", 0, m.start()) + 1
        method = m.group(2).upper()
        found.append(Route(["GET", "POST", "PUT", "PATCH", "DELETE"] if method == "ALL" else [method], m.group(5),
                           path, line, (line, text.count("\n", 0, close_at) + 1), f"{method} {m.group(5)}",
                           guards + "\n" + global_guard, after_path if handler else "",
                           text.splitlines()[line - 1].strip(), m.group("owner")))
    return found



_DECL = r"(?:const|let|var)\s+([\w$]+)\s*=\s*"
_APP = re.compile(_DECL + r"express\s*\(\s*\)")
_ROUTER = re.compile(_DECL + r"(?:express\s*\.\s*|require\(\s*['\"]express['\"]\s*\)\s*\.\s*)?Router\s*\(")
_IMPORT = re.compile(_DECL + r"require\(\s*['\"](\.[^'\"]+)['\"]\s*\)\s*;?\s*$|\bimport\s+([\w$]+)\s+from\s+['\"](\.[^'\"]+)['\"]", re.M)
_USE = re.compile(r"\b([\w$]+)\s*\.\s*use\s*\(")
_USE_PATH = re.compile(r"\(\s*(['\"`])([^'\"`]*)\1\s*,")
_FIRST_ARG = re.compile(r"\(\s*([\w$.]+)\s*(\(?)")
_REQUIRE = re.compile(r"require\(\s*['\"](\.[^'\"]+)['\"]\s*\)")
_IDENT = re.compile(r"(?<![\w$.'\"`])([A-Za-z_$][\w$]*)(?![\w$]*\s*[(.])")


def add_prefixes(routes: list[Route], files: dict[str, str]) -> None:
    """app.use('/api', router)로 붙는 접두어를 path에 붙인다. router를 다른 파일에서 require·import해도 잇는다.
    files: {경로: 원문} — 저장소의 모든 JS/TS 파일.
    shortcut: const { router } = require(...) 같은 구조 분해, 한 파일에 router가 여럿인 모듈은 접두어를 모르는 것으로 둔다."""
    objects, imports, mounts = {}, {}, {}   # (파일, 변수) → app/router · 파일 → {이름: 파일} · router → [(부모, 접두어)]
    for file, text in files.items():
        objects.update({(file, m.group(1)): "app" for m in _APP.finditer(text)})
        objects.update({(file, m.group(1)): "router" for m in _ROUTER.finditer(text)})
        imports[file] = {(m.group(1) or m.group(3)): _js_file(files, file, m.group(2) or m.group(4))
                         for m in _IMPORT.finditer(text)}

    def is_router(file, name):
        return objects.get((file, name)) == "router" or exported(imports[file].get(name)) is not None

    def exported(target):
        """require한 파일의 router: 그 파일에 router가 하나뿐일 때만."""
        found = [k for k, kind in objects.items() if k[0] == target and kind == "router"]
        return found[0] if len(found) == 1 else None

    for file, text in files.items():
        for m in _USE.finditer(text):
            args = text[m.end() - 1:_matching_paren(text, m.end() - 1) + 1]
            path = _USE_PATH.match(args)
            if path:   # 템플릿 문자열 속 ${...}는 실행할 때 정해진다
                prefix, rest = (None if "${" in path.group(2) else path.group(2)), args[path.end():]
            else:      # 경로 생략(app.use(router)·app.use(cors(), router))과 변수 경로(app.use(PREFIX, router))를 나눈다
                first, rest = _FIRST_ARG.match(args), args[1:]
                prefix = "" if (not first or first.group(2) or first.group(1) == "require"
                                or is_router(file, first.group(1))) else None
            children = [exported(_js_file(files, file, r)) for r in _REQUIRE.findall(rest)]
            for name in _IDENT.findall(rest):
                children.append((file, name) if objects.get((file, name)) == "router"
                                else exported(imports[file].get(name)))
            parent = (file, m.group(1)) if (file, m.group(1)) in objects else None
            for child in filter(None, children):
                mounts.setdefault(child, []).append((parent, prefix))

    def full(key, seen=()):
        if objects[key] == "app":
            return "", True
        found = set()
        for parent, prefix in mounts.get(key, []):
            base, known = full(parent, (*seen, key)) if parent and parent not in seen else ("", False)
            found.add(join(base, prefix) if known and prefix is not None else None)
        return (found.pop(), True) if len(found) == 1 and None not in found else ("", False)

    for route in routes:
        prefix, known = full((route.file, route.owner)) if (route.file, route.owner) in objects else ("", False)
        route.path, route.prefix_unknown = join(prefix, route.path), not known


def _js_file(files, importer: str, spec: str | None) -> str | None:
    """'./routes/users' → routes/users.js (확장자·index 파일 추정)."""
    if not spec:
        return None
    base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), spec))
    return next((c for c in (base, *(base + e for e in (".js", ".ts", ".mjs", ".cjs")),
                             *(base + "/index" + e for e in (".js", ".ts"))) if c in files), None)

def _matching_paren(text: str, start: int) -> int:
    depth, i, quote = 0, start, None
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c == "/" and text[i + 1:i + 2] == "/":
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text) - 1
