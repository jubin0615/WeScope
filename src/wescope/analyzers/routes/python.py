"""Flask(@app.route, Blueprint) · FastAPI(@app.get, APIRouter, Depends) 라우트 추출 (AST).

접두어: Blueprint(url_prefix=)·register_blueprint(bp, url_prefix=)·APIRouter(prefix=)·include_router(router, prefix=)를
저장소 전체에서 이어 붙인다 (다른 파일에서 import해 등록해도). 정하지 못하면 prefix_unknown으로 남긴다.
"""
import ast

from wescope.analyzers.routes.model import Route, join

_ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route"}
_GLOBAL_GUARD_CALLS = {"before_request", "before_app_request"}


def routes(path: str, text: str, tree: ast.Module) -> list[Route]:
    lines = text.splitlines()
    global_guards = _global_guards(text, tree)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for deco in node.decorator_list:
            if not (isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
                    and deco.func.attr in _ROUTE_DECORATORS and deco.args
                    and isinstance(deco.args[0], ast.Constant) and isinstance(deco.args[0].value, str)):
                continue
            methods = _methods(deco)
            others = [ast.unparse(d) for d in node.decorator_list if d is not deco]
            guards = "\n".join(others + [ast.unparse(k) for k in deco.keywords] + [ast.unparse(node.args)] + global_guards)
            found.append(Route(methods, deco.args[0].value, path, deco.lineno, (node.lineno, node.end_lineno),
                               node.name, guards, ast.get_source_segment(text, node) or "",
                               lines[deco.lineno - 1].strip(), ast.unparse(deco.func.value)))
            # methods=METHODS처럼 값을 읽지 못하면 어떤 메서드를 받는지 모른다
            found[-1].methods_guessed = any(k.arg == "methods" and not (isinstance(k.value, (ast.List, ast.Tuple, ast.Set))
                                            and all(isinstance(e, ast.Constant) for e in k.value.elts)) for k in deco.keywords)
    return found


def _methods(deco: ast.Call) -> list[str]:
    if deco.func.attr in ("route", "api_route"):
        given = next((k.value for k in deco.keywords if k.arg == "methods"), None)
        if isinstance(given, (ast.List, ast.Tuple, ast.Set)):
            return sorted(e.value.upper() for e in given.elts if isinstance(e, ast.Constant))
        return ["GET"]
    return [deco.func.attr.upper()]


def _global_guards(text: str, tree: ast.Module) -> list[str]:
    """파일 전체에 걸리는 가드: before_request 함수, APIRouter/FastAPI(dependencies=[...])."""
    guards = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                (isinstance(d, ast.Attribute) and d.attr in _GLOBAL_GUARD_CALLS)
                or (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _GLOBAL_GUARD_CALLS)
                for d in node.decorator_list):
            guards.append(ast.get_source_segment(text, node) or "")
        elif isinstance(node, ast.Call) and any(k.arg == "dependencies" for k in node.keywords) \
                and ast.unparse(node.func).split(".")[-1] in ("APIRouter", "FastAPI", "include_router"):
            guards.append(ast.unparse(node))
    return guards


_APPS = {"Flask", "FastAPI"}
_GROUPS = {"Blueprint": "url_prefix", "APIRouter": "prefix"}
_MOUNTS = {"register_blueprint": "url_prefix", "include_router": "prefix"}
_DYNAMIC = object()   # 접두어를 변수·식으로 줘서 정적으로 모름


def add_prefixes(routes: list[Route], files: dict[str, tuple[str, ast.Module]]) -> None:
    """routes의 path에 접두어를 붙인다. files: {경로: (원문, AST)} — 저장소의 모든 Python 파일."""
    objects, imports, raw = {}, {}, []   # (파일, 변수) → (종류, 자기 접두어) / 파일 → {이름: 모듈.이름} / 등록 호출
    for file, (_, tree) in files.items():
        names = imports[file] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update({a.asname or a.name: a.name for a in node.names if a.asname or "." not in a.name})
            elif isinstance(node, ast.ImportFrom):
                module = _absolute(file, node)
                names.update({a.asname or a.name: f"{module}.{a.name}".strip(".") for a in node.names})
            elif (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                  and isinstance(node.value, ast.Call)):
                kind = ast.unparse(node.value.func).split(".")[-1]
                if kind in _APPS:
                    objects[(file, node.targets[0].id)] = (kind, "")
                elif kind in _GROUPS:
                    objects[(file, node.targets[0].id)] = (kind, _keyword(node.value, _GROUPS[kind], ""))
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _MOUNTS
                  and node.args):
                raw.append((file, ast.unparse(node.func.value), ast.unparse(node.args[0]),
                            _keyword(node, _MOUNTS[node.func.attr], None)))

    def resolve(file, expr, seen=()):
        """'bp'·'users.router' → 그 객체를 만든 (파일, 변수). import를 따라간다 (패키지 __init__의 다시 내보내기 포함)."""
        if (file, expr) in objects:
            return file, expr
        head, _, rest = expr.partition(".")
        target = imports.get(file, {}).get(head)
        if not target or (file, expr) in seen:
            return None
        if rest:                                     # users.router: users가 모듈
            module, var = target, rest
        else:                                        # from app.routes import bp
            module, _, var = target.rpartition(".")
        source = _module_file(files, module)
        return resolve(source, var, (*seen, (file, expr))) if source and "." not in var else None

    mounts = {}
    for file, parent, child, prefix in raw:
        if key := resolve(file, child):
            mounts.setdefault(key, []).append((resolve(file, parent), prefix))

    def full(key, seen=()):
        """(접두어, 확정했는지). 여러 곳에 다른 접두어로 등록하면 하나로 정할 수 없다."""
        kind, own = objects[key]
        if kind in _APPS:
            return "", True
        found = set()
        for parent, given in mounts.get(key, []):
            base, known = full(parent, (*seen, key)) if parent and parent not in seen else ("", False)
            # Flask는 등록할 때 준 url_prefix가 Blueprint 것을 덮고, FastAPI는 include 접두어 + router 접두어
            mount = [own if given is None else given] if kind == "Blueprint" else [given or "", own]
            found.add(join(base, "".join("/" + p.strip("/") for p in mount if p.strip("/")))
                      if known and _DYNAMIC not in mount else None)
        if len(found) == 1 and None not in found:
            return found.pop(), True
        return ("" if own is _DYNAMIC else own), False

    for route in routes:
        key = resolve(route.file, route.owner)
        prefix, known = full(key) if key else ("", False)
        route.path, route.prefix_unknown = join(prefix, route.path), not known


def _keyword(call: ast.Call, name: str, missing):
    value = next((k.value for k in call.keywords if k.arg == name), None)
    if value is None:
        return missing
    return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else _DYNAMIC


def _absolute(file: str, node: ast.ImportFrom) -> str:
    """from .routes import bp (app/__init__.py 안) → app.routes"""
    module = node.module or ""
    if not node.level:
        return module
    folder = file.rsplit("/", node.level)[0] if file.count("/") >= node.level else ""
    return f"{folder.replace('/', '.')}.{module}".strip(".")


def _module_file(files, module: str) -> str | None:
    tail = module.replace(".", "/")
    return next((f for f in sorted(files) for t in (tail + ".py", tail + "/__init__.py")
                 if f == t or f.endswith("/" + t)), None)
