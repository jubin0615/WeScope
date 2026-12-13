"""앱을 import하지 않고 같은 파일 안에서 Flask 설정 대입을 추적한다."""
import ast


SESSION_FLAGS = {"SESSION_COOKIE_SECURE": "CWE-614", "SESSION_COOKIE_HTTPONLY": "CWE-1004"}
_FLASK_EXPORTS = {"Flask": "constructor", "current_app": "app"}


def _literal_entries(mapping, entries):
    """리터럴의 키 순서를 보존한다. 뒤에서 어떤 키가 덮일지 모르면 앞선 값을 보류한다."""
    if not isinstance(mapping, ast.Dict):
        for name, (location, _) in entries.items():
            entries[name] = location, None
        return
    for key, value in zip(mapping.keys, mapping.values):
        if key is None:
            _literal_entries(value, entries)
        elif isinstance(key, ast.Constant):
            if isinstance(key.value, str) and key.value in SESSION_FLAGS:
                entries[key.value] = key, value
        else:
            _literal_entries(None, entries)


class FlaskCookieWrites(ast.NodeVisitor):
    """Flask 앱이나 current_app에서 가져온 config에 명시적으로 쓴 설정을 모은다."""

    def __init__(self):
        self.bindings: dict[str, str | None] = {}
        self.writes: list[tuple[str, ast.AST, ast.expr | None]] = []

    def _kind(self, expr):
        if isinstance(expr, ast.Name):
            return self.bindings.get(expr.id)
        if isinstance(expr, ast.Attribute):
            owner = self._kind(expr.value)
            if owner == "flask":
                return _FLASK_EXPORTS.get(expr.attr)
            if owner == "app" and expr.attr == "config":
                return "config"
        if isinstance(expr, ast.Call) and self._kind(expr.func) == "constructor":
            return "app"
        return None

    def visit_Import(self, node):
        for name in node.names:
            local = name.asname or name.name.split(".")[0]
            self.bindings[local] = "flask" if name.name == "flask" else None

    def visit_Name(self, node):
        # for·with의 대상이나 del로 이름이 바뀌면 이전 앱과 연결하지 않는다.
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.bindings.pop(node.id, None)

    def visit_ImportFrom(self, node):
        for name in node.names:
            self.bindings[name.asname or name.name] = (
                _FLASK_EXPORTS.get(name.name)
                if node.module == "flask" and node.level == 0 else None)

    def _target(self, target, value, kind):
        if isinstance(target, ast.Name):
            self.bindings[target.id] = kind
        elif isinstance(target, (ast.List, ast.Tuple)):
            for item in target.elts:
                self._target(item, value, None)
        elif (isinstance(target, ast.Subscript) and self._kind(target.value) == "config"
              and isinstance(target.slice, ast.Constant) and target.slice.value in SESSION_FLAGS):
            self.writes.append((target.slice.value, target.slice, value))

    def visit_Assign(self, node):
        self.visit(node.value)
        kind = self._kind(node.value)
        for target in node.targets:
            self._target(target, node.value, kind)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.visit(node.value)
            self._target(node.target, node.value, self._kind(node.value))

    def visit_Call(self, node):
        if (isinstance(node.func, ast.Attribute) and node.func.attr in {"update", "from_mapping"}
                and self._kind(node.func.value) == "config" and len(node.args) <= 1):
            entries = {}
            if node.args:
                _literal_entries(node.args[0], entries)
            for keyword in node.keywords:
                if keyword.arg is None:
                    _literal_entries(keyword.value, entries)
                elif keyword.arg in SESSION_FLAGS:
                    entries[keyword.arg] = keyword, keyword.value
            self.writes.extend((key, location, value) for key, (location, value) in entries.items())
        self.generic_visit(node)

    def visit_If(self, node):
        self.visit(node.test)
        before = self.bindings.copy()
        for stmt in node.body:
            self.visit(stmt)
        body, self.bindings = self.bindings, before
        for stmt in node.orelse:
            self.visit(stmt)
        self.bindings = {k: v for k, v in self.bindings.items() if body.get(k) == v}

    def _visit_scope(self, statements, args=()):
        outer, self.bindings = self.bindings, self.bindings.copy()
        for arg in args:
            if isinstance(arg, ast.arg):
                self.bindings.pop(arg.arg, None)
        for stmt in statements:
            self.visit(stmt)
        self.bindings = outer

    def visit_FunctionDef(self, node):
        self.bindings[node.name] = None
        self._visit_scope(node.body, ast.iter_child_nodes(node.args))

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self._visit_scope([node.body], ast.iter_child_nodes(node.args))

    def visit_ClassDef(self, node):
        self.bindings[node.name] = None
        self._visit_scope(node.body)

    def visit_ListComp(self, node):
        values = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        self._visit_scope([*node.generators, *values])

    visit_SetComp = visit_GeneratorExp = visit_DictComp = visit_ListComp
