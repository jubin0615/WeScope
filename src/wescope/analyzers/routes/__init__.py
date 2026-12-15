"""WS-02 인증·인가 누락: authz-admin-route · authz-idor · authz-no-auth-write · authz-csrf-exempt.

모두 '가드가 없어 보인다'(csrf-exempt는 '쿠키 인증인지 모른다')는 추정이라 신뢰도는 항상 Potential (규칙 기본값).
"""
import re

from wescope.analyzers.base import Analyzer, AnalyzerResult
from wescope.analyzers.routes import django, express, python
from wescope.collector.inventory import language
from wescope.models.finding import RawHit, Scope

FRAMEWORKS = {"flask", "fastapi", "django", "express"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

ADMIN_PATH = re.compile(r"(?:^|/)(?:admin|internal|manage)(?:/|$|-|_)|/dashboard/admin", re.I)
# is_staff=True·is_admin=True(조회·생성 인자)와 create_superuser()는 확인이 아니다: 뒤에 '= 값'이 오면 단서에서 뺀다
_NOT_KWARG = r"(?!\w*\s*=[^=])"
# role != 'admin' 외에 user.get("role") != "admin"·user["role"] == 'admin' 꼴도 확인이다
ADMIN_HINT = re.compile(rf"is_?admin{_NOT_KWARG}|role['\"]?[)\]]?\s*[!=]==?\s*['\"]admin|['\"]admin['\"]\s*[!=]==?|admin_required"
                        rf"|require_?admin|require_?role|roles?_required|has_?role|permission|(?<!create_)superuser{_NOT_KWARG}"
                        rf"|is_staff{_NOT_KWARG}|staff_member|authori[sz]e", re.I)
AUTH_HINT = re.compile(r"login_?required|user_passes_test|jwt_required|token_required|auth|current_user|get_current_user|require_?login"
                       r"|is_authenticated|(?:verify|validate|check)_?(?:token|jwt)|req\.user|request\.user"
                       r"|session\[|session\.get\(\s*['\"](?:user|uid|logged)|passport|protect"
                       r"|ensureLoggedIn|require_?user|getServerSession", re.I)
# .execute(는 SELECT도 부르므로 그 자체로는 쓰기로 보지 않는다: 직접 쓴 SQL 쓰기는 아래 INSERT·UPDATE·DELETE 글자로,
# SQLAlchemy 식은 execute(insert(...))·execute(update(...))·execute(delete(...))로 본다 (engine.begin()은 commit 없이 저장)
DB_WRITE = re.compile(r"\.(?:add|add_all|commit|delete|save|create|insert\w*|update\w*|destroy|remove|upsert|bulk_create"
                      r"|findByIdAndUpdate|findOneAndUpdate|findByIdAndDelete|deleteOne|deleteMany)\s*\("
                      r"|\bexecute\s*\(\s*(?:insert|update|delete)\s*\("
                      r"|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.I)
# 소유자 조건 = '현재 사용자'와 비교하는 단서. user_id 같은 이름만으로는 안 된다 (경로 파라미터 이름일 수 있음)
OWNER = re.compile(r"current_user|req\.user|request\.user|g\.user|session\[['\"]user|get_jwt_identity|auth\.uid|getServerSession")
NO_AUTH_PATHS = re.compile(r"(?:^|/)(?:login|signin|signup|register|logout|health|healthz|webhooks?|auth|callback"
                           r"|(?:forgot|reset)[-_]?password|password[-_]?reset|forgot|recover(?:y)?)(?:/|$)", re.I)
# POST /users·/accounts에 비밀번호를 받으면 회원가입이다 (로그인 전에 쓰는 공개 흐름)
SIGNUP = re.compile(r"(?:^|/)(?:users?|accounts?|members?)/?$", re.I)
_PASSWORD_INPUT = re.compile(r"(?:body|form|json|data)\b[^\n]{0,20}\bpassword", re.I)
CSRF_EXEMPT = re.compile(r"\bcsrf[._]exempt\b")      # Django @csrf_exempt · Flask-WTF @csrf.exempt
_PARAM = re.compile(r"<(?:\w+:)?(\w+)>|\{(\w+)(?::[^}]*)?\}|:(\w+)")
_LOOKUP = (r"(?:\.(?:get|get_or_404|filter_by|filter|where|execute|query|find\w*|first_or_404|select|fetch\w*|scalar\w*)"
           r"|\bget_object_or_404)\s*\([^;]*?\b{}\b")


class RoutesAnalyzer(Analyzer):
    id = "routes"
    categories = ("WS-02",)
    languages = frozenset({"python", "javascript", "typescript"})
    rule_ids = frozenset({"authz-admin-route", "authz-idor", "authz-no-auth-write", "authz-csrf-exempt"})

    def applies(self, ctx):
        return bool(FRAMEWORKS & set(ctx.profile.frameworks))

    def run(self, ctx) -> AnalyzerResult:
        failed, python_files, js_files = 0, {}, {}
        for path in ctx.text_files():
            lang = language(path)
            if lang == "python":
                tree = ctx.python_ast(path)
                if tree is None:
                    failed += 1
                    continue
                python_files[path] = (ctx.text(path), tree)
            elif lang in ("javascript", "typescript"):
                js_files[path] = ctx.text(path)
        # 접두어는 저장소 전체를 본 뒤에 붙인다 (Blueprint·router를 다른 파일에서 등록한다)
        found = [r for path, (text, tree) in python_files.items() for r in python.routes(path, text, tree)]
        python.add_prefixes(found, python_files)
        js_routes = [r for path, text in js_files.items() for r in express.routes(path, text)]
        express.add_prefixes(js_routes, js_files)
        hits = [h for route in found + js_routes for h in judge(route)]
        django_routes = django.routes(python_files) if "django" in ctx.profile.frameworks else []
        seen = set()   # Django는 한 view를 여러 URL에 걸 수 있어 URL마다 판정하고 같은 위치·규칙 발견은 하나로
        for route in django_routes:
            for h in judge(route):
                if (h.rule_id, h.file, h.line) not in seen:
                    seen.add((h.rule_id, h.file, h.line))
                    hits.append(h)
        ctx.routes = found + js_routes + django_routes
        if failed:
            return AnalyzerResult(hits, "partial", f"Python 파일 {failed}개를 해석하지 못함")
        return AnalyzerResult(hits)

def _signup(route) -> bool:
    return route.methods == ["POST"] and bool(SIGNUP.search(route.path)) and bool(_PASSWORD_INPUT.search(route.body))


def judge(route) -> list[RawHit]:
    hints = route.guards + "\n" + route.body
    scope = Scope(route.function, route.label, route.span)

    def hit(rule):
        return RawHit(rule, route.file, route.line, evidence=route.evidence, scope=scope, extra={"route": route.label})

    hits = []
    is_admin = bool(ADMIN_HINT.search(hints))
    admin_path = bool(ADMIN_PATH.search(route.path))
    if admin_path and not is_admin:
        hits.append(hit("authz-admin-route"))
    # 관리자 경로는 원래 남의 데이터를 다루므로 IDOR 대신 관리자 확인(authz-admin-route)으로 본다
    if route.body and not admin_path and not is_admin and not OWNER.search(route.body):
        params = [next(g for g in groups if g) for groups in _PARAM.findall(route.path)]
        if any(re.search(_LOOKUP.format(re.escape(p)), route.body, re.S) for p in params):
            hits.append(hit("authz-idor"))
    if (WRITE_METHODS & set(route.methods) and route.body and DB_WRITE.search(route.body)
            and not AUTH_HINT.search(hints) and not is_admin and not NO_AUTH_PATHS.search(route.path)
            and not _signup(route)):
        hits.append(hit("authz-no-auth-write"))
    # 웹훅·콜백은 외부 서비스가 부르므로 CSRF를 끄는 게 정상이다 (서명 검증은 따로)
    if WRITE_METHODS & set(route.methods) and CSRF_EXEMPT.search(route.guards) and not NO_AUTH_PATHS.search(route.path):
        hits.append(hit("authz-csrf-exempt"))
    return hits
