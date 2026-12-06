"""벤치마크(bench/REPORT.md §4)에서 찾은 오탐 패턴: 화면 문구 비밀값, 공개 흐름·함수 안 인증 확인. 진짜 문제는 그대로 잡는다."""
import pytest

from wescope.analyzers.routes import judge
from wescope.analyzers.routes.model import Route
from wescope.analyzers.secrets import SecretsAnalyzer


class _Secrets:
    def register(self, value):
        pass


class _Ctx:
    secrets = _Secrets()


def secret_lines(path, text):
    return [h.line for h in SecretsAnalyzer()._scan_text(_Ctx(), path, text)]


@pytest.mark.parametrize("path, line", [
    ("frontend/src/assets/i18n/de.json", '"LABEL_PASSWORD": "Passwort",'),            # 번역 파일
    ("frontend/src/assets/i18n/en.json", '"LABEL_TWO_FACTOR_AUTH_TOKEN": "2FA-token",'),
    ("src/locales/es.json", '"LABEL_PASSWORD": "Contraseña",'),
    ("app/messages.json", '"MANDATORY_PASSWORD": "パスワードを入力してください",'),            # 라틴 밖 문자
    ("app/messages.json", '"LABEL_PASSWORD": "Пароль-пользователя",'),
    ("api_views/users.py", "responseObject = {'Password': 'Updated.'}"),          # 문장 끝 문장부호
    ("src/Login.svelte", "autocomplete={isNew ? 'new-password' : 'current-password'}"),
    ("templates/index.html", "<pre>SELECT * FROM users WHERE username='admin' AND password='anything' OR '1'='1'</pre>"),
])
def test_screen_text_is_not_a_secret(path, line):
    assert secret_lines(path, line) == []


@pytest.mark.parametrize("path, line", [
    ("config.py", "DB_PASSWORD = 'Xr7fQ2mNb9wKp4Ts'"),
    ("src/server.js", "const apiToken = 'b8Kd3Wq7Rn2Tf6Ym9Jc4Lx1V';"),
    ("frontend/src/assets/i18n/en.json", '"OPENAI": "sk-proj-abcdefghijklmnopqrstuvwx12345"'),   # 번역 파일도 공급자 키는 잡는다
    # 호출·인덱스 뒤의 속성에 넣은 값 (이름은 "." 뒤에서 시작한다)
    ("src/config.js", 'getConfig().password = "Xr7fQ2mNb9wKp4Ts";'),
    ("src/clients.js", 'clients[0].apiToken = "b8Kd3Wq7Rn2Tf6Ym9Jc4Lx1V";'),
    # 벤치마크에서 처음 고쳤을 때 놓쳤던 진짜 비밀번호: '!'로 끝남, 라틴 기호(§), 설명문의 'and' 뒤
    ("data/static/users.yml", "    password: 'OhG0dPlease1nsertLiquor!'"),
    ("data/static/users.yml", "    password: '0Y8rMnww$*9VFYE§59-!Fg1L6t&6lB'"),
    ("labs/app.py", '    "db_password": "SuperSecret123!",'),
    ("templates/fix.html", '<li>credentials such as username="admin" and password="secretpass123" can be found</li>'),
    # 실행하는 SQL 안의 비밀번호는 진짜다 (SQL 조건 예시 제외는 HTML·문서 같은 화면 파일에서만)
    ("app/auth.py", """cursor.execute("SELECT id FROM users WHERE name='a' AND password='Xr7fQ2mNb9wKp4Ts'")"""),
])
def test_real_secrets_are_still_found(path, line):
    assert secret_lines(path, line) == [1]


def route(path, methods, body, guards=""):
    return Route(methods, path, "app.py", 1, (1, 10), "view", guards, body, body.splitlines()[0])


def rules(r):
    return {h.rule_id for h in judge(r)}


def test_login_check_inside_the_function_is_a_guard():
    body = 'def upload():\n    if not session.get("user"):\n        return redirect("/login")\n    f.save(path)\n    db.commit()'
    assert "authz-no-auth-write" not in rules(route("/upload", ["POST"], body))


def test_role_check_through_get_is_an_admin_check():
    body = 'def admin():\n    user = session.get("user")\n    if not user or user.get("role") != "admin":\n        abort(403)\n    return users()'
    assert "authz-admin-route" not in rules(route("/admin", ["GET"], body))


def test_validate_token_middleware_is_a_guard():
    body = "(req, res) => {\n  Prefs.update(req.body);\n}"
    assert "authz-no-auth-write" not in rules(route("/v2/users/prefs", ["POST"], body, guards="validateToken,"))


@pytest.mark.parametrize("path, body", [
    ("/reset-password", 'def reset():\n    db.execute("UPDATE users SET token=? WHERE name=?", (t, n))\n    db.commit()'),
    ("/reset-password/confirm", 'def confirm():\n    db.execute("UPDATE users SET password=?", (p,))\n    db.commit()'),
    ("/v1/user/", "(req,res) =>{\n  const userPassword = req.body.password;\n  db.user.create({password: userPassword})\n}"),
])
def test_public_account_flows_are_not_unauthenticated_writes(path, body):
    assert "authz-no-auth-write" not in rules(route(path, ["POST"], body))


def test_select_through_execute_is_not_a_write():
    body = 'def lab():\n    cur.execute("SELECT * FROM users WHERE name=\'" + name + "\'")\n    return render(rows)'
    assert "authz-no-auth-write" not in rules(route("/lab", ["POST"], body))


@pytest.mark.parametrize("path, methods, body, rule", [
    ("/setup", ["POST"], 'def setup():\n    db.execute("DELETE FROM orders")\n    db.commit()', "authz-no-auth-write"),
    ("/v1/user/:id", ["DELETE"], "(req,res) =>{\n  db.user.destroy({where: {id: req.params.id}})\n}", "authz-no-auth-write"),
    # execute 자체는 쓰기로 안 보지만 execute(insert(...))처럼 쓰기 식을 넘기면 쓰기다 (engine.begin()은 commit 없이 저장)
    ("/users", ["POST"], 'def add():\n    with engine.begin() as conn:\n        conn.execute(insert(users).values(name=request.json["name"]))',
     "authz-no-auth-write"),
    ("/admin/tools", ["GET"], 'def tools():\n    if session.get("cart"):\n        pass\n    return run()', "authz-admin-route"),
])
def test_real_gaps_are_still_found(path, methods, body, rule):
    assert rule in rules(route(path, methods, body))


@pytest.mark.parametrize("line, weak", [
    ("password: md5(userPassword)", True),            # npm md5 패키지
    ("from hashlib import md5; h = md5(pw)", True),
    ("hashlib.md5(password)", True),
    ("etag = file.md5(body)", False),                  # 다른 객체의 md5 메서드는 이 패턴으로 보지 않는다
    ("# predictable token: MD5(username + timestamp)", False),   # 주석의 설명 글자
])
def test_weak_hash_call_forms(line, weak):
    from wescope.analyzers.insecure_defaults import _WEAK_HASH
    assert bool(_WEAK_HASH.search(line)) is weak


def test_long_minified_line_is_scanned_quickly():
    """번들 JS의 인라인 base64 소스맵(한 줄 수만 자)에서 비밀값 정규식이 제곱 시간이 걸리던 문제 (한 줄 40초)."""
    import time
    line = "//# sourceMappingURL=data:application/json;base64," + "eyJ2ZXJzaW9uIjozLCJz" * 3000 + "\nconst apiToken = 'b8Kd3Wq7Rn2Tf6Ym9Jc4Lx1V';"
    started = time.perf_counter()
    assert secret_lines("static/js/bundle.js", line) == [2]
    assert time.perf_counter() - started < 2
