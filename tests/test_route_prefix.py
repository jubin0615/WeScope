"""라우트 접두어(Blueprint·APIRouter·app.use)와 결과 JSON의 routes. 알림 경로를 코드 위치로 잇는 기준이다."""
import ast

from wescope.analyzers.routes import RoutesAnalyzer, express, judge, python
from wescope.collector.context import collect
from wescope.collector.snapshot import Target


def py_routes(files: dict[str, str]):
    parsed = {path: (text, ast.parse(text)) for path, text in files.items()}
    found = [r for path, (text, tree) in parsed.items() for r in python.routes(path, text, tree)]
    python.add_prefixes(found, parsed)
    return {r.function: (r.path, r.prefix_unknown) for r in found}


def js_routes(files: dict[str, str]):
    found = [r for path, text in files.items() for r in express.routes(path, text)]
    express.add_prefixes(found, files)
    return {(r.file, r.line): (r.path, r.prefix_unknown) for r in found}


FLASK_APP = """from flask import Flask
from .admin import bp as admin_bp
from .api import api
app = Flask(__name__)
app.register_blueprint(admin_bp, url_prefix="/admin")
app.register_blueprint(api)
"""


def test_flask_blueprint_registered_in_another_file():
    routes = py_routes({
        "shop/__init__.py": FLASK_APP,
        # 등록할 때 준 url_prefix가 Blueprint 것을 덮는다
        "shop/admin.py": 'bp = Blueprint("admin", __name__, url_prefix="/old")\n@bp.route("/users")\ndef users(): pass\n',
        "shop/api.py": 'api = Blueprint("api", __name__, url_prefix="/api/")\n@api.get("/")\ndef index(): pass\n'
                       '@api.get("/items/<int:id>")\ndef item(id): pass\n',
    })
    assert routes == {"users": ("/admin/users", False), "index": ("/api/", False), "item": ("/api/items/<int:id>", False)}


def test_flask_nested_blueprint_and_imported_app():
    routes = py_routes({
        "app.py": "from flask import Flask\nfrom views import parent\napp = Flask(__name__)\n"
                  "app.register_blueprint(parent)\n",
        "views.py": 'from app import app\nparent = Blueprint("p", __name__, url_prefix="/api")\n'
                    'child = Blueprint("c", __name__)\nparent.register_blueprint(child, url_prefix="/v1")\n'
                    '@child.route("/x")\ndef x(): pass\n@app.route("/health")\ndef health(): pass\n',
    })
    assert routes == {"x": ("/api/v1/x", False), "health": ("/health", False)}


def test_flask_prefix_unknown_is_marked_not_guessed_away():
    routes = py_routes({
        "app.py": "from flask import Flask\nfrom bps import dyn, twice\napp = Flask(__name__)\n"
                  "app.register_blueprint(dyn, url_prefix=PREFIX)\n"
                  'app.register_blueprint(twice, url_prefix="/a")\napp.register_blueprint(twice, url_prefix="/b")\n',
        "bps.py": 'lost = Blueprint("l", __name__, url_prefix="/lost")\n@lost.route("/x")\ndef never_registered(): pass\n'
                  'dyn = Blueprint("d", __name__)\n@dyn.route("/y")\ndef dynamic(): pass\n'
                  'twice = Blueprint("t", __name__)\n@twice.route("/z")\ndef two_prefixes(): pass\n'
                  'other = make_app()\n@other.route("/w")\ndef factory(): pass\n',
    })
    assert routes == {"never_registered": ("/lost/x", True), "dynamic": ("/y", True), "two_prefixes": ("/z", True),
                      "factory": ("/w", True)}


def test_fastapi_include_router_adds_both_prefixes():
    routes = py_routes({
        "main.py": "from fastapi import FastAPI\nfrom routers import items\nimport routers.users as users\n"
                   'app = FastAPI()\napp.include_router(items.router, prefix="/api")\napp.include_router(users.router)\n',
        "routers/items.py": 'router = APIRouter(prefix="/items")\n@router.get("/{item_id}")\ndef read_item(item_id): pass\n',
        "routers/users.py": 'router = APIRouter(prefix="/users")\n@router.post("")\ndef create_user(): pass\n',
    })
    assert routes == {"read_item": ("/api/items/{item_id}", False), "create_user": ("/users", False)}


def test_express_router_mounted_from_other_files():
    routes = js_routes({
        "app.js": "const express = require('express');\nconst users = require('./routes/users');\n"
                  "import orders from './routes/orders.js'\nconst app = express();\nconst localRouter = express.Router();\n"
                  "localRouter.get('/ping', (req, res) => res.send('ok'));\n"
                  "app.use('/users', auth, users);\napp.use('/api', require('./routes/api'));\n"
                  "app.use('/orders', orders);\napp.use('/v1', localRouter);\napp.get('/', (req, res) => res.send('hi'));\n",
        "routes/users.js": "const router = express.Router();\nrouter.get('/:id', (req, res) => res.json({}));\n"
                           "module.exports = router;\n",
        "routes/api/index.js": "const router = require('express').Router();\nrouter.post('/chat', (req, res) => res.json({}));\n",
        "routes/orders.js": "const ordersRouter = Router();\nordersRouter.delete('/:id', (req, res) => res.end());\n"
                            "export default ordersRouter;\n",
        "routes/lost.js": "const router = express.Router();\nrouter.get('/x', (req, res) => res.end());\n",
    })
    assert routes == {("app.js", 6): ("/v1/ping", False), ("app.js", 11): ("/", False),
                      ("routes/users.js", 2): ("/users/:id", False), ("routes/api/index.js", 2): ("/api/chat", False),
                      ("routes/orders.js", 2): ("/orders/:id", False), ("routes/lost.js", 2): ("/x", True)}


def test_express_dynamic_mount_path_is_unknown():
    """app.use(PREFIX, router)는 경로가 실행할 때 정해진다. 경로를 생략한 mount(미들웨어 호출 뒤 포함)와 구분한다."""
    routes = js_routes({"app.js": "const app = express();\n"
                                  "const aRouter = express.Router();\naRouter.get('/a', (q, s) => s.end());\n"
                                  "const bRouter = express.Router();\nbRouter.get('/b', (q, s) => s.end());\n"
                                  "const cRouter = express.Router();\ncRouter.get('/c', (q, s) => s.end());\n"
                                  "const dRouter = express.Router();\ndRouter.get('/d', (q, s) => s.end());\n"
                                  "app.use(PREFIX, aRouter);\napp.use(`/api/${version}`, bRouter);\n"
                                  "app.use(cors(), cRouter);\napp.use(dRouter);\n"})
    assert sorted(routes.values()) == [("/a", True), ("/b", True), ("/c", False), ("/d", False)]


def test_prefix_changes_what_judge_sees():
    """접두어를 붙인 실제 주소로 판정한다: /admin Blueprint 안의 가드 없는 라우트는 관리자 경로다."""
    files = {"app.py": 'from flask import Flask\nfrom admin import bp\napp = Flask(__name__)\n'
                       'app.register_blueprint(bp, url_prefix="/admin")\n',
             "admin.py": 'bp = Blueprint("a", __name__)\n@bp.route("/users")\ndef users(): return "x"\n'}
    parsed = {path: (text, ast.parse(text)) for path, text in files.items()}
    found = python.routes("admin.py", files["admin.py"], parsed["admin.py"][1])
    python.add_prefixes(found, parsed)
    assert [h.rule_id for h in judge(found[0])] == ["authz-admin-route"]


def test_routes_land_in_context_without_handler_code(tmp_path):
    (tmp_path / "app.py").write_text('from flask import Flask\napp = Flask(__name__)\nSECRET = "x"\n'
                                     '@app.route("/a", methods=["POST"])\ndef a():\n    return SECRET\n', encoding="utf-8")
    with collect(Target("folder", str(tmp_path))) as ctx:
        RoutesAnalyzer().run(ctx)
        assert [r.to_result() for r in ctx.routes] == [
            {"methods": ["POST"], "path": "/a", "file": "app.py", "line": 4, "span": [5, 6], "function": "a",
             "prefix_unknown": False, "methods_guessed": False}]
