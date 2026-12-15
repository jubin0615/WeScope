"""로그 벤치(bench/logs/csic.py)의 변환: 요청 원문 → 접근 로그 → 규칙. 표본은 CSIC 2010과 같은 형식으로 직접 썼다."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("csic", Path(__file__).parents[1] / "bench" / "logs" / "csic.py")
csic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(csic)

RAW = """GET http://localhost:8080/shop/index.jsp HTTP/1.1
User-Agent: Mozilla/5.0
Host: localhost:8080


GET http://localhost:8080/shop/item.jsp?id=1%27+OR+%271%27%3D%271 HTTP/1.1
User-Agent: Mozilla "quoted"
Host: localhost:8080


POST http://localhost:8080/shop/add.jsp HTTP/1.1
User-Agent: Mozilla/5.0
Content-Length: 42

id=3&name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E
"""


def test_requests_become_access_log_lines():
    index, sqli, post = csic.requests(RAW)
    assert (index["target"], index["body"]) == ("/shop/index.jsp", "")
    assert post["method"] == "POST" and post["body"].startswith("id=3&name=")
    assert "\\x22quoted\\x22" in csic.line(sqli) and "script" not in csic.line(post)      # 본문은 접근 로그에 없다


def test_body_attacks_count_only_when_the_body_is_visible():
    result = csic.measure(csic.requests(RAW), {"/shop/index.jsp"})
    assert result["groups"]["all"] == {"requests": 3, "detected": 1, "detected_if_body_visible": 2}
    assert result["groups"]["post"]["detected"] == 0 and result["rules"] == {"log-sqli-attempt": 1}
    assert result["groups"]["new_path"]["requests"] == 2


def test_speed_pulls_every_line():
    assert csic.speed(csic.requests(RAW), lines=300)["lines"] == 300
