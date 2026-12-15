"""Sigma 규칙의 일부만 해석한다 (RULES.md §10). 여기 없는 문법은 조용히 무시하지 않고 불러올 때 SigmaError.

- logsource: `category: webserver`(접근 로그) · `service: sshd`(auth.log)
- 수식어: contains · startswith · endswith · re · all. 목록은 OR. re 말고는 대소문자를 가리지 않는다 (Sigma 기본)
- condition: 이름 · `1 of 이름*` · `all of 이름*`를 `and` / `and not`으로 이은 것
- 개수 규칙: 같은 파일의 두 번째 문서 `correlation` (event_count, group-by c-ip, timespan ≤ 1h, gte)
경로·쿼리는 URL 디코딩(이중 인코딩 1회까지)한 값으로 비교한다.
"""
import re
from dataclasses import dataclass
from functools import cache
from typing import Callable
from urllib.parse import unquote, unquote_plus

import yaml

from wescope.paths import RULES_DIR


class SigmaError(ValueError):
    pass


def _decoded(value, once):
    return once(once(value)) if value else ""


FIELDS = {
    "access": {"cs-method": lambda e: e["method"], "cs-uri-stem": lambda e: _decoded(e["path"], unquote),
               "cs-uri-query": lambda e: _decoded(e["query"], unquote_plus), "sc-status": lambda e: e["status"],
               "c-useragent": lambda e: e["ua"], "c-ip": lambda e: e["ip"], "cs-referer": lambda e: e["referer"]},
    "auth": {"result": lambda e: e["extra"].get("result"), "user": lambda e: e["extra"].get("user"),
             "c-ip": lambda e: e["ip"]},
}
SOURCES = {(("category", "webserver"),): "access", (("service", "sshd"),): "auth"}
RULE_KEYS = {"title", "id", "name", "description", "references", "logsource", "detection"}
MAX_TIMESPAN = 3600            # 다시 계산하는 범위(scan.detect_alerts)가 앞 1시간까지만 읽는다


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str                           # 보는 로그: access / auth
    matches: Callable[[dict], bool]
    gte: int | None = None              # 개수 규칙: 같은 IP에서 timespan초 안에 gte건 이상
    timespan: int | None = None


def _only(data: dict, allowed: set, where: str):
    if unknown := set(data) - allowed:
        raise SigmaError(f"{where}: 지원하지 않는 항목 {sorted(unknown)}")


def _value_test(modifiers: list[str], value, where: str):
    if "re" in modifiers:
        pattern = re.compile(value)
        return lambda actual: bool(pattern.search(actual))
    if isinstance(value, str) and re.search(r"[*?]", value):
        raise SigmaError(f"{where}: 와일드카드(*, ?)는 지원하지 않아요. contains·re를 쓰세요")
    want = str(value).lower()
    test = {"contains": lambda a: want in a, "startswith": lambda a: a.startswith(want),
            "endswith": lambda a: a.endswith(want), None: lambda a: a == want}[modifiers[0] if modifiers else None]
    return lambda actual: test(actual.lower())


def _selection(body, kind: str, where: str):
    if not isinstance(body, dict) or not body:
        raise SigmaError(f"{where}: 필드: 값 형식만 지원해요")
    tests = []
    for key, wanted in body.items():
        name, *modifiers = key.split("|")
        if name not in FIELDS[kind]:
            raise SigmaError(f"{where}: 지원하지 않는 필드 {name}")
        join = all if "all" in modifiers else any
        modifiers = [m for m in modifiers if m != "all"]
        if len(modifiers) > 1 or not set(modifiers) <= {"contains", "startswith", "endswith", "re"}:
            raise SigmaError(f"{where}: 지원하지 않는 수식어 {key}")
        values = wanted if isinstance(wanted, list) else [wanted]
        if not values or not all(isinstance(v, (str, int)) for v in values):
            raise SigmaError(f"{where}: {key}의 값은 문자열·숫자 또는 그 목록이에요")
        tests.append((FIELDS[kind][name], join, [_value_test(modifiers, v, where) for v in values]))

    def matches(event):
        for read, join, checks in tests:
            actual = read(event)
            if actual is None or not join(check(str(actual)) for check in checks):
                return False
        return True
    return matches


def _condition(text: str, selections: dict, where: str):
    terms = []
    for part in re.split(r"\s+and\s+", text.strip()):
        negate, name = part.startswith("not "), part.removeprefix("not ").strip()
        if m := re.fullmatch(r"(1|all) of (\w+)\*", name):
            chosen = [s for key, s in selections.items() if key.startswith(m[2])]
            join = any if m[1] == "1" else all
        else:
            chosen, join = ([selections[name]] if name in selections else []), all
        if not chosen:
            raise SigmaError(f"{where}: 해석할 수 없는 condition '{part}'")
        terms.append((negate, join, chosen))
    return lambda event: all(join(s(event) for s in chosen) != negate for negate, join, chosen in terms)


def _base(doc: dict, where: str):
    _only(doc, RULE_KEYS, where)
    kind = SOURCES.get(tuple(sorted(doc["logsource"].items())))
    if kind is None:
        raise SigmaError(f"{where}: 지원하지 않는 logsource {doc['logsource']}")
    detection = dict(doc["detection"])
    condition = detection.pop("condition")
    if not isinstance(condition, str):
        raise SigmaError(f"{where}: condition은 문장 하나여야 해요")
    selections = {name: _selection(body, kind, f"{where}.{name}") for name, body in detection.items()}
    return kind, _condition(condition, selections, where)


def parse(text: str, where: str = "rule") -> Rule:
    """파일 하나 = 규칙 하나. 문서가 둘이면 첫 문서가 걸러낸 줄을 두 번째(correlation)가 센다."""
    docs = list(yaml.safe_load_all(text))
    if len(docs) not in (1, 2):
        raise SigmaError(f"{where}: 문서는 1개 또는 2개(개수 규칙)여야 해요")
    try:
        kind, matches = _base(docs[0], where)
        if len(docs) == 1:
            return Rule(docs[0]["id"], kind, matches)
        _only(docs[1], {"title", "id", "correlation"}, where)
        c = docs[1]["correlation"]
        _only(c, {"type", "rules", "group-by", "timespan", "condition"}, where)
        span = re.fullmatch(r"(\d+)([smh])", str(c["timespan"]))
        seconds = int(span[1]) * {"s": 1, "m": 60, "h": 3600}[span[2]] if span else 0
        if c["type"] != "event_count" or c["rules"] != [docs[0]["name"]] or c["group-by"] != ["c-ip"] \
                or set(c["condition"]) != {"gte"} or not 0 < seconds <= MAX_TIMESPAN:
            raise SigmaError(f"{where}: event_count · group-by [c-ip] · timespan 1h 이하 · gte만 지원해요")
        return Rule(docs[1]["id"], kind, matches, int(c["condition"]["gte"]), seconds)
    except KeyError as error:
        raise SigmaError(f"{where}: {error} 항목이 없어요") from None
    except re.error as error:
        raise SigmaError(f"{where}: 정규식 오류 {error}") from None


@cache
def rules() -> list[Rule]:
    return [parse(path.read_text(encoding="utf-8"), path.stem) for path in sorted((RULES_DIR / "logs").glob("*.yml"))]
