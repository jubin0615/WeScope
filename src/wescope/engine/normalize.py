"""RawHit → Finding: 규칙 메타 결합, CWE→OWASP, 마스킹, 지문, 중복 병합, 정렬."""
import ast
import hashlib
import re

from wescope.models.finding import SEVERITIES, Finding, Location
from wescope.taxonomy import catalog, owasp


def sort_key(f: Finding):
    return (SEVERITIES.index(f.severity), f.location.file, f.location.line, f.rule_id)


def code_identity(ctx, hit) -> str:
    """줄 번호 대신 코드 내용으로 같은 발견을 알아본다. 비밀값은 마스킹한 뒤 쓴다."""
    if hit.line <= 0:   # 파일 단위 발견
        return f"{hit.file}|{hit.extra.get('kind', '')}"
    lines = (ctx.text(hit.file) or "").splitlines()
    line = ctx.secrets.mask(lines[hit.line - 1].strip() if hit.line <= len(lines) else hit.evidence)
    if hit.file.endswith(".py"):
        try:
            return ast.unparse(ast.parse(line))   # 따옴표·공백 차이 제거
        except SyntaxError:
            pass                                  # 여러 줄 문장의 일부
    return re.sub(r"\s+", " ", line)


EVIDENCE_MAX = 200   # 저장하는 증거 조각 길이. 압축된 번들 한 줄이 통째로 결과·화면·ChatGPT로 가지 않게


def clip_evidence(text: str) -> str:
    """마스킹한 증거를 200자 이하로 자른다. 화면이 사이트 점검의 번들 비밀값과 코드 발견을 가린 값(앞 4자 + ••••)으로
    맞추므로(site.js codeCauses) 첫 가린 값 둘레를 남기고, 그 밖에 있는 가린 값은 뒤에 붙인다 (한 줄에 비밀값이 여럿인 번들)."""
    if len(text) <= EVIDENCE_MAX:
        return text
    masked = list(dict.fromkeys(text[max(m.start() - 4, 0):m.start() + 4] for m in re.finditer("••••", text)))
    kept, room = [], EVIDENCE_MAX // 2   # 앞 조각이 읽힐 만큼은 남긴다
    for value in masked[1:]:
        if len(value) + 2 > room:
            break
        kept.append(value)
        room -= len(value) + 2
    window = _window(text, EVIDENCE_MAX - sum(len(v) + 2 for v in kept))
    return window + "".join(" …" + v for v in kept if v not in window)


def _window(text: str, size: int) -> str:
    """size자 이하 조각: 앞부분, 첫 가린 값이 뒤쪽에 있으면 그 둘레."""
    mark = text.find("••••")
    if mark < size - 20:
        return text[:size - 1] + "…"
    start = mark - size // 2
    if start + size - 1 >= len(text):
        return "…" + text[-(size - 1):]
    return "…" + text[start:start + size - 2] + "…"


def fingerprint(rule_id: str, file: str, identity: str) -> str:
    return hashlib.sha256(f"{rule_id}|{file}|{identity}".encode()).hexdigest()[:16]


def _masked(value, secrets, top=True):
    """extra 값의 비밀값을 가린다. 사이트 점검의 observed처럼 안에 든 dict·list는 모양과 숫자를 그대로 둔다."""
    if isinstance(value, dict):
        return {k: _masked(v, secrets, False) for k, v in value.items()}
    if isinstance(value, list):
        return [_masked(v, secrets, False) for v in value]
    if isinstance(value, str) or top:
        return secrets.mask(str(value))
    return value


def normalize(hits, ctx) -> list[Finding]:
    findings: dict[str, Finding] = {}
    for hit in hits:
        rule = catalog.rule(hit.rule_id)
        identity = code_identity(ctx, hit)
        if suffix := hit.extra.get("identity_suffix"):
            identity = f"{identity}|{suffix}"
        fp = fingerprint(hit.rule_id, hit.file, identity)
        if fp in findings:
            continue          # 같은 규칙·같은 코드 → 하나로
        confidence = hit.confidence or rule["confidence"]
        cwe = hit.extra.get("cwe") or rule["cwe"]
        findings[fp] = Finding(
            rule_id=hit.rule_id, category=rule["category"], cwe=cwe, owasp=owasp.classify(cwe),
            owasp_ai=list(rule["owasp_ai"]), severity=hit.severity or rule["severity"], confidence=confidence,
            title_ko=rule["title_ko"], tech_name_ko=rule["tech_name_ko"], why_ko=rule["why_ko"],
            fix_ko=rule["fix_ko"], avoid_ko=rule["avoid_ko"], fix_example=rule["fix_example"],
            limitations_ko=rule["limitations_ko"],
            location=Location(hit.file, hit.line, hit.end_line, hit.scope.route if hit.scope else None),
            evidence=clip_evidence(ctx.secrets.mask(hit.evidence)), fingerprint=fp, source=hit.source,
            confidence_source="flow" if confidence == "Likely" else "absence",
            scope=hit.scope, extra={k: _masked(v, ctx.secrets) for k, v in hit.extra.items()})
    return sorted(findings.values(), key=sort_key)
