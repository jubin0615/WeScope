"""수정안 로컬 검증 (AI.md §3-4): 스냅샷 사본에 적용 → 문법 → 같은 탐지기로 재검사.

사용자 폴더는 건드리지 않는다. 스냅샷(이미 임시 폴더)을 한 번 더 복사해 그 위에서만 적용한다.
재검사 함수는 scan.py가 넘긴다 (llm은 analyzers를 import하지 않는다).
"""
import ast
import re
import shutil
import subprocess
import tempfile
from difflib import SequenceMatcher
from pathlib import Path

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Parser

from wescope.llm.guards import UNSUPPORTED, diff_files, safe_path, with_git_headers

_GRAMMARS = {".js": tree_sitter_javascript.language, ".jsx": tree_sitter_javascript.language,
             ".mjs": tree_sitter_javascript.language, ".cjs": tree_sitter_javascript.language,
             ".ts": tree_sitter_typescript.language_typescript, ".tsx": tree_sitter_typescript.language_tsx}


def syntax_error(path: Path) -> str | None:
    """문법 오류 설명, 없으면 None. 검사할 수 없는 언어도 None."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".py":
        try:
            ast.parse(text)
        except SyntaxError as error:
            return f"{error.lineno}번째 줄 근처"
        return None
    grammar = _GRAMMARS.get(path.suffix)
    if grammar is None:
        return None
    root = Parser(Language(grammar())).parse(text.encode("utf-8")).root_node
    if not root.has_error:
        return None
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            return f"{node.start_point[0] + 1}번째 줄 근처"
        stack.extend(reversed(node.children))
    return "구문을 해석하지 못했어요"


def _changes_at(original, revised, opcodes, finding, siblings):
    """원본 경고 범위와 겹치는 실제 변경과 대응하는 사본 줄. diff 문맥이나 앞줄 삽입은 변경이 아니다."""
    start = finding.location.line - 1
    end = finding.location.end_line or start + 1
    if start < 0:
        return False, range(0, 1)
    modified, region = False, []
    for tag, i, j, k, l in opcodes:
        if tag == "insert":
            modified |= start < i < end
        elif max(i, start) < min(j, end):
            modified |= tag != "equal"
            if tag == "equal" or j - i == l - k:
                region.extend((k + max(start, i) - i, k + min(end, j) - i))
            else:
                region.extend((k, l))
    projected = range(min(region) + 1, max(region) + 1) if region else range(0)
    # 한 줄에 쿠키 옵션이 여러 개일 수 있다. 선택한 불리언 리터럴만 바뀌었다면
    # 같은 줄의 다른 속성은 그대로다. 나머지 변경은 보수적으로 검토 대상으로 남긴다.
    if modified and siblings and end == start + 1 and len(projected) == 1:
        keys = "|".join(map(re.escape, siblings))
        options = re.compile(rf"""(\b(?:{keys})\b["']?\s*\]?\s*[:=]\s*)(?:True|False)\b""")
        old = options.sub(r"\1?", original[start])
        new = options.sub(r"\1?", revised[projected.start - 1])
        modified = old != new
    return modified, projected


def _selection_scope(root, copy, changed, group, before):
    """선택한 항목과 같은 규칙의 나머지 항목, 수정한 파일 안의 다른 경고를 매핑한다."""
    selected = {f.fingerprint for f in group}
    scope, files, siblings = [], {}, {}
    for f in group:
        kind = f.extra.get("kind")
        if f.rule_id == "config-cookie-flags" and kind in {"SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY"}:
            siblings.setdefault((f.location.file, f.location.line), set()).add(kind)
    for f in before:
        path, line = f.location.file, f.location.line
        picked = f.fingerprint in selected
        if not picked and (f.change in {"fixed", "unknown"} or (f.rule_id != group[0].rule_id and path not in changed)):
            continue
        edited, projected = False, range(line, (f.location.end_line or line) + 1)
        if path in changed and line > 0:
            if path not in files:
                a = (root / path).read_text(encoding="utf-8", errors="surrogateescape").splitlines()
                b = (copy / path).read_text(encoding="utf-8", errors="surrogateescape").splitlines()
                files[path] = a, b, SequenceMatcher(None, a, b).get_opcodes()
            a, b, ops = files[path]
            same_line = siblings.get((path, line)) if not picked and f.rule_id == "config-cookie-flags" else None
            edited, projected = _changes_at(a, b, ops, f, same_line)
        scope.append((f, picked, edited, projected))
    return scope


def _selection_results(scope, rule, after, incomplete, uncertain_settings, created):
    rows, unselected_after, changes = [], set(), []
    by_id = {f.fingerprint: f for f in after}
    for f, picked, edited, projected in scope:
        path, kind = f.location.file, f.extra.get("kind")
        match = by_id.get(f.fingerprint)
        if match is None:
            # 같은 줄의 이웃 옵션만 고쳐도 전체 줄에 기반한 지문은 새로 생긴다.
            match = next((a for a in after if a.rule_id == f.rule_id and a.location.file == path
                          and a.extra.get("kind") == kind and a.location.line in projected), None)
        uncertain = bool(incomplete) or f.source == "ai" or (path, kind) in uncertain_settings
        if picked and match is None and kind:
            match = next((a for a in after if a.rule_id == f.rule_id and a.location.file in created
                          and a.extra.get("kind") == kind), None)
            uncertain |= any((new_file, kind) in uncertain_settings for new_file in created)
        if picked:
            status = "remaining" if match else ("unknown" if uncertain else "resolved")
        elif edited or (not match and not uncertain):
            status = "changed"
            changes.append(f"선택하지 않은 경고가 바뀌었어요: {path}:{f.location.line}" + (f" ({kind})" if kind else ""))
        else:
            status = "unchanged" if match else "unknown"
        if not picked and match:
            # 선택 밖의 변경은 별도로 알린다. 그 경고를 '선택한 문제가 남음'에 다시 세지 않는다.
            unselected_after.add(match.fingerprint)
        if picked or f.rule_id == rule or status == "changed":
            rows.append({"fingerprint": f.fingerprint, "rule_id": f.rule_id, "file": path, "line": f.location.line,
                         "kind": kind, "selected": picked, "status": status})
    return rows, unselected_after, changes


def verify(root: Path, diff: str, redactor, group, before, rescan, *, selected_only=False) -> dict:
    """→ {"status": verified|partial|failed, "apply", "syntax", "rescan", "reasons": [...]}.
    group: 고치려는 발견들, before: 이번 검사의 전체 발견,
    rescan(folder)는 발견 목록과 불완전한 탐지기 id 목록, 선택적으로 값이 미확정인 (파일, 쿠키 설정 이름) 집합을 준다."""
    checks = {"status": "failed", "apply": False, "syntax": None, "rescan": None, "reasons": []}
    reasons = checks["reasons"]
    rule = group[0].rule_id
    group_files = {f.location.file for f in group}
    changed, created, deleted = diff_files(diff)
    touched = changed | created
    if deleted or any(line.startswith(UNSUPPORTED) for line in diff.splitlines()):
        reasons.append("파일을 지우거나 이름·권한을 바꾸는 수정안은 받지 않아요")
        return checks
    if not touched:
        reasons.append("diff에서 바꾸는 파일을 찾지 못했어요 (unified diff 형식이 아님)")
        return checks
    outside = sorted(p for p in touched if not safe_path(p)) or sorted(changed - group_files)
    if outside:
        reasons.append("고칠 대상이 아닌 파일을 바꿨어요: " + ", ".join(outside))
        return checks

    with tempfile.TemporaryDirectory(prefix="wescope-fix-") as work:
        copy = Path(work) / "root"
        shutil.copytree(root, copy)
        for path in changed:
            file = copy / path
            if not file.is_file():
                reasons.append(f"없는 파일을 고치려고 했어요: {path}")
                return checks
            # 보낸 코드는 LF였다. Windows 체크아웃(CRLF)에 LF diff를 적용하면 실패하므로 사본만 LF로 맞춘다
            file.write_bytes(file.read_bytes().replace(b"\r\n", b"\n"))
        patch = Path(work) / "fix.diff"
        patch.write_text(with_git_headers(redactor.reveal(diff)), encoding="utf-8", newline="\n")
        done = subprocess.run(["git", "apply", "--recount", "--whitespace=nowarn", str(patch)], cwd=copy,
                              capture_output=True)
        if done.returncode:
            first = (done.stderr.decode("utf-8", "replace").strip().splitlines() or ["알 수 없는 오류"])[0]
            message = redactor.hide(first)   # git이 실패한 줄을 인용하면 복원한 비밀값이 들어 있을 수 있다
            reasons.append(f"diff를 적용하지 못했어요: {message}")
            return checks
        checks["apply"] = True
        scope = _selection_scope(root, copy, changed, group, before) if selected_only else []
        if selected_only:
            # 문법 검사나 재검사에 실패해도 사본에서 직접 확인한 범위 밖 편집은 알려준다.
            rows, _, edits = _selection_results(scope, rule, [], True, set(), created)
            checks["selection"] = rows
            reasons.extend(edits)

        errors = [f"{p}: 문법 오류 ({e})" for p in sorted(touched) if (e := syntax_error(copy / p))]
        checks["syntax"] = not errors
        if errors:
            reasons.extend(errors)
            return checks

        try:
            after, incomplete, *details = rescan(copy)
            uncertain_settings = details[0] if details else set()
        except Exception as error:   # 재검사가 안 되면 적용·문법까지만 확인된 것
            reasons.append(f"재검사를 하지 못했어요: {type(error).__name__}")
            checks["status"] = "partial"
            return checks

    ours = {f.fingerprint for f in group}
    others = {f.fingerprint for f in before if f.rule_id == rule} - ours        # 오탐 표시 등으로 그룹에서 뺀 것
    unselected_after, changes = set(), []
    if selected_only:
        rows, unselected_after, changes = _selection_results(scope, rule, after, incomplete, uncertain_settings, created)
        checks["selection"] = rows
        reasons.extend(reason for reason in changes if reason not in reasons)
        others |= unselected_after
    # 새로 만든 파일도 본다: 문제를 다른 파일로 옮기기만 한 수정안은 고친 게 아니다
    remaining = [f for f in after if f.rule_id == rule and f.location.file in group_files | touched
                 and f.fingerprint not in others]
    known = {f.fingerprint for f in before} | unselected_after
    new = [f for f in after if f.location.file in touched and f.rule_id != rule and f.fingerprint not in known]
    reasons += [f"문제가 남아 있어요: {f.location.file}:{f.location.line}" for f in remaining]
    reasons += [f"새 위험 후보가 생겼어요: {f.rule_id} {f.location.file}:{f.location.line}" for f in new]
    if incomplete:     # 탐지기가 끝까지 못 돌았으면 "발견 없음"이 "고쳐짐"을 뜻하지 않는다
        reasons.append("재검사를 끝까지 하지 못했어요: " + ", ".join(incomplete))
    checks["rescan"] = not remaining and not new and not incomplete and not changes
    if selected_only and checks["rescan"] and any(row["selected"] and row["status"] != "resolved" for row in rows):
        reasons.append("선택한 경고가 모두 해소됐는지 정적 재검사로 확인할 수 없어요")
        checks["rescan"] = None
    if rule == "config-cookie-flags":
        targets = {(f.location.file, f.extra.get("kind")) for f in group if f.location.line > 0}
        flags = {flag for _, flag in targets}
        for path, flag in sorted(uncertain_settings):
            if (path, flag) in targets or (path in created and flag in flags):
                reasons.append(f"{path}의 {flag} 값을 코드에서 확인할 수 없어요")
                if checks["rescan"] is True:
                    checks["rescan"] = None
    checks["status"] = "verified" if checks["rescan"] else "partial"
    if group[0].source == "ai":
        # 정적 재검사는 ChatGPT가 찾은 발견을 원래 못 찾으므로 '사라졌다'가 고쳤다는 뜻이 아니다 (AI.md §3-4).
        # 새 위험이 생겼는지는 위에서 그대로 봤다. 판정 불가(None)로 두고 partial
        reasons.insert(0, "정적 분석으로는 다시 확인할 수 없는 ChatGPT 발견이에요 (적용·문법만 확인했어요)")
        checks["rescan"], checks["status"] = None, "partial"
    return checks
