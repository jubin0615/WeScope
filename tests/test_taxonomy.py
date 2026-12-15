from wescope.models.finding import SEVERITIES
from wescope.paths import RULES_DIR
from wescope.taxonomy import catalog, owasp

# RULES.md §2의 M1 규칙과 문서에 적힌 OWASP 2025 코드 (CWE에서 자동 계산된 값이 문서와 같아야 한다)
M1_RULES = {
    "secret-env-file": "A01:2025", "secret-credential-file": "A01:2025", "secret-hardcoded": "A07:2025",
    "secret-frontend-env": "A01:2025", "secret-client-bundle": "A07:2025", "secret-infra-config": "A07:2025",
    "secret-dev-tool": "A07:2025", "secret-data-file": "A01:2025", "secret-doc": "A07:2025", "git-hygiene": None,
    "authz-admin-route": "A01:2025", "authz-idor": "A01:2025", "authz-no-auth-write": "A07:2025",
    "authz-jwt-no-verify": "A04:2025", "authz-csrf-exempt": "A01:2025",
    "inject-sql": "A05:2025", "inject-code": "A05:2025", "inject-command": "A05:2025", "inject-xss": "A05:2025",
    "inject-xss-template": "A05:2025", "inject-path": "A01:2025", "inject-ssrf": "A01:2025",
    "inject-deserialize": "A08:2025", "inject-upload": "A06:2025", "inject-open-redirect": "A01:2025",
    "inject-xxe": "A02:2025", "inject-nosql": None,   # CWE-943은 OWASP 2025 공식 CWE 목록에 없다
    "config-debug": "A02:2025", "config-cors-wildcard": "A02:2025",
    "config-cors-credentials": "A02:2025", "config-cookie-flags": "A02:2025", "config-weak-secret": "A04:2025",
    "config-weak-hash": "A04:2025", "config-tls-verify-off": "A07:2025", "config-default-credential": "A07:2025",
    "config-error-exposure": "A10:2025", "config-fail-open": "A10:2025", "config-swallowed-exception": "A10:2025",
}
# RULES.md §9 사이트 점검 규칙
LIVE_RULES = {
    "live-https-redirect": "A04:2025", "live-header-missing": "A06:2025", "live-version-exposed": "A01:2025",
    "live-cookie-flags": "A02:2025", "live-exposed-file": "A01:2025", "live-directory-listing": "A01:2025",
    "live-debug-page": "A02:2025", "live-api-docs": "A01:2025", "live-admin-path": "A01:2025",
    "live-source-map": "A01:2025", "live-bundle-secret": "A07:2025", "live-cors-reflect": "A02:2025",
}

# RULES.md §10 로그 탐지 규칙. 주입 계열과 CWE가 분명한 것만 OWASP로 분류된다
LOG_RULES = {
    "log-sensitive-file-served": "A01:2025", "log-scanner-probe": None, "log-scanner-ua": None,
    "log-sqli-attempt": "A05:2025", "log-xss-attempt": "A05:2025", "log-path-traversal": "A01:2025",
    "log-cmd-injection": "A05:2025", "log-brute-force-login": "A07:2025", "log-error-spike": None,
    "log-ai-route-spike": None, "log-ssh-brute-force": "A07:2025", "log-ssh-new-login": None,
    "log-app-error-after-attack": None, "modsec-sqli": "A05:2025", "modsec-xss": "A05:2025", "modsec-rce": "A05:2025",
    "modsec-lfi": "A01:2025", "modsec-other": None,
}


def test_catalog_has_exactly_the_m1_and_live_rules():
    assert set(catalog.rules_of("code")) == set(M1_RULES)
    assert set(catalog.rules_of("live")) == set(LIVE_RULES)
    assert set(catalog.rules_of("logs")) == set(LOG_RULES)


def test_owasp_is_derived_from_cwe_as_documented():
    for rule_id, expected in {**M1_RULES, **LIVE_RULES, **LOG_RULES}.items():
        assert owasp.classify(catalog.rule(rule_id)["cwe"]) == expected, rule_id
    assert owasp.classify("CWE-1004") == "A02:2025" and owasp.classify("CWE-1275") == "A01:2025"   # 쿠키 세부 CWE


def test_owasp_catalog_one_cwe_one_category():
    items = catalog.owasp_top10()
    assert [i["code"] for i in items] == [f"A{n:02d}:2025" for n in range(1, 11)]
    assert len(owasp._index()) == sum(len(i["cwes"]) for i in items) == 249


def test_every_rule_has_complete_korean_metadata():
    areas = {a["code"] for a in catalog.ws_areas()}
    for rule in catalog.rules().values():
        assert rule["category"] in areas
        assert rule["severity"] in SEVERITIES and rule["confidence"] in ("Likely", "Potential")
        for field in ("title_ko", "tech_name_ko", "why_ko", "fix_ko", "avoid_ko", "fix_example", "limitations_ko"):
            assert rule[field] and rule[field].strip(), f"{rule['id']}.{field}"


def test_semgrep_rule_ids_belong_to_catalog():
    import yaml
    for path in (RULES_DIR / "semgrep").glob("*.yml"):
        for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]:
            assert rule["id"].split("--")[0] in catalog.rules(), rule["id"]


def test_every_rule_has_an_official_basis():
    """규칙마다 CWE 또는 ASVS 5.0 항목이 있어야 한다. 근거 파일에 없는 규칙·없는 규칙의 근거도 허용하지 않는다."""
    import re
    std = catalog.standards()
    assert set(std["asvs"]) == set(catalog.rules())
    assert len(std["top25"]) == 25 == len(set(std["top25"]))
    for rule in catalog.rules().values():
        assert rule["cwe"] or rule["asvs"], rule["id"]
        assert all(re.fullmatch(r"\d{1,2}\.\d{1,2}\.\d{1,2}", a) for a in rule["asvs"]), rule["id"]
    assert catalog.rule("inject-sql")["top25"] == 2 and catalog.rule("config-debug")["top25"] is None
