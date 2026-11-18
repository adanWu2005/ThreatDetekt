"""Parse the REAL MITRE ATT&CK bundle and CISA KEV catalog downloaded live."""

from __future__ import annotations

import re
from typing import Any

import pytest

from app.knowledge.kev import parse_kev_catalog
from app.knowledge.mitre import NO_MITIGATION, parse_mitre_bundle

pytestmark = pytest.mark.live


def test_mitre_techniques_parse(mitre_bundle: dict[str, Any]) -> None:
    entries = parse_mitre_bundle(mitre_bundle)
    by_id = {e.id: e for e in entries}

    assert len(entries) > 500
    assert len(by_id) == len(entries), "technique IDs must be unique"
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", e.id) for e in entries)

    t1190 = by_id["T1190"]
    assert t1190.name == "Exploit Public-Facing Application"
    assert t1190.tactic is not None and "TA0001 Initial Access" in t1190.tactic
    assert t1190.mitigation != NO_MITIGATION, "T1190 has official mitigations in ATT&CK"
    assert t1190.url and t1190.url.startswith("https://attack.mitre.org/techniques/T1190")

    assert "T1059" in by_id  # Command and Scripting Interpreter
    assert "T1078" in by_id  # Valid Accounts


def test_mitre_tactics_cover_initial_access_through_impact(mitre_bundle: dict[str, Any]) -> None:
    entries = parse_mitre_bundle(mitre_bundle)
    seen = {m for e in entries if e.tactic for m in re.findall(r"TA\d{4}", e.tactic)}
    assert "TA0001" in seen  # Initial Access
    assert "TA0040" in seen  # Impact


def test_cisa_kev_parse(kev_catalog: dict[str, Any]) -> None:
    entries = parse_kev_catalog(kev_catalog)
    by_id = {e.id: e for e in entries}

    assert len(entries) > 1000
    assert all(re.fullmatch(r"CVE-\d{4}-\d{4,7}", e.id) for e in entries)

    log4shell = by_id["CVE-2021-44228"]
    assert "Log4j" in log4shell.name or "Log4j" in log4shell.description
    assert log4shell.category == "CISA_KEV"
    assert log4shell.url == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"


def test_embedding_text_is_bounded(mitre_bundle: dict[str, Any]) -> None:
    for entry in parse_mitre_bundle(mitre_bundle):
        assert len(entry.embedding_text()) <= 8000
