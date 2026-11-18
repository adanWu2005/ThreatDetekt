"""Parse the official MITRE ATT&CK Enterprise STIX 2.1 bundle into knowledge entries."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.knowledge.models import KnowledgeEntry

MITRE_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)

NO_MITIGATION = (
    "No official ATT&CK mitigation is mapped to this technique; rely on the detection guidance."
)


def _active(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def _mitre_ref(obj: dict[str, Any]) -> dict[str, Any] | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref  # type: ignore[no-any-return]
    return None


def parse_mitre_bundle(bundle: dict[str, Any]) -> list[KnowledgeEntry]:
    objects: list[dict[str, Any]] = bundle["objects"]

    # Tactic shortname (e.g. "initial-access") -> "TA0001 Initial Access"
    tactics: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") == "x-mitre-tactic" and _active(obj):
            ref = _mitre_ref(obj)
            if ref:
                tactics[obj["x_mitre_shortname"]] = f"{ref['external_id']} {obj['name']}"

    courses = {
        o["id"]: o for o in objects if o.get("type") == "course-of-action" and _active(o)
    }

    mitigations: dict[str, list[str]] = defaultdict(list)
    for rel in objects:
        if (
            rel.get("type") == "relationship"
            and rel.get("relationship_type") == "mitigates"
            and _active(rel)
            and rel.get("source_ref") in courses
            and str(rel.get("target_ref", "")).startswith("attack-pattern--")
        ):
            course = courses[rel["source_ref"]]
            course_ref = _mitre_ref(course)
            label = course["name"]
            if course_ref:
                label = f"{label} ({course_ref['external_id']})"
            how = (rel.get("description") or course.get("description") or "").strip()
            mitigations[rel["target_ref"]].append(f"{label}: {how}" if how else label)

    entries: list[KnowledgeEntry] = []
    for obj in objects:
        if obj.get("type") != "attack-pattern" or not _active(obj):
            continue
        ref = _mitre_ref(obj)
        if ref is None:
            continue
        phases = [
            p["phase_name"]
            for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        tactic = ", ".join(tactics.get(p, p) for p in phases) or None
        mitigation = "\n".join(mitigations.get(obj["id"], [])) or NO_MITIGATION
        entries.append(
            KnowledgeEntry(
                id=ref["external_id"],
                category="MITRE_TECHNIQUE",
                name=obj["name"],
                tactic=tactic,
                description=(obj.get("description") or obj["name"]).strip(),
                mitigation=mitigation,
                detection=(obj.get("x_mitre_detection") or "").strip() or None,
                url=ref.get("url"),
            )
        )
    return sorted(entries, key=lambda e: e.id)
