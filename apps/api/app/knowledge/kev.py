"""Parse the CISA Known Exploited Vulnerabilities catalog into knowledge entries."""

from __future__ import annotations

from typing import Any

from app.knowledge.models import KnowledgeEntry

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


def parse_kev_catalog(catalog: dict[str, Any]) -> list[KnowledgeEntry]:
    entries: list[KnowledgeEntry] = []
    for vuln in catalog["vulnerabilities"]:
        cve_id: str = vuln["cveID"]
        vendor = vuln.get("vendorProject", "").strip()
        product = vuln.get("product", "").strip()
        subject = f"{vendor} {product}".strip()
        description = (
            f"{vuln.get('shortDescription', '').strip()} "
            f"Affected: {subject}. CISA KEV added {vuln.get('dateAdded', 'unknown')}; "
            f"remediation due {vuln.get('dueDate', 'unknown')}; "
            f"known ransomware campaign use: {vuln.get('knownRansomwareCampaignUse', 'Unknown')}."
        ).strip()
        entries.append(
            KnowledgeEntry(
                id=cve_id,
                category="CISA_KEV",
                name=vuln.get("vulnerabilityName") or cve_id,
                tactic=None,
                description=description,
                mitigation=(vuln.get("requiredAction") or "").strip()
                or "Apply vendor mitigations per CISA BOD 22-01.",
                detection=None,
                url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            )
        )
    return sorted(entries, key=lambda e: e.id)
