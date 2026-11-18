"""Seed Supabase pgvector with the real MITRE ATT&CK Enterprise + CISA KEV datasets.

Usage (from apps/api):
    python scripts/seed_mitre_kb.py --dry-run   # download + parse only (no OpenAI, no DB)
    python scripts/seed_mitre_kb.py             # download, embed, upsert
"""

from __future__ import annotations

import argparse
import asyncio

from app.config import get_settings
from app.knowledge.seeder import seed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="download and parse only")
    parser.add_argument("--refresh", action="store_true", help="re-embed rows already stored")
    args = parser.parse_args()

    report = asyncio.run(seed(get_settings(), dry_run=args.dry_run, refresh=args.refresh))
    print(f"MITRE ATT&CK techniques parsed : {report.mitre_techniques}")
    print(f"CISA KEV entries parsed        : {report.cisa_kev}")
    if args.dry_run:
        print("Dry run: nothing embedded or written.")
    else:
        print(f"Embeddings generated           : {report.embedded}")
        print(f"Rows upserted                  : {report.upserted}")


if __name__ == "__main__":
    main()
