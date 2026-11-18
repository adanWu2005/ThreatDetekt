from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

# Cap input size: text-embedding-3-small accepts 8191 tokens per input; 8000 chars is far below.
MAX_EMBED_CHARS = 8000


class KnowledgeEntry(BaseModel):
    """One row of mitre_knowledge_base, minus the embedding."""

    model_config = ConfigDict(frozen=True)

    id: str
    category: Literal["MITRE_TECHNIQUE", "CISA_KEV"]
    name: str
    tactic: str | None
    description: str
    mitigation: str
    detection: str | None
    url: str | None

    def embedding_text(self) -> str:
        parts = [f"{self.id}: {self.name}"]
        if self.tactic:
            parts.append(f"Tactic: {self.tactic}")
        parts.append(self.description)
        if self.detection:
            parts.append(f"Detection: {self.detection}")
        parts.append(f"Mitigation: {self.mitigation}")
        return "\n".join(parts)[:MAX_EMBED_CHARS]
