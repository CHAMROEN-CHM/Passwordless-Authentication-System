"""Organization-scoped demo records for the demo applications.

The applications have no database. Each organization gets its own deterministic set of FICTIONAL records,
derived from the organization id. Isolation is by construction: every lookup takes the signed-in person's
organization id (from the verified tokens, never from the request) and searches only that organization's
records, so another organization's record id is simply "not found" (404) - the same answer as an id that never
existed.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

RECORD_NAMESPACE = uuid.UUID("6f1c3d2e-9a8b-4c7d-8e6f-5a4b3c2d1e0f")


@dataclass(frozen=True, slots=True)
class Record:
    id: uuid.UUID
    organization_id: uuid.UUID
    kind: str
    fields: tuple[tuple[str, str], ...]

    def get(self, name: str) -> str:
        return dict(self.fields)[name]


def pick(organization_id: uuid.UUID, kind: str, number: int, salt: str, options: Sequence[str]) -> str:
    """Deterministic, uniform-enough choice (not a security mechanism - only demo data)."""
    digest = hashlib.sha256(f"{organization_id}:{kind}:{number}:{salt}".encode()).hexdigest()
    return options[int(digest, 16) % len(options)]


def record_id(organization_id: uuid.UUID, kind: str, number: int) -> uuid.UUID:
    return uuid.uuid5(RECORD_NAMESPACE, f"{organization_id}:{kind}:{number}")


def find(records: Sequence[Record], organization_id: uuid.UUID, raw_id: str) -> Record | None:
    """The record with this id INSIDE this organization's records, or None (malformed, foreign or unknown)."""
    try:
        wanted = uuid.UUID(raw_id)
    except ValueError:
        return None
    for record in records:
        if record.id == wanted and record.organization_id == organization_id:
            return record
    return None
