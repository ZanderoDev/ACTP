"""Shared label algebra, risk levels and error type."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import IntEnum
from typing import FrozenSet, List, Optional


PUBLIC_READERS: FrozenSet[str] = frozenset({"*"})


class IntegrityLevel(IntEnum):
    TRUSTED = 0      # User / verified internal tools
    ENDORSED = 1     # Finite-entropy schema output from quarantined q_extract
    SANITIZED_STRUCTURAL = 1  # Alias for 3-Tier Biba Lattice (allowed in LOW_WRITE, blocked in HIGH_SINK)
    UNTRUSTED = 2    # Raw external / unverified data



class RiskLevel(IntEnum):
    READ_ONLY = 0
    LOW_WRITE = 1
    HIGH_SINK = 2

    @property
    def default_max_integrity(self) -> IntegrityLevel:
        return (IntegrityLevel.UNTRUSTED, IntegrityLevel.ENDORSED, IntegrityLevel.TRUSTED)[self]


@dataclass(frozen=True)
class CapabilityLabel:
    integrity: IntegrityLevel
    readers: FrozenSet[str] = PUBLIC_READERS
    provenance: str = "root"

    @staticmethod
    def join_readers(a: FrozenSet[str], b: FrozenSet[str]) -> FrozenSet[str]:
        if "*" in a:
            return b
        if "*" in b:
            return a
        return a & b

    @classmethod
    def combine(cls, labels: List["CapabilityLabel"], op_tag: str) -> "CapabilityLabel":
        if not labels:
            return cls(IntegrityLevel.TRUSTED, PUBLIC_READERS, op_tag)
        integ = max(lb.integrity for lb in labels)
        rds = PUBLIC_READERS
        for lb in labels:
            rds = cls.join_readers(rds, lb.readers)
        prov_in = "|".join([op_tag] + [lb.provenance for lb in labels]).encode("utf-8")
        prov = hashlib.sha256(prov_in).hexdigest()[:16]
        return cls(integrity=integ, readers=rds, provenance=prov)

    def allows_egress(self, principal: str) -> bool:
        return ("*" in self.readers) or (principal in self.readers)

    def canonical(self) -> str:
        """Includes integrity, readers, AND provenance so distinct sources are never conflated."""
        # Keep existing unambiguous CIDs readable across upgrades.
        if all(reader and "," not in reader and ";" not in reader for reader in self.readers):
            return f"i={int(self.integrity)};r={','.join(sorted(self.readers))};p={self.provenance}"
        import json
        return json.dumps([int(self.integrity), sorted(self.readers), self.provenance], separators=(",", ":"))


class ACTPError(Exception):
    def __init__(self, code: str, message: str, suggestions: Optional[List[str]] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.suggestions = suggestions or []
