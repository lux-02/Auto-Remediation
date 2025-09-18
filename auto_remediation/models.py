from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import List, Optional


class ExposureSource(Enum):
    GITLEAKS = "gitleaks"
    TRUFFLEHOG = "trufflehog"
    UNKNOWN = "unknown"


@dataclass
class ExposureLocation:
    file_path: Path
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    commit: Optional[str] = None
    branch: Optional[str] = None


@dataclass
class Exposure:
    secret_type: str
    service: str
    fingerprint: str
    remediation_targets: List[str]
    source: ExposureSource
    locations: List[ExposureLocation] = field(default_factory=list)
    raw_rule_name: Optional[str] = None
    metadata: dict = field(default_factory=dict)

    def merge(self, other: "Exposure") -> None:
        if self.fingerprint != other.fingerprint:
            raise ValueError("Cannot merge exposures with different fingerprints")
        if other.service and other.service not in {self.service, "unknown"}:
            self.service = other.service
        self.remediation_targets = sorted(set(self.remediation_targets + other.remediation_targets))
        self.locations.extend(other.locations)
        if not self.raw_rule_name:
            self.raw_rule_name = other.raw_rule_name
        self.metadata.update(other.metadata)

