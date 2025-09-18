from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Iterable, List

from .models import Exposure


def build_rotation_report(exposures: Iterable[Exposure]) -> List[dict]:
    report = []
    for exposure in exposures:
        locations = [
            {
                "file": str(loc.file_path),
                "line_start": loc.line_start,
                "line_end": loc.line_end,
                "commit": loc.commit,
                "branch": loc.branch,
            }
            for loc in exposure.locations
        ]
        entry = {
            "service": exposure.service,
            "secret_type": exposure.secret_type,
            "fingerprint": exposure.fingerprint,
            "remediation_targets": exposure.remediation_targets,
            "sources": sorted({loc["file"] for loc in locations}),
            "locations": locations,
            "source_tool": exposure.source.value,
            "raw_rule_name": exposure.raw_rule_name,
        }
        if exposure.metadata:
            entry["metadata"] = exposure.metadata
        report.append(entry)
    return sorted(report, key=lambda item: (item["service"], item["secret_type"], item["fingerprint"]))


def write_json_report(report: List[dict], output_path: Path) -> None:
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def write_markdown_report(report: List[dict], output_path: Path) -> None:
    lines: List[str] = ["# Secret Rotation Report", ""]
    if not report:
        lines.append("No secrets detected. ✅")
    for entry in report:
        lines.append(f"## {entry['service']} — {entry['secret_type']}")
        lines.append(f"Fingerprint: `{entry['fingerprint']}`")
        lines.append("Remediation targets:")
        for target in entry["remediation_targets"]:
            lines.append(f"- {target}")
        lines.append("Locations:")
        for location in entry["locations"]:
            summary = f"- `{location['file']}`"
            if location.get("line_start"):
                summary += f":{location['line_start']}"
            if location.get("commit"):
                summary += f" (commit {location['commit'][:12]})"
            lines.append(summary)
        lines.append("")
    output_path.write_text("\n".join(lines).strip() + "\n", encoding="utf-8")


def summarise_by_service(report: List[dict]) -> dict:
    summary = defaultdict(int)
    for entry in report:
        summary[entry["service"]] += 1
    return dict(summary)

