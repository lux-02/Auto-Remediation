from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Dict, Iterable, List

from .models import Exposure, ExposureLocation, ExposureSource


_SERVICE_HINTS = {
    "aws": "AWS",
    "amazon": "AWS",
    "github": "GitHub",
    "gitlab": "GitLab",
    "google": "Google Cloud",
    "gcp": "Google Cloud",
    "slack": "Slack",
    "stripe": "Stripe",
    "twilio": "Twilio",
    "heroku": "Heroku",
    "digitalocean": "DigitalOcean",
    "sendgrid": "SendGrid",
    "mailgun": "Mailgun",
    "hubspot": "HubSpot",
    "dropbox": "Dropbox",
    "terraform": "Terraform Cloud",
}


def parse_reports(report_paths: Iterable[Path]) -> List[Exposure]:
    exposures: Dict[str, Exposure] = {}
    for path in report_paths:
        data = _load_json(path)
        if not data:
            continue
        if _looks_like_gitleaks(data):
            parsed = _parse_gitleaks(data)
        elif _looks_like_trufflehog(data):
            parsed = _parse_trufflehog(data)
        else:
            raise ValueError(f"Unknown report format for {path}")
        for exposure in parsed:
            existing = exposures.get(exposure.fingerprint)
            if existing:
                existing.merge(exposure)
            else:
                exposures[exposure.fingerprint] = exposure
    return list(exposures.values())


def _load_json(path: Path):
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        items: List[dict] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            items.append(obj)
        if items:
            return items
        raise


def _looks_like_gitleaks(data) -> bool:
    if isinstance(data, dict) and "findings" in data:
        data = data.get("findings")
    return isinstance(data, list) and any("RuleID" in item or "Rule" in item for item in data if isinstance(item, dict))


def _looks_like_trufflehog(data) -> bool:
    if isinstance(data, dict) and "results" in data:
        data = data.get("results")
    return isinstance(data, list) and any("DetectorName" in item or "DetectorType" in item for item in data if isinstance(item, dict))


def _parse_gitleaks(raw) -> List[Exposure]:
    if isinstance(raw, dict) and "findings" in raw:
        raw = raw["findings"]
    exposures: List[Exposure] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        secret = item.get("Secret") or item.get("Match") or ""
        fingerprint = _fingerprint(secret or item.get("Line", ""))
        rule = item.get("RuleID") or item.get("Rule") or item.get("Description") or "unknown"
        description = item.get("Description", "")
        service = _infer_service(rule, description)
        file_path = Path(item.get("File", "unknown"))
        location = ExposureLocation(
            file_path=file_path,
            line_start=item.get("StartLine"),
            line_end=item.get("EndLine"),
            commit=item.get("Commit"),
            branch=item.get("Branch"),
        )
        exposure = Exposure(
            secret_type=rule,
            service=service,
            fingerprint=fingerprint,
            remediation_targets=_derive_remediation_targets(file_path),
            source=ExposureSource.GITLEAKS,
            locations=[location],
            raw_rule_name=rule,
            metadata={
                "description": description,
                "author": item.get("Author"),
                "email": item.get("Email"),
                "commit_message": item.get("CommitMessage"),
                "tags": item.get("Tags"),
            },
        )
        exposures.append(exposure)
    return exposures


def _parse_trufflehog(raw) -> List[Exposure]:
    if isinstance(raw, dict) and "results" in raw:
        raw = raw["results"]
    exposures: List[Exposure] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        if not (item.get("DetectorName") or item.get("DetectorType")):
            continue
        if "SourceMetadata" not in item:
            continue
        detector = item.get("DetectorName") or item.get("DetectorType") or "unknown"
        service = _infer_service(detector, item.get("Raw", ""), item.get("DetectorDescription", ""))
        metadata_root = item.get("SourceMetadata", {}).get("Data", {})
        file_value = _find_in_metadata(metadata_root, {"file", "filepath", "path"})
        line_value = _find_in_metadata(metadata_root, {"line", "lineno"})
        commit_value = _find_in_metadata(metadata_root, {"commit", "commitsha", "revision"})
        branch_value = _find_in_metadata(metadata_root, {"branch"})
        commit_message = _find_in_metadata(metadata_root, {"commitmessage", "message"})
        email = _find_in_metadata(metadata_root, {"email", "author_email", "author"})
        file_path = Path(file_value) if isinstance(file_value, str) and file_value else Path("unknown")
        try:
            line = int(line_value) if line_value is not None else None
        except (TypeError, ValueError):
            line = None
        secret_raw = _decode_trufflehog_raw(item.get("Raw"))
        redacted = item.get("Redacted") or item.get("raw_redacted")
        fingerprint = _fingerprint(secret_raw or redacted or detector)
        location = ExposureLocation(
            file_path=file_path,
            line_start=line,
            line_end=line,
            commit=str(commit_value) if commit_value else None,
            branch=str(branch_value) if branch_value else None,
        )
        exposure = Exposure(
            secret_type=detector,
            service=service,
            fingerprint=fingerprint,
            remediation_targets=_derive_remediation_targets(file_path),
            source=ExposureSource.TRUFFLEHOG,
            locations=[location],
            raw_rule_name=detector,
            metadata={
                "redacted": redacted,
                "detector": detector,
                "verified": item.get("Verified"),
                "source_name": item.get("SourceName"),
                "extra_data": item.get("ExtraData"),
                "commit_message": commit_message,
                "email": email,
            },
        )
        exposures.append(exposure)
    return exposures


def _find_in_metadata(metadata: dict, keys: set[str]):
    if not isinstance(metadata, dict):
        return None
    lowered = {k.lower(): v for k, v in metadata.items()}
    for key in keys:
        if key in lowered:
            return lowered[key]
    for value in metadata.values():
        if isinstance(value, dict):
            found = _find_in_metadata(value, keys)
            if found is not None:
                return found
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    found = _find_in_metadata(item, keys)
                    if found is not None:
                        return found
    return None


def _decode_trufflehog_raw(raw_value: str | None) -> str:
    if not raw_value:
        return ""
    try:
        decoded = base64.b64decode(raw_value, validate=True)
        return decoded.decode("utf-8", errors="ignore")
    except (ValueError, UnicodeDecodeError):
        return raw_value


def _fingerprint(secret: str) -> str:
    if not secret:
        return "unknown"
    digest = hashlib.sha256(secret.encode("utf-8", errors="ignore")).hexdigest()
    return digest[:16]


def _infer_service(*candidates: str) -> str:
    text = " ".join(c for c in candidates if c).lower()
    for hint, service in _SERVICE_HINTS.items():
        if hint in text:
            return service
    return "unknown"


def _derive_remediation_targets(path: Path) -> List[str]:
    parts = [part.lower() for part in path.parts]
    targets = set()
    path_str = str(path).lower()
    if any(part.startswith(".env") for part in parts):
        targets.add("Environment file (.env)")
    if "github" in parts and "workflows" in parts:
        targets.add("GitHub Actions secret")
    if "gitlab-ci" in path_str:
        targets.add("GitLab CI/CD variable")
    if "terraform" in parts:
        targets.add("Terraform variable/secret store")
    if "docker" in parts or path.suffix in {".dockerfile", "dockerfile"}:
        targets.add("Container build secret")
    if "ci" in parts or "cd" in parts:
        targets.add("CI/CD variable")
    if path.suffix in {".tfvars", ".tf"}:
        targets.add("Terraform Cloud/Workspace secret")
    if path.suffix in {".yml", ".yaml"} and "workflow" in path_str:
        targets.add("Automation workflow secret")
    if path.suffix in {".json", ".ini", ".cfg"}:
        targets.add("Configuration file")
    if not targets:
        targets.add("Source file")
    return sorted(targets)
