from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Iterable, List, Sequence

from .models import Exposure


def collect_unique_paths(exposures: Iterable[Exposure]) -> List[Path]:
    seen = {}
    for exposure in exposures:
        for location in exposure.locations:
            path = location.file_path
            if path == Path("unknown"):
                continue
            seen.setdefault(path, path)
    return sorted(seen.values())


def build_filter_repo_arguments(paths: Sequence[Path]) -> List[str]:
    args: List[str] = ["git", "filter-repo", "--force"]
    for path in paths:
        args.extend(["--path", str(path), "--invert-paths"])
    return args


def build_filter_repo_script(paths: Sequence[Path]) -> str:
    args = build_filter_repo_arguments(paths)
    quoted = " ".join(_quote(arg) for arg in args)
    return "\n".join(
        [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "echo 'Running git filter-repo cleanup'",
            quoted,
        ]
    )


def run_filter_repo(paths: Sequence[Path], cwd: Path | None = None) -> None:
    args = build_filter_repo_arguments(paths)
    subprocess.run(args, cwd=cwd, check=True)


def build_verification_commands(
    report_paths: Sequence[Path],
    gitleaks_args: Sequence[str] | None = None,
    trufflehog_args: Sequence[str] | None = None,
) -> List[str]:
    commands: List[str] = []
    if gitleaks_args:
        commands.append(" ".join(_quote(arg) for arg in ("gitleaks", *gitleaks_args)))
    if trufflehog_args:
        commands.append(" ".join(_quote(arg) for arg in ("trufflehog", *trufflehog_args)))
    for path in report_paths:
        commands.append(f"cat {path}")
    return commands


def _quote(token: str) -> str:
    if not token:
        return "''"
    if any(ch.isspace() or ch in "'\"$" for ch in token):
        return "'" + token.replace("'", "'\\''") + "'"
    return token

