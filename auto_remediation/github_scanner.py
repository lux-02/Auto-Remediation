from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional, Sequence, Tuple


class GitCloneError(RuntimeError):
    pass


def clone_private_repo(
    repository: str,
    ref: Optional[str] = None,
    token: Optional[str] = None,
    dest: Optional[Path] = None,
) -> Path:
    target_dir = dest or Path(tempfile.mkdtemp(prefix="auto-remediation-"))
    if dest is None:
        target_dir = target_dir / repository.replace("/", "-")
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    if token:
        env["GITHUB_TOKEN"] = token
    env.setdefault("GIT_TERMINAL_PROMPT", "0")

    askpass_script = None
    if env.get("GITHUB_TOKEN"):
        askpass_script = _create_askpass_helper(env["GITHUB_TOKEN"], target_dir.parent)
        env["GIT_ASKPASS"] = str(askpass_script)
        url = f"https://github.com/{repository}.git"
    else:
        url = f"https://github.com/{repository}.git"

    clone_cmd = ["git", "clone", url, str(target_dir)]
    if ref:
        clone_cmd.extend(["--branch", ref])

    try:
        subprocess.run(clone_cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError as exc:
        raise GitCloneError(exc.stderr.decode("utf-8", errors="ignore")) from exc
    finally:
        if askpass_script and askpass_script.exists():
            try:
                askpass_script.unlink()
            except OSError:
                pass

    return target_dir


def run_secret_scanners(
    repo_path: Path,
    gitleaks_args: Sequence[str] | None = None,
    trufflehog_args: Sequence[str] | None = None,
) -> Tuple[Optional[Path], Optional[Path]]:
    gitleaks_report = None
    trufflehog_report = None
    if gitleaks_args is not None:
        gitleaks_report = repo_path / "gitleaks-report.json"
        _run_command(
            ["gitleaks", *gitleaks_args, "--report-format", "json", "--report-path", str(gitleaks_report)],
            cwd=repo_path,
            allowed_exit_codes=(0, 1),
        )
    if trufflehog_args is not None:
        trufflehog_report = repo_path / "trufflehog-report.json"
        _run_command(
            ["trufflehog", *trufflehog_args, "--json"],
            cwd=repo_path,
            stdout_path=trufflehog_report,
        )
    return gitleaks_report, trufflehog_report


def _run_command(
    command: Sequence[str],
    cwd: Path,
    allowed_exit_codes: Tuple[int, ...] = (0,),
    stdout_path: Path | None = None,
) -> subprocess.CompletedProcess:
    stdout = None
    if stdout_path is not None:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stdout = stdout_path.open("wb")
    try:
        result = subprocess.run(command, cwd=cwd, check=False, stdout=stdout)
    finally:
        if stdout:
            stdout.close()
    if result.returncode not in allowed_exit_codes:
        raise subprocess.CalledProcessError(result.returncode, command)
    return result


def _create_askpass_helper(token: str, root: Path) -> Path:
    script_path = root / "git-askpass-token.sh"
    script_path.write_text("#!/usr/bin/env bash\nprintf '%s' '$GITHUB_TOKEN'\n", encoding="utf-8")
    script_path.chmod(0o700)
    os.environ["GITHUB_TOKEN"] = token
    return script_path
