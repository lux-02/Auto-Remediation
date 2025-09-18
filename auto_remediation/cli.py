from __future__ import annotations

import argparse
import sys
from pathlib import Path
import os

from .github_scanner import GitCloneError, clone_private_repo, run_secret_scanners, _create_askpass_helper
from .git_cleanup import build_filter_repo_script, collect_unique_paths, run_filter_repo
from .parser import parse_reports
from .reporting import build_rotation_report, summarise_by_service, write_json_report, write_markdown_report


def _load_env_file() -> None:
    """Load .env file into os.environ without external dependencies.

    Supports simple KEY=VALUE lines, ignores comments and blanks.
    """
    root = Path.cwd()
    env_path = root / ".env"
    if not env_path.exists():
        return
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except Exception:
        # Fail-soft: do not crash if .env has odd formatting
        pass


def main(argv: list[str] | None = None) -> int:
    # Load .env early so that GITHUB_TOKEN is available by default
    _load_env_file()
    parser = argparse.ArgumentParser(description="Auto remediation helper for leaked secrets")
    subparsers = parser.add_subparsers(dest="command", required=True)

    report_parser = subparsers.add_parser("report", help="Build rotation report from scanner outputs")
    report_parser.add_argument("reports", nargs="+", help="Paths to gitleaks/trufflehog JSON reports")
    report_parser.add_argument("--json-out", type=Path, help="Write aggregated JSON report here")
    report_parser.add_argument("--md-out", type=Path, help="Write markdown summary here")
    report_parser.add_argument("--cleanup-script", type=Path, help="Emit git filter-repo script with detected paths")
    report_parser.add_argument("--print-summary", action="store_true", help="Print per-service summary to stdout")

    scan_parser = subparsers.add_parser("scan", help="Clone and scan a GitHub repo (supports private repos)")
    scan_parser.add_argument("--repo", required=False, help="Repository in owner/name form")
    scan_parser.add_argument("--ref", help="Branch, tag, or commit to scan")
    scan_parser.add_argument("--token", help="GitHub token; falls back to GITHUB_TOKEN env")
    scan_parser.add_argument("--workdir", type=Path, help="Directory to clone into")
    scan_parser.add_argument("--skip-gitleaks", action="store_true", help="Do not run gitleaks")
    scan_parser.add_argument("--skip-trufflehog", action="store_true", help="Do not run trufflehog")
    scan_parser.add_argument("--json-out", type=Path, help="Write aggregated JSON report here")
    scan_parser.add_argument("--md-out", type=Path, help="Write markdown summary here")
    scan_parser.add_argument("--no-push", action="store_true", help="Do not push rewritten history to remote")

    args = parser.parse_args(argv)

    if args.command == "report":
        return _handle_report(args)
    if args.command == "scan":
        return _handle_scan(args)
    return 0


def _handle_report(args) -> int:
    report_paths = [Path(path) for path in args.reports]
    exposures = parse_reports(report_paths)
    rotation_report = build_rotation_report(exposures)

    if args.json_out:
        write_json_report(rotation_report, args.json_out)
    if args.md_out:
        write_markdown_report(rotation_report, args.md_out)

    if args.cleanup_script:
        paths = collect_unique_paths(exposures)
        script = build_filter_repo_script(paths)
        args.cleanup_script.write_text(script, encoding="utf-8")

    if args.print_summary or (not args.json_out and not args.md_out):
        summary = summarise_by_service(rotation_report)
        for service, count in summary.items():
            print(f"{service}: {count}")
        print(f"Total secrets: {len(rotation_report)}")
    return 0


def _handle_scan(args) -> int:
    # Resolve inputs interactively where applicable
    if not getattr(args, "repo", None):
        try:
            args.repo = input("Repository (owner/name): ").strip()
        except EOFError:
            print("--repo is required in non-interactive mode", file=sys.stderr)
            return 2
    token = args.token or os.environ.get("GITHUB_TOKEN")

    try:
        repo_path = clone_private_repo(args.repo, ref=args.ref, token=token, dest=args.workdir)
    except GitCloneError as exc:
        print(f"Failed to clone repo: {exc}", file=sys.stderr)
        return 1

    gitleaks_args = None if args.skip_gitleaks else ["detect", "--source", ".", "--redact"]
    trufflehog_args = None if args.skip_trufflehog else ["filesystem", "."]

    gitleaks_report, trufflehog_report = (None, None)
    try:
        gitleaks_report, trufflehog_report = run_secret_scanners(repo_path, gitleaks_args, trufflehog_args)
    except FileNotFoundError as exc:
        print(f"Required scanner is missing: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"Scanner execution failed: {exc}", file=sys.stderr)

    report_paths = [path for path in [gitleaks_report, trufflehog_report] if path and path.exists()]
    if not report_paths:
        print("No reports produced. Exiting.", file=sys.stderr)
        return 2

    exposures = parse_reports(report_paths)
    rotation_report = build_rotation_report(exposures)

    # Determine default report output locations if none provided
    json_out = args.json_out or (repo_path / "rotation-report.json")
    md_out = args.md_out or (repo_path / "rotation-report.md")
    write_json_report(rotation_report, json_out)
    write_markdown_report(rotation_report, md_out)

    # Build cleanup script from detected paths
    paths = collect_unique_paths(exposures)
    if paths:
        cleanup_script_path = repo_path / "cleanup.sh"
        script = build_filter_repo_script(paths)
        cleanup_script_path.write_text(script, encoding="utf-8")
        cleanup_script_path.chmod(0o755)

        # Save original origin URL before filter-repo (it removes origin by default)
        original_remote_url: str | None = None
        try:
            import subprocess
            res = subprocess.run(["git", "remote", "get-url", "origin"], cwd=repo_path, check=True, capture_output=True)
            original_remote_url = res.stdout.decode("utf-8").strip()
        except Exception:
            original_remote_url = None

        # Execute cleanup within the repo by running the generated script
        try:
            import subprocess
            subprocess.run([str(cleanup_script_path)], cwd=repo_path, check=True)
        except Exception as exc:  # noqa: BLE001
            print(f"Cleanup execution failed: {exc}", file=sys.stderr)
        else:
            # Push rewritten history to remote unless explicitly disabled
            if not args.no_push:
                try:
                    env = os.environ.copy()
                    if token:
                        env["GITHUB_TOKEN"] = token
                        askpass = _create_askpass_helper(token, repo_path)
                        env["GIT_ASKPASS"] = str(askpass)
                    # Recreate origin if needed, then force-push
                    if original_remote_url:
                        # Remove existing origin only if present to avoid noisy errors
                        try:
                            remotes = subprocess.run(["git", "remote"], cwd=repo_path, env=env, check=True, capture_output=True)
                            remote_list = remotes.stdout.decode("utf-8").split()
                            if "origin" in remote_list:
                                subprocess.run(["git", "remote", "remove", "origin"], cwd=repo_path, env=env, check=True)
                        except Exception:
                            pass
                        subprocess.run(["git", "remote", "add", "origin", original_remote_url], cwd=repo_path, env=env, check=True)
                    # Push all branches and tags forcefully to origin
                    subprocess.run(["git", "push", "--force", "--all", "origin"], cwd=repo_path, env=env, check=True)
                    subprocess.run(["git", "push", "--force", "--tags", "origin"], cwd=repo_path, env=env, check=True)
                except Exception as exc:  # noqa: BLE001
                    print(f"Failed to push rewritten history: {exc}", file=sys.stderr)
                finally:
                    # Best-effort cleanup of askpass helper if created under repo path
                    try:
                        if 'askpass' in locals() and askpass.exists():
                            askpass.unlink()
                    except Exception:
                        pass

    summary = summarise_by_service(rotation_report)
    for service, count in summary.items():
        print(f"{service}: {count}")
    print(f"Total secrets: {len(rotation_report)}")
    print(f"Reports stored under {repo_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
