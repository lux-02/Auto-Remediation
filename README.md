# Auto Remediation Toolkit

Utilities for analysing secret scanner outputs, planning rotations, and preparing git history cleanups without destructive automation.

## Features
- Parse JSON reports from gitleaks and trufflehog, de-duplicate findings, and build a rotation report (JSON + Markdown).
- Generate a git `filter-repo` cleanup script based on exposed paths/commits for manual review.
- Optional GitHub workflow to clone private repositories (token-based) and run local scanners.
- Post-cleanup verification helpers for rerunning scanners and aggregating outputs.

## Quick Start

### 1. Install prerequisites
- Python 3.10+
- [gitleaks](https://github.com/gitleaks/gitleaks) (optional for scanning)
- [trufflehog](https://github.com/trufflesecurity/trufflehog) (optional for scanning)
- [git-filter-repo](https://github.com/newren/git-filter-repo) for history rewrites

### 2. Parse existing reports
```
python3 -m auto_remediation.cli report reports/gitleaks.json reports/trufflehog.json \
  --json-out rotation-report.json \
  --md-out rotation-report.md \
  --cleanup-script cleanup.sh \
  --print-summary
```
- `rotation-report.json`: structured list of secrets to rotate (service, fingerprint, remediation targets).
- `cleanup.sh`: bash script with `git filter-repo` commands for the leaking files.
- Use `--print-summary` to get per-service counts on stdout.

### 3. Scan a GitHub repository (private support)
```
python3 -m auto_remediation.cli scan --repo owner/private-repo \
  --token "$GITHUB_TOKEN" \
  --json-out rotation-report.json \
  --md-out rotation-report.md
```
- Requires `git` and optionally gitleaks/trufflehog in `PATH`.
- The token is used via a temporary `GIT_ASKPASS` helper; rotate it after use per your security policy.
- Add `--skip-gitleaks` or `--skip-trufflehog` if one scanner is unavailable.

### 4. Execute git history cleanup (manual)
1. Review `cleanup.sh`, adjust paths/branches, and back up the repository.
2. Run the script inside the repo:
   ```
   bash cleanup.sh
   ```
3. Force-push only after coordination with collaborators.
4. Rerun scanners (use the same CLI) to confirm zero findings.

### 5. Integrate into CI/CD
- Generate reports after each scan and send the Markdown output via Slack/e-mail.
- Treat JSON output as machine-readable input for ticketing systems.
- Extend `auto_remediation/github_scanner.py` to hook into GitHub Apps or service accounts as needed.

## Safety Notes
- The toolkit intentionally avoids automatic secret rotation or force-pushing history rewrites.
- Review all generated scripts and reports before executing them in production environments.
- Store generated reports in secure locations; they reference sensitive files/commits.

## Development
- Run module tests or quick checks with `python3 -m auto_remediation.cli --help`.
- Contributions should avoid printing full secrets; fingerprints are truncated SHA-256 hashes.

