"""Command-line and GitHub Action entrypoint for ensemble_skill_ci."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .github_actions import publish_github_results
from .packager import package_verified_skills
from .scanner import scan_repository
from .third_party import load_third_party_reports
from .verdict import verify_verdicts


def _env_str(name: str, default: str = "") -> str:
    val = os.environ.get(name)
    return val if val is not None else default


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _parse_csv_list(raw: str) -> list[str]:
    if not raw or not raw.strip():
        return []
    out: list[str] = []
    for line in raw.splitlines():
        for part in line.split(","):
            cleaned = part.strip()
            if cleaned:
                out.append(cleaned)
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ensemble-skill-ci",
        description="Index, scan, verify third-party verdicts, and package Ensemble .md skills.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--skills-root",
        default=_env_str("INPUT_SKILLS_ROOT", "."),
        help="Root directory containing skill folders or Markdown files (default: '.').",
    )
    parser.add_argument(
        "--layout-mode",
        choices=("community-root", "recursive-md"),
        default=_env_str("INPUT_LAYOUT_MODE", "community-root") or "community-root",
        help="Repository discovery layout (default: community-root).",
    )
    parser.add_argument(
        "--default-author",
        default=_env_str("INPUT_DEFAULT_AUTHOR", ""),
        help="Default author slug for ensemble://skills/community/<author>/<slug> URIs.",
    )
    parser.add_argument(
        "--branch-policy",
        choices=("strict", "warn", "off"),
        default=_env_str("INPUT_BRANCH_POLICY", "off") or "off",
        help="Optional legacy Git branch policy check mode (default: off; sealed release tags replace branch tracking).",
    )
    parser.add_argument(
        "--third-party-reports",
        default=_env_str("INPUT_THIRD_PARTY_REPORTS", ""),
        help="Comma or newline-separated paths/globs to third-party SARIF or JSON reports.",
    )
    parser.add_argument(
        "--verdict-policy",
        choices=("corroborate", "require-third-party", "builtin-only"),
        default=_env_str("INPUT_VERDICT_POLICY", "corroborate") or "corroborate",
        help="How third-party verdicts are combined with built-in checks (default: corroborate).",
    )
    parser.add_argument(
        "--required-scanners",
        default=_env_str("INPUT_REQUIRED_SCANNERS", ""),
        help="Comma-separated list of third-party scanner names required to pass.",
    )
    parser.add_argument(
        "--fail-on-warning",
        action="store_true",
        default=_env_bool("INPUT_FAIL_ON_WARNING", False),
        help="Treat warnings as blocking failures.",
    )
    parser.add_argument(
        "--version-id",
        default=_env_str("INPUT_VERSION_ID", ""),
        help="Explicit package version ID override.",
    )
    parser.add_argument(
        "--base-version",
        default=_env_str("INPUT_BASE_VERSION", "1.0.0"),
        help="Base version prefix used when generating deterministic version IDs.",
    )
    parser.add_argument(
        "--output-dir",
        default=_env_str("INPUT_OUTPUT_DIR", "dist/ensemble-skills"),
        help="Directory to write index, summary, manifest, and archives.",
    )
    parser.add_argument(
        "--archive-format",
        default=_env_str("INPUT_ARCHIVE_FORMAT", "tar.gz"),
        help="Comma-separated archive formats: tar.gz, zip, or none (default: tar.gz).",
    )
    return parser


def _default_author_from_env() -> str:
    owner = os.environ.get("GITHUB_REPOSITORY_OWNER", "").strip()
    if owner:
        return owner
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        return repo.split("/", 1)[0]
    return "local"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    workspace_root = Path(os.environ.get("GITHUB_WORKSPACE") or os.getcwd()).resolve()
    skills_root_arg = Path(args.skills_root)
    skills_root = (
        skills_root_arg if skills_root_arg.is_absolute() else (workspace_root / skills_root_arg)
    )

    output_dir_arg = Path(args.output_dir)
    output_dir = (
        output_dir_arg if output_dir_arg.is_absolute() else (workspace_root / output_dir_arg)
    )

    default_author = args.default_author.strip() or _default_author_from_env()

    excluded_paths: list[Path] = [output_dir]
    if args.third_party_reports.strip():
        from .third_party import resolve_report_paths

        for rpath, err in resolve_report_paths(args.third_party_reports, workspace_root):
            if err is None:
                excluded_paths.append(rpath)

    scan = scan_repository(
        skills_root=skills_root,
        layout_mode=args.layout_mode,
        default_author=default_author,
        excluded_paths=excluded_paths,
        branch_policy_mode=args.branch_policy,
    )

    reports = load_third_party_reports(
        spec=args.third_party_reports,
        skills_root=skills_root,
        base_dir=workspace_root,
    )

    required_scanners = _parse_csv_list(args.required_scanners)
    verdict = verify_verdicts(
        scan=scan,
        reports=reports,
        verdict_policy=args.verdict_policy,
        required_scanners=required_scanners,
        fail_on_warning=bool(args.fail_on_warning),
    )

    pkg = package_verified_skills(
        verdict=verdict,
        output_dir=output_dir,
        explicit_version_id=args.version_id or None,
        base_version=args.base_version or None,
        archive_format_spec=args.archive_format,
        repository_name=os.environ.get("GITHUB_REPOSITORY", ""),
    )

    publish_github_results(verdict, pkg, args.skills_root)

    for skill in verdict.scan.skills:
        status_label = skill.final_verdict
        short_sha = skill.sha256[:12] if skill.sha256 else "none"
        print(f"{status_label} {skill.path} ({skill.uri}, sha256: {short_sha})")
        for finding in skill.findings + skill.third_party_findings:
            loc = f"line {finding.line}" if finding.line is not None else "file"
            print(
                f"  [{finding.severity.upper()}] {finding.code} ({finding.source}, {loc}): {finding.message}",
                file=sys.stderr,
            )

    for rf in verdict.repo_findings:
        loc = rf.path or "repository"
        print(
            f"REPO [{rf.severity.upper()}] {rf.code} ({rf.source}, {loc}): {rf.message}",
            file=sys.stderr,
        )

    print(
        f"Verdict: {verdict.overall_verdict} | Version: {pkg.version_id} | "
        f"Skills: {len(verdict.scan.skills)} ({verdict.passed_count} passed, "
        f"{verdict.warned_count} warned, {verdict.blocked_count} blocked)"
    )
    print(f"Index: {pkg.index_path}")
    if pkg.manifest_path:
        print(f"Manifest: {pkg.manifest_path}")
    for arc in pkg.archives:
        print(f"Bundle ({arc.format_name}): {arc.file_path} (sha256: {arc.sha256})")

    return 0 if verdict.overall_verdict in ("PASS", "WARN") else 1
