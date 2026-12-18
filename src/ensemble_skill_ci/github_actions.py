"""GitHub Actions workflow annotations, GITHUB_OUTPUT, and GITHUB_STEP_SUMMARY helpers."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from .packager import PackageResult
from .verdict import VerifiedRepositoryVerdict


def escape_command_property(value: str) -> str:
    """Escapes GitHub Actions workflow command property values."""
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def escape_command_data(value: str) -> str:
    """Escapes GitHub Actions workflow command message text."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_annotation(
    level: str,
    message: str,
    file_path: str | None = None,
    line: int | None = None,
) -> str:
    props: list[str] = []
    if file_path:
        props.append(f"file={escape_command_property(file_path)}")
    if line is not None:
        props.append(f"line={line}")
    prop_str = f" {','.join(props)}" if props else ""
    return f"::{level}{prop_str}::{escape_command_data(message)}"


def emit_annotations(verdict: VerifiedRepositoryVerdict, skills_root_display: str) -> None:
    if os.environ.get("GITHUB_ACTIONS", "").lower() != "true":
        return

    for rf in verdict.repo_findings:
        level = "error" if rf.severity == "block" else "warning"
        file_ref = rf.path
        print(
            format_annotation(level, f"{rf.code}: {rf.message}", file_path=file_ref),
            flush=True,
        )

    for skill in verdict.scan.skills:
        skill_file_ref = str(Path(skills_root_display) / skill.path) if skills_root_display else skill.path
        for finding in skill.findings + skill.third_party_findings:
            level = "error" if finding.severity == "block" else "warning"
            print(
                format_annotation(
                    level,
                    f"{finding.code} ({finding.source}): {finding.message}",
                    file_path=skill_file_ref,
                    line=finding.line,
                ),
                flush=True,
            )


def write_github_output(outputs: dict[str, str], output_file: Path | None = None) -> None:
    target = output_file
    if target is None:
        raw = os.environ.get("GITHUB_OUTPUT", "").strip()
        if not raw:
            return
        target = Path(raw)

    lines: list[str] = []
    for key, raw_val in outputs.items():
        val = str(raw_val)
        if "\n" in val or "\r" in val:
            delimiter = f"ENSEMBLE_EOF_{secrets.token_hex(8)}"
            lines.append(f"{key}<<{delimiter}\n{val}\n{delimiter}\n")
        else:
            lines.append(f"{key}={val}\n")

    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.writelines(lines)


def write_step_summary(summary_path: Path, step_summary_file: Path | None = None) -> None:
    target = step_summary_file
    if target is None:
        raw = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if not raw:
            return
        target = Path(raw)

    content = summary_path.read_text(encoding="utf-8")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(content)
        if not content.endswith("\n"):
            handle.write("\n")


def publish_github_results(
    verdict: VerifiedRepositoryVerdict,
    pkg: PackageResult,
    skills_root_display: str,
) -> None:
    emit_annotations(verdict, skills_root_display)

    primary = pkg.primary_archive
    tp_verified = (
        "true"
        if (verdict.third_party_verification and verdict.third_party_verification.verified)
        else "false"
    )
    outputs = {
        "verdict": verdict.overall_verdict,
        "version-id": pkg.version_id,
        "content-sha256": pkg.content_sha256,
        "bundle-path": str(primary.file_path) if primary else "",
        "bundle-sha256": primary.sha256 if primary else "",
        "manifest-path": str(pkg.manifest_path) if pkg.manifest_path else "",
        "index-path": str(pkg.index_path),
        "checksums-path": str(pkg.checksums_path) if pkg.checksums_path else "",
        "skills-count": str(len(verdict.scan.skills)),
        "passed-count": str(verdict.passed_count),
        "warned-count": str(verdict.warned_count),
        "blocked-count": str(verdict.blocked_count),
        "third-party-verified": tp_verified,
    }
    write_github_output(outputs)
    write_step_summary(pkg.summary_path)
