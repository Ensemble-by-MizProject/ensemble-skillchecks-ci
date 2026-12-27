"""Deterministic index writer, verdict summary generator, and versioned skill packager."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import SCHEMA_VERSION, __version__
from .verdict import VerifiedRepositoryVerdict

_RE_VERSION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_RE_BASE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_RE_COMMIT_SHA = re.compile(r"^[a-fA-F0-9]{40}$")


def _resolve_commit_sha(skills_root: Path) -> str | None:
    """Resolves the exact 40-char commit SHA from GITHUB_SHA or local git HEAD."""
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if _RE_COMMIT_SHA.match(env_sha):
        return env_sha.lower()
    try:
        proc = subprocess.run(
            ["git", "-C", str(skills_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        candidate = proc.stdout.strip()
        if proc.returncode == 0 and _RE_COMMIT_SHA.match(candidate):
            return candidate.lower()
    except OSError:
        return None
    return None


@dataclass
class ArchiveRecord:
    format_name: str
    file_name: str
    file_path: Path
    sha256: str
    byte_size: int

    def to_dict(self) -> dict[str, object]:
        return {
            "format": self.format_name,
            "file": self.file_name,
            "sha256": self.sha256,
            "byteSize": self.byte_size,
        }


@dataclass
class PackageResult:
    version_id: str
    content_sha256: str
    generated_at: str
    index_path: Path
    summary_path: Path
    manifest_path: Path | None
    checksums_path: Path | None
    archives: list[ArchiveRecord]

    @property
    def primary_archive(self) -> ArchiveRecord | None:
        return self.archives[0] if self.archives else None


def resolve_build_timestamp(build_time_utc: datetime | None = None) -> datetime:
    """Returns UTC build timestamp, honoring SOURCE_DATE_EPOCH for reproducible builds."""
    if build_time_utc is not None:
        return build_time_utc.astimezone(timezone.utc)
    epoch_raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch_raw:
        try:
            return datetime.fromtimestamp(int(epoch_raw), tz=timezone.utc)
        except ValueError as exc:
            raise ValueError(f"Invalid SOURCE_DATE_EPOCH value '{epoch_raw}': {exc}") from exc
    return datetime.now(timezone.utc)


def compute_content_sha256(verdict: VerifiedRepositoryVerdict) -> str:
    """Computes a deterministic SHA-256 over sorted (slug, file sha256) pairs."""
    pairs = sorted((s.slug, s.sha256) for s in verdict.scan.skills)
    digest_input = "".join(f"{slug}\t{sha}\n" for slug, sha in pairs).encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()


def generate_version_id(
    explicit_version_id: str | None,
    base_version: str | None,
    content_sha256: str,
    build_time_utc: datetime,
) -> str:
    """Generates or validates the deterministic package version ID."""
    if explicit_version_id and explicit_version_id.strip():
        candidate = explicit_version_id.strip()
        if not _RE_VERSION_ID.match(candidate) or ".." in candidate:
            raise ValueError(
                f"Invalid version-id '{candidate}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$ without '..'."
            )
        return candidate

    raw_base = (base_version or "").strip()
    if not raw_base:
        ref_type = os.environ.get("GITHUB_REF_TYPE", "").strip().lower()
        ref_name = os.environ.get("GITHUB_REF_NAME", "").strip()
        if ref_type == "tag" and ref_name:
            raw_base = ref_name
        else:
            raw_base = "1.0.0"

    clean_base = raw_base.lstrip("vV")
    if not clean_base:
        clean_base = "1.0.0"
    if not _RE_BASE_VERSION.match(clean_base) or ".." in clean_base:
        raise ValueError(
            f"Invalid base-version '{raw_base}': must contain only alphanumeric, '.', '_', or '-' characters."
        )

    date_part = build_time_utc.strftime("%Y%m%d")
    return f"v{clean_base}-{date_part}.{content_sha256[:12]}"


def parse_archive_formats(spec: str) -> list[str]:
    """Parses comma-separated archive formats ('tar.gz', 'zip', 'none')."""
    if not spec or not spec.strip():
        return ["tar.gz"]
    items = [part.strip().lower() for part in spec.split(",") if part.strip()]
    if items == ["none"]:
        return []
    formats: list[str] = []
    for item in items:
        if item == "none":
            raise ValueError("'none' cannot be combined with other archive formats.")
        if item not in ("tar.gz", "zip"):
            raise ValueError(f"Unsupported archive format '{item}'. Expected 'tar.gz', 'zip', or 'none'.")
        if item not in formats:
            formats.append(item)
    return formats


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _write_json(path: Path, payload: object) -> bytes:
    encoded = (json.dumps(payload, indent=2, sort_keys=False) + "\n").encode("utf-8")
    path.write_bytes(encoded)
    return encoded


def _build_skills_index_payload(
    verdict: VerifiedRepositoryVerdict,
    version_id: str,
    commit_sha: str | None,
    content_sha256: str,
    generated_at: str,
    repository_name: str,
) -> dict[str, object]:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "toolVersion": __version__,
        "versionId": version_id,
        "tagName": version_id,
        "commitSha": commit_sha,
        "generatedAt": generated_at,
        "repository": repository_name,
        "skillsRoot": verdict.scan.skills_root,
        "layoutMode": verdict.scan.layout_mode,
        "verdict": verdict.overall_verdict,
        "contentSha256": content_sha256,
        "counts": {
            "total": len(verdict.scan.skills),
            "passed": verdict.passed_count,
            "warned": verdict.warned_count,
            "blocked": verdict.blocked_count,
        },
        "branchPolicy": verdict.scan.branch_policy.to_dict(),
        "thirdPartyVerification": (
            verdict.third_party_verification.to_dict()
            if verdict.third_party_verification is not None
            else None
        ),
        "thirdPartyReports": [r.to_summary_dict() for r in verdict.reports],
        "repositoryFindings": [f.to_dict() for f in verdict.repo_findings],
        "skills": [s.to_index_dict() for s in verdict.scan.skills],
    }


def _build_verdict_summary_markdown(
    verdict: VerifiedRepositoryVerdict,
    version_id: str,
    content_sha256: str,
    archives: list[ArchiveRecord],
) -> str:
    tp = verdict.third_party_verification
    lines: list[str] = [
        "## Ensemble Skill Security & Packaging Summary",
        "",
        f"- **Overall Verdict:** `{verdict.overall_verdict}`",
        f"- **Version ID:** `{version_id}`",
        f"- **Content SHA-256:** `{content_sha256}`",
        (
            f"- **Skills Indexed:** {len(verdict.scan.skills)} "
            f"({verdict.passed_count} passed, {verdict.warned_count} warned, {verdict.blocked_count} blocked)"
        ),
    ]
    if tp is not None:
        scanners_str = ", ".join(tp.scanners_checked) if tp.scanners_checked else "none"
        lines.append(
            f"- **Third-Party Verification:** `{tp.status}` (policy: `{tp.policy}`, scanners: {scanners_str})"
        )
    if verdict.scan.branch_policy.checked:
        branch_disp = verdict.scan.branch_policy.current_branch or "detached"
        lines.append(
            f"- **Branch Policy ({verdict.scan.branch_policy.mode}):** active `{branch_disp}`, "
            f"refs: {', '.join(verdict.scan.branch_policy.branches_found) or 'none'}"
        )
    if archives:
        lines.append("- **Packaged Archives:**")
        for arc in archives:
            lines.append(f"  - `{arc.file_name}` (`{arc.byte_size}` bytes, sha256: `{arc.sha256}`)")
    elif verdict.overall_verdict == "BLOCK":
        lines.append("- **Packaging:** Skipped because overall verdict is `BLOCK`.")

    lines.append("")
    if verdict.repo_findings:
        lines.append("### Repository-Level Findings")
        lines.append("")
        lines.append("| Severity | Code | Source | Path | Message |")
        lines.append("|---|---|---|---|---|")
        for rf in verdict.repo_findings:
            path_cell = rf.path or "-"
            msg_cell = rf.message.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{rf.severity}` | `{rf.code}` | `{rf.source}` | `{path_cell}` | {msg_cell} |"
            )
        lines.append("")

    if verdict.scan.skills:
        lines.append("### Indexed Skills")
        lines.append("")
        lines.append("| Skill Slug | URI | Verdict | Findings | SHA-256 (12) |")
        lines.append("|---|---|---|---|---|")
        for s in verdict.scan.skills:
            total_findings = len(s.findings) + len(s.third_party_findings)
            lines.append(
                f"| `{s.slug}` | `{s.uri}` | `{s.final_verdict}` | {total_findings} | `{s.sha256[:12]}` |"
            )
        lines.append("")

    failed_skills = [s for s in verdict.scan.skills if s.findings or s.third_party_findings]
    if failed_skills:
        lines.append("### Skill Finding Details")
        lines.append("")
        for s in failed_skills:
            lines.append(f"#### `{s.path}` (`{s.final_verdict}`)")
            for f in s.findings + s.third_party_findings:
                line_part = f"line {f.line}" if f.line is not None else "file"
                lines.append(
                    f"- [{f.severity.upper()}] `{f.code}` ({f.source}, {line_part}): {f.message}"
                )
            lines.append("")

    return "\n".join(lines)


def _add_tar_bytes(tar: tarfile.TarFile, arcname: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = 0o644
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tar.addfile(info, io.BytesIO(data))


def _add_tar_dir(tar: tarfile.TarFile, arcname: str) -> None:
    info = tarfile.TarInfo(name=arcname.rstrip("/"))
    info.type = tarfile.DIRTYPE
    info.mode = 0o755
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tar.addfile(info)


def _build_tar_gz_bundle(
    dest: Path,
    package_meta_bytes: bytes,
    skills_index_bytes: bytes,
    skill_files: list[tuple[str, bytes]],
) -> None:
    with dest.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz_out:
            with tarfile.open(fileobj=gz_out, mode="w", format=tarfile.PAX_FORMAT) as tar:
                _add_tar_bytes(tar, "package-meta.json", package_meta_bytes)
                _add_tar_bytes(tar, "skills-index.json", skills_index_bytes)
                for slug, skill_bytes in skill_files:
                    _add_tar_dir(tar, slug)
                    _add_tar_bytes(tar, f"{slug}/SKILL.md", skill_bytes)


def _add_zip_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)


def _build_zip_bundle(
    dest: Path,
    package_meta_bytes: bytes,
    skills_index_bytes: bytes,
    skill_files: list[tuple[str, bytes]],
) -> None:
    with zipfile.ZipFile(dest, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        _add_zip_bytes(zf, "package-meta.json", package_meta_bytes)
        _add_zip_bytes(zf, "skills-index.json", skills_index_bytes)
        for slug, skill_bytes in skill_files:
            _add_zip_bytes(zf, f"{slug}/SKILL.md", skill_bytes)


def package_verified_skills(
    verdict: VerifiedRepositoryVerdict,
    output_dir: Path,
    explicit_version_id: str | None = None,
    base_version: str | None = None,
    archive_format_spec: str = "tar.gz",
    repository_name: str = "",
    build_time_utc: datetime | None = None,
) -> PackageResult:
    """Writes index, summary, and deterministic versioned archives when verdict allows."""
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = resolve_build_timestamp(build_time_utc)
    generated_at = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
    content_sha256 = compute_content_sha256(verdict)
    version_id = generate_version_id(explicit_version_id, base_version, content_sha256, ts)
    formats = parse_archive_formats(archive_format_spec)

    repo_label = repository_name.strip() or os.environ.get("GITHUB_REPOSITORY", "").strip() or "local"
    commit_sha = _resolve_commit_sha(Path(verdict.scan.skills_root))

    index_path = output_dir / "skills-index.json"
    index_payload = _build_skills_index_payload(
        verdict, version_id, commit_sha, content_sha256, generated_at, repo_label
    )
    index_bytes = _write_json(index_path, index_payload)
    index_sha = hashlib.sha256(index_bytes).hexdigest()

    archives: list[ArchiveRecord] = []
    manifest_path: Path | None = None
    checksums_path: Path | None = None

    if verdict.overall_verdict in ("PASS", "WARN"):
        skills_root = Path(verdict.scan.skills_root)
        skill_files: list[tuple[str, bytes]] = []
        for entry in sorted(verdict.scan.skills, key=lambda s: s.slug):
            src_file = skills_root / entry.path
            skill_files.append((entry.slug, src_file.read_bytes()))

        package_meta_bytes = (
            json.dumps(
                {
                    "schemaVersion": SCHEMA_VERSION,
                    "versionId": version_id,
                    "tagName": version_id,
                    "commitSha": commit_sha,
                    "generatedAt": generated_at,
                    "repository": repo_label,
                    "verdict": verdict.overall_verdict,
                    "contentSha256": content_sha256,
                    "thirdPartyVerification": (
                        verdict.third_party_verification.to_dict()
                        if verdict.third_party_verification is not None
                        else None
                    ),
                },
                indent=2,
            )
            + "\n"
        ).encode("utf-8")

        for fmt in formats:
            if fmt == "tar.gz":
                arc_name = f"ensemble-skills-{version_id}.tar.gz"
                arc_path = output_dir / arc_name
                _build_tar_gz_bundle(arc_path, package_meta_bytes, index_bytes, skill_files)
            elif fmt == "zip":
                arc_name = f"ensemble-skills-{version_id}.zip"
                arc_path = output_dir / arc_name
                _build_zip_bundle(arc_path, package_meta_bytes, index_bytes, skill_files)
            else:
                continue

            archives.append(
                ArchiveRecord(
                    format_name=fmt,
                    file_name=arc_name,
                    file_path=arc_path,
                    sha256=_sha256_file(arc_path),
                    byte_size=arc_path.stat().st_size,
                )
            )

        manifest_path = output_dir / "bundle-manifest.json"
        primary = archives[0] if archives else None
        manifest_payload = {
            "schemaVersion": SCHEMA_VERSION,
            "versionId": version_id,
            "tagName": version_id,
            "commitSha": commit_sha,
            "generatedAt": generated_at,
            "repository": repo_label,
            "verdict": verdict.overall_verdict,
            "thirdPartyVerification": (
                verdict.third_party_verification.to_dict()
                if verdict.third_party_verification is not None
                else None
            ),
            "contentSha256": content_sha256,
            "bundleFile": primary.file_name if primary else None,
            "bundleSha256": primary.sha256 if primary else None,
            "archives": [a.to_dict() for a in archives],
            "skills": [
                {
                    "slug": s.slug,
                    "author": s.author,
                    "uri": s.uri,
                    "path": f"{s.slug}/SKILL.md",
                    "sha256": s.sha256,
                    "declaredVersion": s.declared_version,
                    "category": s.category,
                    "subcategory": s.subcategory,
                    "fandom": s.fandom,
                    "tags": s.tags,
                    "verdict": s.final_verdict,
                }
                for s in sorted(verdict.scan.skills, key=lambda item: item.slug)
            ],
        }
        manifest_bytes = _write_json(manifest_path, manifest_payload)
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

        checksums_path = output_dir / f"ensemble-skills-{version_id}.sha256"
        checksum_lines = [f"{a.sha256}  {a.file_name}" for a in archives]
        checksum_lines.append(f"{manifest_sha}  {manifest_path.name}")
        checksum_lines.append(f"{index_sha}  {index_path.name}")
        checksums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    summary_path = output_dir / "verdict-summary.md"
    summary_md = _build_verdict_summary_markdown(verdict, version_id, content_sha256, archives)
    summary_path.write_text(summary_md, encoding="utf-8")

    return PackageResult(
        version_id=version_id,
        content_sha256=content_sha256,
        generated_at=generated_at,
        index_path=index_path,
        summary_path=summary_path,
        manifest_path=manifest_path,
        checksums_path=checksums_path,
        archives=archives,
    )
