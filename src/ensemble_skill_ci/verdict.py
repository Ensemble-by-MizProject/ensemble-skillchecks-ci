"""Verdict reconciliation between Ensemble built-in checks and third-party scans."""

from __future__ import annotations

from dataclasses import dataclass, field

from .scanner import (
    RepositoryFinding,
    RepositoryScanResult,
    ScannedSkillEntry,
    SkillSecurityFinding,
    sanitize_excerpt,
)
from .third_party import ThirdPartyFileResult, ThirdPartyScannerReport


@dataclass
class ThirdPartyVerificationSummary:
    status: str  # "verified" | "self-only" | "failed"
    verified: bool
    policy: str
    scanners_checked: list[str]
    required_scanners: list[str]
    required_scanners_satisfied: bool
    hash_mismatches: int
    blocking_findings_count: int
    warning_findings_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "verified": self.verified,
            "policy": self.policy,
            "scannersChecked": self.scanners_checked,
            "requiredScanners": self.required_scanners,
            "requiredScannersSatisfied": self.required_scanners_satisfied,
            "hashMismatches": self.hash_mismatches,
            "blockingFindingsCount": self.blocking_findings_count,
            "warningFindingsCount": self.warning_findings_count,
        }


@dataclass
class VerifiedRepositoryVerdict:
    scan: RepositoryScanResult
    reports: list[ThirdPartyScannerReport]
    overall_verdict: str  # "PASS" | "WARN" | "BLOCK"
    passed_count: int
    warned_count: int
    blocked_count: int
    repo_findings: list[RepositoryFinding] = field(default_factory=list)
    third_party_verification: ThirdPartyVerificationSummary | None = None


def _match_skill_entry(
    report_path: str,
    skills_by_path: dict[str, ScannedSkillEntry],
    skills_by_slug: dict[str, ScannedSkillEntry],
) -> ScannedSkillEntry | None:
    norm = report_path.replace("\\", "/").lstrip("./")
    if norm in skills_by_path:
        return skills_by_path[norm]

    # Support suffix match when report paths include a repository subdirectory prefix.
    for candidate_path, entry in skills_by_path.items():
        if norm.endswith(f"/{candidate_path}"):
            return entry

    # Fall back to exact <slug>/SKILL.md match when unique.
    parts = [p for p in norm.split("/") if p]
    if len(parts) >= 2 and parts[-1] == "SKILL.md":
        return skills_by_slug.get(parts[-2].lower())
    return None


def verify_verdicts(
    scan: RepositoryScanResult,
    reports: list[ThirdPartyScannerReport],
    verdict_policy: str = "corroborate",
    required_scanners: list[str] | None = None,
    fail_on_warning: bool = False,
) -> VerifiedRepositoryVerdict:
    """Combines Ensemble built-in results with third-party reports fail-closed."""
    normalized_policy = verdict_policy.strip().lower()
    if normalized_policy not in ("corroborate", "require-third-party", "builtin-only"):
        raise ValueError(
            f"Unsupported verdict_policy '{verdict_policy}'. "
            "Expected 'corroborate', 'require-third-party', or 'builtin-only'."
        )

    req_list = [s.strip() for s in (required_scanners or []) if s and s.strip()]
    req_lower = {s.lower(): s for s in req_list}

    all_repo_findings: list[RepositoryFinding] = list(scan.repo_findings)
    skills_by_path = {s.path: s for s in scan.skills}
    skills_by_slug = {s.slug.lower(): s for s in scan.skills}

    scanners_checked_set: set[str] = set()
    healthy_scanners_lower: set[str] = set()
    hash_mismatches = 0
    tp_block_count = 0
    tp_warn_count = 0

    for report in reports:
        if report.scanner_name and report.scanner_name != "unknown":
            scanners_checked_set.add(report.scanner_name)

        if report.parse_error is not None:
            tp_block_count += 1
            all_repo_findings.append(
                RepositoryFinding(
                    code="THIRD_PARTY_PARSE_ERROR",
                    severity="block",
                    path=report.report_path,
                    message=report.parse_error,
                    source=report.scanner_name,
                )
            )
            continue

        if report.execution_successful:
            healthy_scanners_lower.add(report.scanner_name.lower())
        else:
            tp_block_count += 1
            if not any(f.severity == "block" for f in report.repo_findings):
                all_repo_findings.append(
                    RepositoryFinding(
                        code="THIRD_PARTY_SCAN_FAILED",
                        severity="block",
                        path=report.report_path,
                        message=f"Third-party scanner '{report.scanner_name}' did not complete successfully.",
                        source=report.scanner_name,
                    )
                )

        for rf in report.repo_findings:
            if rf.severity == "block":
                tp_block_count += 1
            else:
                tp_warn_count += 1
            all_repo_findings.append(rf)

        for fr in report.file_results:
            matched = _match_skill_entry(fr.path, skills_by_path, skills_by_slug)
            if matched is None:
                # Findings targeting non-skill files still block/warn at repo level so nothing escapes.
                for finding in fr.findings:
                    if finding.severity == "block":
                        tp_block_count += 1
                    else:
                        tp_warn_count += 1
                    all_repo_findings.append(
                        RepositoryFinding(
                            code=finding.code,
                            severity=finding.severity,
                            path=fr.path,
                            message=finding.message,
                            source=report.scanner_name,
                        )
                    )
                continue

            # Anti-replay check: third-party sha256 must match the scanned SKILL.md bytes.
            file_hash_mismatch = False
            if fr.sha256 and fr.sha256.lower() != matched.sha256.lower():
                file_hash_mismatch = True
                hash_mismatches += 1
                tp_block_count += 1
                matched.third_party_findings.append(
                    SkillSecurityFinding(
                        code="STALE_HASH_MISMATCH",
                        severity="block",
                        line=None,
                        message=(
                            f"Third-party report from '{report.scanner_name}' has sha256 '{fr.sha256[:12]}' "
                            f"which does not match actual skill sha256 '{matched.sha256[:12]}'."
                        ),
                        excerpt=sanitize_excerpt(matched.path),
                        source=report.scanner_name,
                        rule_id="STALE_HASH_MISMATCH",
                    )
                )

            for finding in fr.findings:
                if finding.severity == "block":
                    tp_block_count += 1
                else:
                    tp_warn_count += 1
                matched.third_party_findings.append(finding)

            matched.third_party_results.append(
                {
                    "scanner": report.scanner_name,
                    "version": report.scanner_version,
                    "verdict": "block" if file_hash_mismatch else fr.verdict,
                    "sha256Verified": (
                        None
                        if fr.sha256 is None
                        else (fr.sha256.lower() == matched.sha256.lower())
                    ),
                    "findingsCount": len(fr.findings) + (1 if file_hash_mismatch else 0),
                }
            )

    if normalized_policy == "require-third-party" and not reports:
        tp_block_count += 1
        all_repo_findings.append(
            RepositoryFinding(
                code="MISSING_THIRD_PARTY_SCAN",
                severity="block",
                path=None,
                message=(
                    "Verdict policy is 'require-third-party', but no third-party scan reports were provided."
                ),
                source="ensemble-verdict-verifier",
            )
        )

    missing_required = [
        display_name
        for lower_name, display_name in req_lower.items()
        if lower_name not in healthy_scanners_lower
    ]
    required_satisfied = len(missing_required) == 0
    for missing_name in missing_required:
        tp_block_count += 1
        all_repo_findings.append(
            RepositoryFinding(
                code="MISSING_REQUIRED_SCANNER",
                severity="block",
                path=None,
                message=(
                    f"Required third-party scanner '{missing_name}' is missing or failed to execute cleanly."
                ),
                source="ensemble-verdict-verifier",
            )
        )

    # Reconcile final per-skill verdict: built-in failures can NEVER be overridden by third-party passes.
    passed_count = 0
    warned_count = 0
    blocked_count = 0

    for skill in scan.skills:
        all_findings = skill.findings + skill.third_party_findings
        has_block = (not skill.builtin_passed) or any(
            f.severity == "block" for f in all_findings
        )
        has_warn = any(f.severity == "warning" for f in all_findings)

        if has_block or (fail_on_warning and has_warn):
            skill.final_verdict = "BLOCK"
            blocked_count += 1
        elif has_warn:
            skill.final_verdict = "WARN"
            warned_count += 1
        else:
            skill.final_verdict = "PASS"
            passed_count += 1

    repo_has_block = any(f.severity == "block" for f in all_repo_findings)
    repo_has_warn = any(f.severity == "warning" for f in all_repo_findings)

    if blocked_count > 0 or repo_has_block or (fail_on_warning and (warned_count > 0 or repo_has_warn)):
        overall_verdict = "BLOCK"
    elif warned_count > 0 or repo_has_warn:
        overall_verdict = "WARN"
    else:
        overall_verdict = "PASS"

    if normalized_policy == "builtin-only" and not reports and not req_list:
        tp_status = "self-only"
        tp_verified = False
    elif not reports:
        tp_status = "failed" if (normalized_policy == "require-third-party" or req_list) else "self-only"
        tp_verified = False
    elif tp_block_count > 0 or not required_satisfied:
        tp_status = "failed"
        tp_verified = False
    else:
        tp_status = "verified"
        tp_verified = True

    tp_summary = ThirdPartyVerificationSummary(
        status=tp_status,
        verified=tp_verified,
        policy=normalized_policy,
        scanners_checked=sorted(scanners_checked_set),
        required_scanners=req_list,
        required_scanners_satisfied=required_satisfied,
        hash_mismatches=hash_mismatches,
        blocking_findings_count=tp_block_count,
        warning_findings_count=tp_warn_count,
    )

    return VerifiedRepositoryVerdict(
        scan=scan,
        reports=reports,
        overall_verdict=overall_verdict,
        passed_count=passed_count,
        warned_count=warned_count,
        blocked_count=blocked_count,
        repo_findings=all_repo_findings,
        third_party_verification=tp_summary,
    )
