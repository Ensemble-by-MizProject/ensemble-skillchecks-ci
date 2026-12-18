"""Third-party security scan report ingestion and normalization.

Supports:
1. SARIF 2.1.0
2. Native Ensemble Third-Party Verdict JSON
3. Semgrep JSON
4. Gitleaks JSON
"""

from __future__ import annotations

import glob
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from .scanner import RepositoryFinding, SkillSecurityFinding, sanitize_excerpt


@dataclass
class ThirdPartyFileResult:
    path: str
    verdict: str  # "pass" | "warn" | "block" | "error"
    sha256: str | None = None
    findings: list[SkillSecurityFinding] = field(default_factory=list)


@dataclass
class ThirdPartyScannerReport:
    scanner_name: str
    scanner_version: str | None
    report_path: str
    report_format: str
    overall_verdict: str  # "pass" | "warn" | "block" | "error"
    execution_successful: bool
    file_results: list[ThirdPartyFileResult] = field(default_factory=list)
    repo_findings: list[RepositoryFinding] = field(default_factory=list)
    parse_error: str | None = None

    def to_summary_dict(self) -> dict[str, object]:
        return {
            "scanner": self.scanner_name,
            "version": self.scanner_version,
            "reportPath": self.report_path,
            "format": self.report_format,
            "overallVerdict": self.overall_verdict,
            "executionSuccessful": self.execution_successful,
            "filesReported": len(self.file_results),
            "parseError": self.parse_error,
        }


def resolve_report_paths(spec: str, base_dir: Path) -> list[tuple[Path, str | None]]:
    """Parses comma/newline-separated report paths and globs.

    Returns a list of (path, error_message) tuples so missing explicit files or
    empty globs fail closed instead of being silently skipped.
    """
    if not spec or not spec.strip():
        return []

    tokens: list[str] = []
    for raw_line in spec.splitlines():
        for part in raw_line.split(","):
            cleaned = part.strip()
            if cleaned:
                tokens.append(cleaned)

    resolved: list[tuple[Path, str | None]] = []
    seen: set[Path] = set()

    for token in tokens:
        has_glob = any(ch in token for ch in ("*", "?", "["))
        if has_glob:
            pattern = token if os.path.isabs(token) else str(base_dir / token)
            matches = sorted(Path(p) for p in glob.glob(pattern, recursive=True))
            if not matches:
                resolved.append(
                    (
                        Path(token),
                        f"Third-party report glob '{token}' matched zero files.",
                    )
                )
                continue
            for match in matches:
                if match.is_file():
                    canon = match.resolve()
                    if canon not in seen:
                        seen.add(canon)
                        resolved.append((match, None))
        else:
            candidate = Path(token) if os.path.isabs(token) else (base_dir / token)
            if not candidate.exists():
                resolved.append(
                    (
                        candidate,
                        f"Third-party report file does not exist: '{token}'.",
                    )
                )
                continue
            canon = candidate.resolve()
            if canon not in seen:
                seen.add(canon)
                resolved.append((candidate, None))

    return resolved


def normalize_report_file_path(raw_path: str, skills_root: Path, base_dir: Path) -> str:
    """Normalizes a scanner path to a POSIX relative path against skills_root when possible."""
    cleaned = raw_path.strip()
    if cleaned.startswith("file://"):
        cleaned = unquote(cleaned[len("file://") :])
    cleaned = cleaned.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]

    skills_resolved = skills_root.resolve()
    base_resolved = base_dir.resolve()

    # Check if absolute path falls under skills_root or base_dir.
    if os.path.isabs(cleaned):
        p = Path(cleaned).resolve()
        try:
            return p.relative_to(skills_resolved).as_posix()
        except ValueError:
            try:
                return p.relative_to(base_resolved).as_posix()
            except ValueError:
                return p.as_posix()

    # If path is relative to base_dir (repo root), convert to skills_root-relative if inside skills_root.
    try:
        candidate = (base_resolved / cleaned).resolve()
        return candidate.relative_to(skills_resolved).as_posix()
    except ValueError:
        pass

    return cleaned


def _normalize_verdict(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    if val in ("pass", "passed", "clean", "ok", "success"):
        return "pass"
    if val in ("warn", "warning"):
        return "warn"
    if val in ("fail", "failed", "block", "blocked", "deny"):
        return "block"
    if val in ("error", "errored"):
        return "error"
    return "error"


def _map_sarif_severity(level: str | None, properties: object) -> str:
    if isinstance(properties, dict):
        sec_sev = properties.get("security-severity")
        if sec_sev is not None:
            try:
                if float(sec_sev) >= 7.0:
                    return "block"
            except (TypeError, ValueError):
                pass
    lvl = (level or "warning").strip().lower()
    if lvl == "error":
        return "block"
    return "warning"


def _parse_sarif(
    data: dict[str, object],
    report_path: str,
    skills_root: Path,
    base_dir: Path,
) -> list[ThirdPartyScannerReport]:
    runs = data.get("runs")
    if not isinstance(runs, list) or not runs:
        return [
            ThirdPartyScannerReport(
                scanner_name="sarif",
                scanner_version=None,
                report_path=report_path,
                report_format="sarif-2.1.0",
                overall_verdict="error",
                execution_successful=False,
                parse_error="SARIF report contains zero runs.",
            )
        ]

    parsed_runs: list[ThirdPartyScannerReport] = []
    for run in runs:
        if not isinstance(run, dict):
            parsed_runs.append(
                ThirdPartyScannerReport(
                    scanner_name="sarif",
                    scanner_version=None,
                    report_path=report_path,
                    report_format="sarif-2.1.0",
                    overall_verdict="error",
                    execution_successful=False,
                    parse_error="SARIF run entry is not a JSON object.",
                )
            )
            continue

        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        scanner_name = (
            str(driver.get("name")).strip()
            if isinstance(driver, dict) and driver.get("name")
            else "sarif-scanner"
        )
        scanner_version = (
            str(driver.get("version")).strip()
            if isinstance(driver, dict) and driver.get("version") is not None
            else None
        )

        invocations = run.get("invocations")
        execution_successful = True
        if isinstance(invocations, list) and invocations:
            for inv in invocations:
                if isinstance(inv, dict) and inv.get("executionSuccessful") is False:
                    execution_successful = False

        results = run.get("results")
        if not isinstance(results, list):
            results = []

        by_file: dict[str, list[SkillSecurityFinding]] = {}
        repo_findings: list[RepositoryFinding] = []
        has_block = not execution_successful
        has_warn = False

        if not execution_successful:
            repo_findings.append(
                RepositoryFinding(
                    code="THIRD_PARTY_SCAN_FAILED",
                    severity="block",
                    path=None,
                    message=f"Third-party scanner '{scanner_name}' reported executionSuccessful=false in '{report_path}'.",
                    source=scanner_name,
                )
            )

        for res in results:
            if not isinstance(res, dict):
                continue
            level = str(res.get("level")) if res.get("level") is not None else None
            if level and level.lower() == "none":
                continue
            severity = _map_sarif_severity(level, res.get("properties"))
            if severity == "block":
                has_block = True
            else:
                has_warn = True

            rule_id = str(res.get("ruleId") or "SARIF_FINDING")
            msg_obj = res.get("message")
            message = (
                str(msg_obj.get("text"))
                if isinstance(msg_obj, dict) and msg_obj.get("text")
                else f"Finding reported by {scanner_name} ({rule_id})."
            )

            locations = res.get("locations")
            matched_location = False
            if isinstance(locations, list) and locations:
                for loc in locations:
                    if not isinstance(loc, dict):
                        continue
                    phys = loc.get("physicalLocation")
                    if not isinstance(phys, dict):
                        continue
                    art = phys.get("artifactLocation")
                    uri = art.get("uri") if isinstance(art, dict) else None
                    if not isinstance(uri, str) or not uri.strip():
                        continue
                    norm_path = normalize_report_file_path(uri, skills_root, base_dir)
                    region = phys.get("region")
                    start_line = (
                        int(region.get("startLine"))
                        if isinstance(region, dict)
                        and isinstance(region.get("startLine"), int)
                        else None
                    )
                    snippet = region.get("snippet") if isinstance(region, dict) else None
                    excerpt = (
                        str(snippet.get("text"))
                        if isinstance(snippet, dict) and snippet.get("text")
                        else ""
                    )
                    finding = SkillSecurityFinding(
                        code=f"THIRD_PARTY_{rule_id}",
                        severity=severity,
                        line=start_line,
                        message=message,
                        excerpt=sanitize_excerpt(excerpt),
                        source=scanner_name,
                        rule_id=rule_id,
                    )
                    by_file.setdefault(norm_path, []).append(finding)
                    matched_location = True

            if not matched_location:
                repo_findings.append(
                    RepositoryFinding(
                        code=f"THIRD_PARTY_{rule_id}",
                        severity=severity,
                        path=None,
                        message=message,
                        source=scanner_name,
                    )
                )

        file_results: list[ThirdPartyFileResult] = []
        for fpath, flist in sorted(by_file.items()):
            f_verdict = (
                "block" if any(f.severity == "block" for f in flist) else "warn"
            )
            file_results.append(
                ThirdPartyFileResult(
                    path=fpath,
                    verdict=f_verdict,
                    sha256=None,
                    findings=flist,
                )
            )

        if not execution_successful:
            overall = "error"
        elif has_block:
            overall = "block"
        elif has_warn:
            overall = "warn"
        else:
            overall = "pass"

        parsed_runs.append(
            ThirdPartyScannerReport(
                scanner_name=scanner_name,
                scanner_version=scanner_version,
                report_path=report_path,
                report_format="sarif-2.1.0",
                overall_verdict=overall,
                execution_successful=execution_successful,
                file_results=file_results,
                repo_findings=repo_findings,
            )
        )

    return parsed_runs


def _parse_native_verdict(
    data: dict[str, object],
    report_path: str,
    skills_root: Path,
    base_dir: Path,
) -> ThirdPartyScannerReport:
    scanner_obj = data.get("scanner")
    if not isinstance(scanner_obj, dict) or not scanner_obj.get("name"):
        return ThirdPartyScannerReport(
            scanner_name="unknown",
            scanner_version=None,
            report_path=report_path,
            report_format="ensemble-third-party-v1",
            overall_verdict="error",
            execution_successful=False,
            parse_error="Native third-party verdict missing 'scanner.name'.",
        )

    scanner_name = str(scanner_obj["name"]).strip()
    scanner_version = (
        str(scanner_obj["version"]).strip()
        if scanner_obj.get("version") is not None
        else None
    )
    overall_raw = _normalize_verdict(
        str(data.get("verdict")) if data.get("verdict") is not None else "pass"
    )
    execution_successful = overall_raw != "error"

    results = data.get("results")
    if results is None:
        results = []
    if not isinstance(results, list):
        return ThirdPartyScannerReport(
            scanner_name=scanner_name,
            scanner_version=scanner_version,
            report_path=report_path,
            report_format="ensemble-third-party-v1",
            overall_verdict="error",
            execution_successful=False,
            parse_error="Native third-party verdict 'results' field must be an array.",
        )

    file_results: list[ThirdPartyFileResult] = []
    repo_findings: list[RepositoryFinding] = []
    has_block = overall_raw in ("block", "error")
    has_warn = overall_raw == "warn"

    for entry in results:
        if not isinstance(entry, dict) or not entry.get("path"):
            return ThirdPartyScannerReport(
                scanner_name=scanner_name,
                scanner_version=scanner_version,
                report_path=report_path,
                report_format="ensemble-third-party-v1",
                overall_verdict="error",
                execution_successful=False,
                parse_error="Every entry in 'results' must be an object with a 'path' field.",
            )
        norm_path = normalize_report_file_path(str(entry["path"]), skills_root, base_dir)
        file_verdict = _normalize_verdict(
            str(entry.get("verdict")) if entry.get("verdict") is not None else "pass"
        )
        sha256_val = (
            str(entry["sha256"]).strip().lower()
            if entry.get("sha256") is not None and str(entry["sha256"]).strip()
            else None
        )

        parsed_findings: list[SkillSecurityFinding] = []
        raw_findings = entry.get("findings") or []
        if isinstance(raw_findings, list):
            for raw_f in raw_findings:
                if not isinstance(raw_f, dict):
                    continue
                sev_raw = str(raw_f.get("severity") or "warning").strip().lower()
                sev = "block" if sev_raw in ("block", "error", "critical", "high") else "warning"
                code = str(raw_f.get("code") or "THIRD_PARTY_FINDING").strip()
                line_val = raw_f.get("line") if isinstance(raw_f.get("line"), int) else None
                msg = str(raw_f.get("message") or f"Finding from {scanner_name} ({code}).")
                excerpt = str(raw_f.get("excerpt") or "")
                parsed_findings.append(
                    SkillSecurityFinding(
                        code=code,
                        severity=sev,
                        line=line_val,
                        message=msg,
                        excerpt=sanitize_excerpt(excerpt),
                        source=scanner_name,
                        rule_id=code,
                    )
                )

        if file_verdict in ("block", "error") and not any(
            f.severity == "block" for f in parsed_findings
        ):
            parsed_findings.append(
                SkillSecurityFinding(
                    code="THIRD_PARTY_VERDICT_BLOCK",
                    severity="block",
                    line=None,
                    message=f"Scanner '{scanner_name}' returned verdict '{file_verdict}' for '{norm_path}'.",
                    excerpt="",
                    source=scanner_name,
                    rule_id="THIRD_PARTY_VERDICT_BLOCK",
                )
            )
        elif file_verdict == "warn" and not parsed_findings:
            parsed_findings.append(
                SkillSecurityFinding(
                    code="THIRD_PARTY_VERDICT_WARN",
                    severity="warning",
                    line=None,
                    message=f"Scanner '{scanner_name}' returned verdict 'warn' for '{norm_path}'.",
                    excerpt="",
                    source=scanner_name,
                    rule_id="THIRD_PARTY_VERDICT_WARN",
                )
            )

        if file_verdict in ("block", "error") or any(
            f.severity == "block" for f in parsed_findings
        ):
            has_block = True
        elif file_verdict == "warn" or parsed_findings:
            has_warn = True

        file_results.append(
            ThirdPartyFileResult(
                path=norm_path,
                verdict=file_verdict,
                sha256=sha256_val,
                findings=parsed_findings,
            )
        )

    if overall_raw in ("block", "error") and not any(
        f.severity == "block" for fr in file_results for f in fr.findings
    ):
        repo_findings.append(
            RepositoryFinding(
                code="THIRD_PARTY_OVERALL_BLOCK",
                severity="block",
                path=None,
                message=f"Third-party scanner '{scanner_name}' reported overall verdict '{overall_raw}'.",
                source=scanner_name,
            )
        )

    if not execution_successful:
        final_overall = "error"
    elif has_block:
        final_overall = "block"
    elif has_warn:
        final_overall = "warn"
    else:
        final_overall = "pass"

    return ThirdPartyScannerReport(
        scanner_name=scanner_name,
        scanner_version=scanner_version,
        report_path=report_path,
        report_format="ensemble-third-party-v1",
        overall_verdict=final_overall,
        execution_successful=execution_successful,
        file_results=file_results,
        repo_findings=repo_findings,
    )


def _parse_semgrep(
    data: dict[str, object],
    report_path: str,
    skills_root: Path,
    base_dir: Path,
) -> ThirdPartyScannerReport:
    version = str(data.get("version")) if data.get("version") is not None else None
    errors = data.get("errors")
    execution_successful = True
    repo_findings: list[RepositoryFinding] = []
    if isinstance(errors, list) and errors:
        for err in errors:
            if isinstance(err, dict):
                lvl = str(err.get("level") or "error").lower()
                if lvl in ("error", "fatal"):
                    execution_successful = False
                    repo_findings.append(
                        RepositoryFinding(
                            code="SEMGREP_EXECUTION_ERROR",
                            severity="block",
                            path=None,
                            message=str(err.get("message") or "Semgrep reported a fatal scan error."),
                            source="semgrep",
                        )
                    )

    by_file: dict[str, list[SkillSecurityFinding]] = {}
    has_block = not execution_successful
    has_warn = False

    results = data.get("results") or []
    if isinstance(results, list):
        for res in results:
            if not isinstance(res, dict):
                continue
            check_id = str(res.get("check_id") or "semgrep-rule")
            extra = res.get("extra") if isinstance(res.get("extra"), dict) else {}
            sev_raw = str(extra.get("severity") or "WARNING").upper()
            sev = "block" if sev_raw in ("ERROR", "CRITICAL", "HIGH") else "warning"
            if sev == "block":
                has_block = True
            else:
                has_warn = True
            msg = str(extra.get("message") or f"Semgrep rule '{check_id}' matched.")
            lines_excerpt = str(extra.get("lines") or "")
            start = res.get("start") if isinstance(res.get("start"), dict) else {}
            line_no = start.get("line") if isinstance(start.get("line"), int) else None
            raw_path = str(res.get("path") or "")
            if raw_path:
                norm_path = normalize_report_file_path(raw_path, skills_root, base_dir)
                by_file.setdefault(norm_path, []).append(
                    SkillSecurityFinding(
                        code=f"SEMGREP_{check_id}",
                        severity=sev,
                        line=line_no,
                        message=msg,
                        excerpt=sanitize_excerpt(lines_excerpt),
                        source="semgrep",
                        rule_id=check_id,
                    )
                )
            else:
                repo_findings.append(
                    RepositoryFinding(
                        code=f"SEMGREP_{check_id}",
                        severity=sev,
                        path=None,
                        message=msg,
                        source="semgrep",
                    )
                )

    file_results = [
        ThirdPartyFileResult(
            path=fpath,
            verdict="block" if any(f.severity == "block" for f in flist) else "warn",
            findings=flist,
        )
        for fpath, flist in sorted(by_file.items())
    ]

    overall = (
        "error"
        if not execution_successful
        else "block"
        if has_block
        else "warn"
        if has_warn
        else "pass"
    )
    return ThirdPartyScannerReport(
        scanner_name="semgrep",
        scanner_version=version,
        report_path=report_path,
        report_format="semgrep-json",
        overall_verdict=overall,
        execution_successful=execution_successful,
        file_results=file_results,
        repo_findings=repo_findings,
    )


def _parse_gitleaks(
    data: list[object],
    report_path: str,
    skills_root: Path,
    base_dir: Path,
) -> ThirdPartyScannerReport:
    by_file: dict[str, list[SkillSecurityFinding]] = {}
    repo_findings: list[RepositoryFinding] = []
    has_block = False

    for item in data:
        if not isinstance(item, dict):
            continue
        has_block = True
        rule_id = str(item.get("RuleID") or "secret-detected")
        desc = str(item.get("Description") or f"Secret detected by Gitleaks rule '{rule_id}'.")
        line_no = item.get("StartLine") if isinstance(item.get("StartLine"), int) else None
        raw_file = str(item.get("File") or "")
        # Never copy raw secret values into diagnostic excerpts.
        if raw_file:
            norm_path = normalize_report_file_path(raw_file, skills_root, base_dir)
            by_file.setdefault(norm_path, []).append(
                SkillSecurityFinding(
                    code=f"GITLEAKS_{rule_id}",
                    severity="block",
                    line=line_no,
                    message=desc,
                    excerpt="[REDACTED SECRET MATCH]",
                    source="gitleaks",
                    rule_id=rule_id,
                )
            )
        else:
            repo_findings.append(
                RepositoryFinding(
                    code=f"GITLEAKS_{rule_id}",
                    severity="block",
                    path=None,
                    message=desc,
                    source="gitleaks",
                )
            )

    file_results = [
        ThirdPartyFileResult(path=fpath, verdict="block", findings=flist)
        for fpath, flist in sorted(by_file.items())
    ]

    return ThirdPartyScannerReport(
        scanner_name="gitleaks",
        scanner_version=None,
        report_path=report_path,
        report_format="gitleaks-json",
        overall_verdict="block" if has_block else "pass",
        execution_successful=True,
        file_results=file_results,
        repo_findings=repo_findings,
    )


def load_third_party_reports(
    spec: str,
    skills_root: Path,
    base_dir: Path,
) -> list[ThirdPartyScannerReport]:
    """Loads and normalizes all third-party scan reports referenced in spec."""
    targets = resolve_report_paths(spec, base_dir)
    reports: list[ThirdPartyScannerReport] = []

    for path, path_error in targets:
        display_path = str(path)
        if path_error is not None:
            reports.append(
                ThirdPartyScannerReport(
                    scanner_name="unknown",
                    scanner_version=None,
                    report_path=display_path,
                    report_format="unknown",
                    overall_verdict="error",
                    execution_successful=False,
                    parse_error=path_error,
                )
            )
            continue

        try:
            raw_text = path.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            reports.append(
                ThirdPartyScannerReport(
                    scanner_name="unknown",
                    scanner_version=None,
                    report_path=display_path,
                    report_format="unknown",
                    overall_verdict="error",
                    execution_successful=False,
                    parse_error=f"Failed parsing third-party JSON report '{display_path}': {exc}",
                )
            )
            continue

        if (
            isinstance(data, dict)
            and data.get("version") == "2.1.0"
            and isinstance(data.get("runs"), list)
        ):
            reports.extend(_parse_sarif(data, display_path, skills_root, base_dir))
        elif (
            isinstance(data, dict)
            and "schemaVersion" in data
            and isinstance(data.get("scanner"), dict)
            and ("verdict" in data or "results" in data)
        ):
            reports.append(_parse_native_verdict(data, display_path, skills_root, base_dir))
        elif (
            isinstance(data, dict)
            and isinstance(data.get("results"), list)
            and (
                any(
                    isinstance(r, dict) and "check_id" in r and "extra" in r
                    for r in data["results"]
                )
                or ("errors" in data and "version" in data)
            )
        ):
            reports.append(_parse_semgrep(data, display_path, skills_root, base_dir))
        elif isinstance(data, list) and (
            len(data) == 0
            or all(
                isinstance(item, dict) and "RuleID" in item and "File" in item
                for item in data
            )
        ):
            reports.append(_parse_gitleaks(data, display_path, skills_root, base_dir))
        else:
            reports.append(
                ThirdPartyScannerReport(
                    scanner_name="unknown",
                    scanner_version=None,
                    report_path=display_path,
                    report_format="unknown",
                    overall_verdict="error",
                    execution_successful=False,
                    parse_error=(
                        f"Unrecognized third-party report schema in '{display_path}'. "
                        "Supported formats: SARIF 2.1.0, Ensemble Third-Party Verdict v1, Semgrep JSON, Gitleaks JSON."
                    ),
                )
            )

    return reports
