# Ensemble CI Checks

Standalone GitHub Composite Action and zero-dependency Python CLI toolkit for repositories hosting Ensemble `.md` skills.

It indexes every `SKILL.md` file in a repository, scans for security vulnerabilities using the exact ruleset enforced by Ensemble (`skill_security.rs`, `prompt_guard.rs`, and `SKILL-GUIDELINES.md`), verifies third-party scanner reports to corroborate verdicts, and packages clean skills into reproducible, checksummed bundles stamped with a deterministic version ID.

## What It Checks

1. **Markdown & File Hygiene:** Rejects non-`.md` files, path traversal (`..`), empty files, files over `256 KB`, embedded NUL bytes, invalid UTF-8, symlinks, and unexpected script extensions (`.sh`, `.py`, `.js`, `.ps1`, `.bat`, `.exe`, etc.).
2. **Unicode & Emoji Smuggling:** Blocks Unicode Tag characters (`U+E0000..U+E007F`), Variation Selectors Supplement (`U+E0100..U+E01EF`), Bidirectional Trojan Source controls (`U+202A..U+202E`, `U+2066..U+2069`, `U+061C`), invisible zero-width/control chars, and emoji/pictograph payloads.
3. **Curated Reference Links Only:** Allows only internal `ensemble://project/*`, `ensemble://guide/*`, and `ensemble://skills/community/*` URIs, plus strictly `https://` reference URLs pointing to curated wiki, fandom lore, community forum, and YouTube transcript domains (exact host or dot-delimited subdomain match). Rejects non-HTTPS schemes (`http://`, `ftp://`, `file://`, `javascript:`, `data:`, `vbscript:`, `mailto:`, `ws://`, `wss://`), bare `www.`, HTML link tags, coercive link-following directives, embedded credentials, Punycode (`xn--`), IPv4/IPv6 literals, non-443 ports, backslashes, non-ASCII hosts, and executable/script/archive extensions (`.exe`, `.msi`, `.sh`, `.ps1`, `.bat`, `.cmd`, `.dmg`, `.apk`, `.zip`, `.tar`, `.gz`, `.7z`, `.rar`, `.py`, `.js`, `.mjs`, `.jar`, `.dll`, `.so`, `.scr`, `.deb`, `.rpm`, `.appimage`). See `ALLOWED_REFERENCE_DOMAINS` in `src/ensemble_skill_ci/scanner.py` (kept in parity with Ensemble's `skill_security.rs`).
4. **Zero CLI or Script Execution:** Blocks executable fenced code blocks (`bash`, `sh`, `powershell`, `python`, `node`, etc.), shebangs, shell prompts, inline CLI commands (`curl`, `wget`, `pip`, `npm`, `rm -rf`, `sudo`), subshells, and `ensemble --...` flags.
5. **Prompt-Override Defense:** Blocks instruction-override, security-bypass, and data-exfiltration directives.
6. **Community Repository Layout & Sealed Tag Releases:** In `community-root` mode, enforces `<root>/<skill-slug>/SKILL.md` structure and valid slugs (`[a-z0-9][a-z0-9_-]*`, 2 to 64 chars). Instead of trusting mutable `main` or `origin` branches, releases are sealed as immutable Git tags (`v<base-version>-<YYYYMMDD>.<12-hex-content-sha256>`) with `bundle-manifest.json` and `skills-index.json` attached to the corresponding GitHub Release. (Legacy `branch-policy` defaults to `off`, with `warn`/`strict` still available if needed.)

## Third-Party Verdict Verification

Supply external scan reports via `third-party-reports` (paths or globs, comma or newline separated). Supported formats are auto-detected:

- **SARIF 2.1.0** (CodeQL, Trivy, Semgrep SARIF, etc.)
- **Ensemble Third-Party Verdict JSON v1** (see `schemas/third-party-verdict.schema.json`)
- **Semgrep JSON** (`--json`)
- **Gitleaks JSON** (`--report-format json`)

Verification rules are fail-closed:

- A third-party `"pass"` never overrides a built-in Ensemble blocking finding.
- If a third-party entry includes `sha256`, it must match the scanned `SKILL.md` SHA-256 digest (prevents stale or replayed verdicts).
- `required-scanners` ensures every named external scanner ran cleanly (`executionSuccessful: true` and zero parse errors).
- `verdict-policy: require-third-party` blocks packaging unless at least one valid third-party report is provided.

## Usage in a Skill Repository

Copy `examples/community-skills-ci.yml` into `.github/workflows/skills-ci.yml` in your skill repository and reference this action:

```yaml
- name: Index, Verify, and Package Ensemble Skills
  id: skills
  uses: <owner>/<repo>@v1
  with:
    skills-root: "."
    layout-mode: "community-root"
    branch-policy: "off"
    third-party-reports: "reports/*.sarif,reports/gitleaks.json"
    verdict-policy: "corroborate"
    required-scanners: "gitleaks"
    base-version: "1.0.0"
    output-dir: "dist/ensemble-skills"
    archive-format: "tar.gz,zip"
```

## Sealed Tag-Based Releases (Marketplace Truth Source)

Mutable branches (`main`, `origin`) can drift or receive unexpected payloads after review. Ensemble Desktop and the marketplace registry treat the sealed release tag produced by `ensemble-ci-checks` as the truth source:

1. CI scans the repository and computes `contentSha256` and deterministic tag `versionId` (`v<base-version>-<YYYYMMDD>.<first-12-chars-of-contentSha256>`).
2. When `verdict` is `PASS` or `WARN`, the workflow pushes an annotated Git tag matching `versionId` pinned to `GITHUB_SHA` and attaches `bundle-manifest.json`, `skills-index.json`, `ensemble-skills-<versionId>.sha256`, and archives to the GitHub Release.
3. Ensemble Desktop resolves the sealed tag via `info/refs`, downloads `bundle-manifest.json` from that exact GitHub Release, and verifies `commitSha`, `contentSha256`, and every `SKILL.md` SHA-256 digest plus local static security checks before allowing installation.

## Outputs & Packaged Artifacts

Every run writes `skills-index.json` and `verdict-summary.md` to `output-dir` and appends the Markdown summary to `$GITHUB_STEP_SUMMARY`.

When the overall verdict is `PASS` or `WARN`, the action generates:

- `ensemble-skills-<version-id>.tar.gz` (and/or `.zip`), built reproducibly with normalized timestamps and permissions
- `bundle-manifest.json` containing the `versionId`, `contentSha256`, archive digests, `thirdPartyVerification` block, and skill entries
- `ensemble-skills-<version-id>.sha256` compatible with `sha256sum -c`

Default deterministic version ID format:

```text
v<base-version>-<YYYYMMDD>.<first-12-chars-of-contentSha256>
```

Set `SOURCE_DATE_EPOCH` or pass `version-id` for reproducible builds across dates.

## Local CLI Execution

Run directly without installing any third-party Python dependencies:

```bash
python3 scripts/run_action.py \
  --skills-root path/to/skills-repo \
  --layout-mode community-root \
  --branch-policy off \
  --output-dir dist/ensemble-skills \
  --archive-format tar.gz,zip
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
