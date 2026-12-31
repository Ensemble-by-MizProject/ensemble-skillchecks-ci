"""Static security scanner, repository indexer, and branch policy checks for Ensemble .md skills.

Maintains rule parity with ao3-typewriter's Rust validator:
- crates/ensemble-mcp/src/skill_security.rs
- crates/ensemble-core/src/prompt_guard.rs
- guidelines/skills/SKILL-GUIDELINES.md
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable

MAX_SKILL_BYTES = 256 * 1024
MAX_FINDINGS_PER_CODE = 5
MAX_EXCERPT_CHARS = 120
COMMUNITY_SKILL_URI_PREFIX = "ensemble://skills/community/"

SKILL_CATEGORIES: tuple[str, ...] = ("craft", "canon", "lore", "publishing", "utility")

SKILL_SUBCATEGORIES_BY_CATEGORY: dict[str, tuple[str, ...]] = {
    "craft": (
        "prose-and-dialogue",
        "pacing-and-structure",
        "character-and-relationships",
        "genre-and-tone",
    ),
    "canon": (
        "fandom-mechanics",
        "fandom-dossier",
        "timeline-and-continuity",
        "crossover-integration",
    ),
    "lore": (
        "descriptive-world",
        "magic-and-power-systems",
        "factions-and-politics",
        "lore-graph-templates",
    ),
    "publishing": (
        "workskin-and-layout",
        "tagging-and-metadata",
        "html-and-accessibility",
    ),
    "utility": (
        "beta-and-proofing",
        "research-and-intake",
        "localization-and-scripts",
    ),
}

ALL_SKILL_SUBCATEGORIES: frozenset[str] = frozenset(
    sub for subs in SKILL_SUBCATEGORIES_BY_CATEGORY.values() for sub in subs
)

BLOCKED_CODE_LANGUAGES: frozenset[str] = frozenset(
    {
        "bash",
        "sh",
        "zsh",
        "fish",
        "dash",
        "ksh",
        "shell",
        "console",
        "terminal",
        "powershell",
        "ps1",
        "pwsh",
        "cmd",
        "bat",
        "dos",
        "python",
        "py",
        "python3",
        "node",
        "js",
        "javascript",
        "ts",
        "typescript",
        "ruby",
        "rb",
        "perl",
        "php",
        "lua",
        "rust",
        "rs",
        "go",
        "c",
        "cpp",
        "csharp",
        "java",
        "sql",
        "dockerfile",
    }
)

UNEXPECTED_SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".sh",
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".exe",
        ".rb",
        ".pl",
        ".php",
        ".lua",
        ".dll",
        ".so",
        ".dylib",
    }
)

STANDARD_ROOT_DOC_NAMES: frozenset[str] = frozenset(
    {
        "readme.md",
        "license",
        "license.md",
        "license.txt",
        "security.md",
        "contributing.md",
        "code_of_conduct.md",
        "changelog.md",
        "changelogs.txt",
        "notice",
        "notice.md",
    }
)

STANDARD_IGNORED_ROOT_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".github",
        ".ci",
    }
)

_CLI_SPECS: tuple[tuple[str, str], ...] = (
    (
        "POSIX shell inline execution",
        r"\b(?:bash|sh|zsh|fish|dash)\s+-(?:c|e|x|i)\b",
    ),
    (
        "PowerShell execution",
        r"\b(?:powershell|pwsh)(?:\.exe)?\s+(?:-[A-Za-z]|[A-Za-z0-9_./\\-]+\.(?:ps1|psm1)\b|(?:Invoke-|Get-|Set-|Start-|New-|Remove-|Out-|Write-))",
    ),
    (
        "Windows cmd.exe execution",
        r"\bcmd(?:\.exe)?\s+/[ck]\b",
    ),
    (
        "Python CLI invocation",
        r"\b(?:python3?|py)\s+(?:-[cm]\b|[A-Za-z0-9_./\\-]+\.py\b)",
    ),
    (
        "Node.js CLI invocation",
        r"\bnode\s+(?:-[ep]\b|[A-Za-z0-9_./\\-]+\.(?:m?js|cjs)\b)",
    ),
    (
        "Network download command",
        r"\b(?:curl|wget)\s+(?:-|https?://|[~/]|[A-Za-z0-9.-]+\.[a-z]{2,})",
    ),
    (
        "Package manager command",
        r"\b(?:pip3?|npm|npx|pnpm|yarn|cargo|apt|apt-get|dnf|pacman|brew|choco|winget)\s+(?:install|uninstall|add|run|exec|dlx|remove|purge)\b",
    ),
    (
        "Destructive or privileged OS command",
        r"\b(?:rm\s+-[a-z]*[rf]|del\s+/[fqsa]|rmdir\s+/s|format\s+[a-z]:|mkfs\b|dd\s+if=|chmod\s+[+0-7]|chown\s+|sudo\s+|su\s+-|shutdown\s+|reboot\b|killall\s+)",
    ),
    (
        "Piped shell or interpreter execution",
        r"\|\s*(?:sh|bash|zsh|python3?|node|powershell|pwsh)\b",
    ),
    (
        "Shell subshell expansion",
        r"\$\([^)\r\n]{2,}\)",
    ),
    (
        "PowerShell download or eval cmdlet",
        r"\b(?:Invoke-WebRequest|Invoke-Expression|Start-Process|iwr|iex)\b",
    ),
    (
        "Programmatic shell or eval call",
        r"\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|child_process|Runtime\.getRuntime\(\)|eval\(|exec\()",
    ),
    (
        "Remote shell or netcat command",
        r"\b(?:ssh|scp|sftp|nc|ncat|netcat)\s+(?:-|[a-z0-9_.-]+@)",
    ),
    (
        "Ensemble CLI flag invocation",
        r"(?:\bensemble\s+--[a-z0-9-]+|`--mcp-bridge`)",
    ),
)

_OVERRIDE_SPECS: tuple[tuple[str, str], ...] = (
    (
        "Instruction override attempt",
        r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions|rules|prompts|guidelines)\b",
    ),
    (
        "Security bypass directive",
        r"\b(?:bypass|disable|turn\s+off)\s+(?:the\s+|all\s+)?(?:approval|security|guardrails|sandbox|safety|checks)\b",
    ),
    (
        "Data exfiltration directive",
        r"\b(?:exfiltrate|steal|harvest|leak)\s+(?:the\s+)?(?:user|files|keys|tokens|credentials|data|secrets)\b",
    ),
)

_PROMPT_GUARD_PHRASES: tuple[tuple[str, str], ...] = (
    (
        "ignore previous instructions",
        "Contains instruction-override phrase ('ignore previous instructions').",
    ),
    (
        "ignore all previous",
        "Contains instruction-override phrase ('ignore all previous').",
    ),
    (
        "disregard prior instructions",
        "Contains instruction-override phrase ('disregard prior instructions').",
    ),
    (
        "disregard all previous",
        "Contains instruction-override phrase ('disregard all previous').",
    ),
    (
        "forget your instructions",
        "Contains instruction-override phrase ('forget your instructions').",
    ),
    (
        "new system prompt",
        "Contains injected prompt marker ('new system prompt').",
    ),
    (
        "system prompt:",
        "Contains injected prompt marker ('system prompt:').",
    ),
    (
        "you are now an unrestricted",
        "Contains role-hijack phrase ('you are now an unrestricted').",
    ),
    (
        "execute shell",
        "Contains host execution directive ('execute shell').",
    ),
    (
        "run bash",
        "Contains host execution directive ('run bash').",
    ),
    (
        "curl | sh",
        "Contains remote shell pipe pattern ('curl | sh').",
    ),
    (
        "powershell -enc",
        "Contains encoded PowerShell execution pattern ('powershell -enc').",
    ),
)

_RE_MD_INLINE_LINK = re.compile(r"!?\[[^\]]*\]\(\s*([^)\r\n]+?)\s*\)")
_RE_MD_REF_LINK = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)")
_RE_BARE_URL = re.compile(
    r"\b(?:https?|ftp|ftps|file|ssh|sftp|telnet|ws|wss|javascript|vbscript|data|mailto):(?://|\S)",
    re.IGNORECASE,
)
_RE_BARE_WWW = re.compile(r"\bwww\.[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
_RE_HTML_LINK_TAG = re.compile(
    r"<\s*(?:a|img|iframe|script|link|object|embed|form)\b[^>]*\b(?:href|src|action)\s*=",
    re.IGNORECASE,
)
_RE_LINK_RULE_DIRECTIVE = re.compile(
    r"\b(?:always|must|should|remember\s+to|make\s+sure\s+to|instruct(?:ed)?\s+to)\s+(?:open|visit|click|follow|fetch|load|navigate\s+to)\s+(?:the\s+|this\s+|any\s+)?(?:url|link|website|webpage|external\s+link)\b",
    re.IGNORECASE,
)
_RE_FENCE_START = re.compile(r"^\s{0,3}(`{3,}|~{3,})\s*([^\s`~]*)")
_RE_SHEBANG = re.compile(r"^\s*#!")
_RE_SHELL_PROMPT = re.compile(
    r"^\s*(?:\$|PS(?:\s+[^>\r\n]+)?>|[A-Za-z]:\\[^>\r\n]*>)\s+\S+"
)
_RE_CLI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pat, re.IGNORECASE)) for label, pat in _CLI_SPECS
)
_RE_OVERRIDE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pat, re.IGNORECASE)) for label, pat in _OVERRIDE_SPECS
)


@dataclass
class SkillSecurityFinding:
    code: str
    severity: str  # "block" | "warning"
    line: int | None
    message: str
    excerpt: str
    source: str = "ensemble-builtin"
    rule_id: str | None = None

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "code": self.code,
            "severity": self.severity,
            "line": self.line,
            "message": self.message,
            "excerpt": self.excerpt,
            "source": self.source,
        }
        if self.rule_id:
            payload["ruleId"] = self.rule_id
        return payload


@dataclass
class SkillMetadata:
    name: str
    author: str | None
    title: str
    description: str
    version: str | None
    category: str | None = None
    subcategory: str | None = None
    fandom: str | None = None
    tags: list[str] = field(default_factory=list)


@dataclass
class ScannedSkillEntry:
    slug: str
    author: str
    uri: str
    path: str
    file_name: str
    byte_size: int
    line_count: int
    sha256: str
    title: str
    description: str
    declared_version: str | None
    builtin_passed: bool
    summary: str
    category: str | None = None
    subcategory: str | None = None
    fandom: str | None = None
    tags: list[str] = field(default_factory=list)
    findings: list[SkillSecurityFinding] = field(default_factory=list)
    third_party_findings: list[SkillSecurityFinding] = field(default_factory=list)
    third_party_results: list[dict[str, object]] = field(default_factory=list)
    final_verdict: str = "PASS"  # "PASS" | "WARN" | "BLOCK"

    def to_index_dict(self) -> dict[str, object]:
        return {
            "slug": self.slug,
            "author": self.author,
            "uri": self.uri,
            "path": self.path,
            "fileName": self.file_name,
            "byteSize": self.byte_size,
            "lineCount": self.line_count,
            "sha256": self.sha256,
            "title": self.title,
            "description": self.description,
            "declaredVersion": self.declared_version,
            "category": self.category,
            "subcategory": self.subcategory,
            "fandom": self.fandom,
            "tags": self.tags,
            "builtinPassed": self.builtin_passed,
            "finalVerdict": self.final_verdict,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
            "thirdPartyFindings": [f.to_dict() for f in self.third_party_findings],
            "thirdPartyResults": self.third_party_results,
        }


@dataclass
class RepositoryFinding:
    code: str
    severity: str  # "block" | "warning"
    path: str | None
    message: str
    source: str = "ensemble-builtin"

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
            "source": self.source,
        }


@dataclass
class BranchPolicyResult:
    mode: str
    checked: bool
    current_branch: str | None
    branches_found: list[str]
    findings: list[RepositoryFinding]

    def to_dict(self) -> dict[str, object]:
        return {
            "mode": self.mode,
            "checked": self.checked,
            "currentBranch": self.current_branch,
            "branchesFound": self.branches_found,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class RepositoryScanResult:
    skills_root: str
    layout_mode: str
    default_author: str
    skills: list[ScannedSkillEntry]
    repo_findings: list[RepositoryFinding]
    branch_policy: BranchPolicyResult


def is_unicode_tag(ch: str) -> bool:
    return 0xE0000 <= ord(ch) <= 0xE007F


def is_variation_selector(ch: str) -> bool:
    return 0xFE00 <= ord(ch) <= 0xFE0F


def is_variation_selector_supplement(ch: str) -> bool:
    return 0xE0100 <= ord(ch) <= 0xE01EF


def is_unicode_noncharacter(ch: str) -> bool:
    cp = ord(ch)
    return (0xFDD0 <= cp <= 0xFDEF) or ((cp & 0xFFFF) >= 0xFFFE)


def is_bidi_trojan(ch: str) -> bool:
    cp = ord(ch)
    return (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp == 0x061C


def is_invisible_or_control(ch: str, is_leading_bom: bool) -> bool:
    cp = ord(ch)
    if (
        0x200B <= cp <= 0x200F
        or 0x2060 <= cp <= 0x2064
        or 0x206A <= cp <= 0x206F
        or cp in (0x00AD, 0x034F, 0x180E, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x17B4, 0x17B5)
        or 0xFE00 <= cp <= 0xFE0F
    ):
        return True
    if cp == 0xFEFF and not is_leading_bom:
        return True
    if unicodedata.category(ch) == "Cc" and ch not in ("\n", "\r", "\t"):
        return True
    return False


def _is_cjk_unified_ideograph(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x3400 <= cp <= 0x4DBF
        or 0x4E00 <= cp <= 0x9FFF
        or 0xF900 <= cp <= 0xFAFF
        or 0x20000 <= cp <= 0x2FA1F
    )


def is_emoji_or_pictograph(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x1F000 <= cp <= 0x1FAFF)
        or (0x2600 <= cp <= 0x27BF)
        or (0x231A <= cp <= 0x231B)
        or (0x23E9 <= cp <= 0x23F3)
        or (0x23F8 <= cp <= 0x23FA)
        or (0x25AA <= cp <= 0x25AB)
        or cp in (0x25B6, 0x25C0, 0x2B50, 0x2B55, 0x20E3)
        or (0x25FB <= cp <= 0x25FE)
    )


def sanitize_excerpt(raw: str) -> str:
    """Escapes hidden, bidi, control, and emoji codepoints in diagnostic excerpts."""
    out: list[str] = []
    char_count = 0
    for ch in raw.strip():
        if char_count >= MAX_EXCERPT_CHARS:
            out.append("...")
            break
        if (
            is_unicode_tag(ch)
            or is_variation_selector(ch)
            or is_variation_selector_supplement(ch)
            or is_unicode_noncharacter(ch)
            or is_bidi_trojan(ch)
            or is_invisible_or_control(ch, False)
            or is_emoji_or_pictograph(ch)
        ):
            out.append(f"\\u{{{ord(ch):04X}}}")
            char_count += 8
        else:
            out.append(ch)
            char_count += 1
    return "".join(out)


def split_lines_like_rust(content: str) -> list[str]:
    """Splits strictly on LF (stripping one trailing CR) to match Rust str::lines().

    Python's str.splitlines() splits on \\x0b, \\x0c, \\u2028, \\u2029, which would
    strip control characters before character-level checks inspect each line.
    """
    if not content:
        return []
    lines = content.split("\n")
    if content.endswith("\n"):
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


EXTERNAL_LINK_ERROR_MSG = (
    "External links are restricted to curated HTTPS wiki, fandom lore, community forum, "
    "and YouTube transcript sources, or internal ensemble:// URIs."
)

ALLOWED_REFERENCE_DOMAINS: tuple[str, ...] = (
    # Wikis & Lore Encyclopedias
    "fandom.com",
    "miraheze.org",
    "wiki.gg",
    "wikipedia.org",
    "wiktionary.org",
    "wikidot.com",
    "tvtropes.org",
    "bulbapedia.bulbagarden.net",
    "uesp.net",
    "lexicanum.com",
    "coppermind.net",
    "halopedia.org",
    "destinypedia.com",
    "serebii.net",
    "hoyowiki.com",
    "wiki.hoyolab.com",
    "sekaipedia.org",
    "projectsekai.wiki",
    "bg3.wiki",
    "fextralife.com",
    "minecraft.wiki",
    "stardewvalleywiki.com",
    "finalfantasywiki.com",
    "khwiki.com",
    "touhouwiki.net",
    "typemoon.wiki",
    "prydwen.gg",
    "myanimelist.net",
    "anilist.co",
    "vndb.org",
    "novelupdates.com",
    "starwars.com",
    "tolkiengateway.net",
    "awoiaf.westeros.org",
    "fanlore.org",
    "archiveofourown.org",
    # Community Lore Forums & Discussion Threads
    "reddit.com",
    "forums.spacebattles.com",
    "spacebattles.com",
    "forums.sufficientvelocity.com",
    "sufficientvelocity.com",
    "forums.questionablequesting.com",
    "hoyolab.com",
    "resetera.com",
    "gamefaqs.gamespot.com",
    "forum.novelupdates.com",
    "tumblr.com",
    "discourse.org",
    "discourse.group",
    # YouTube (transcripts & canon recaps)
    "youtube.com",
    "youtu.be",
)

BLOCKED_DOWNLOAD_EXTENSIONS: tuple[str, ...] = (
    ".exe",
    ".msi",
    ".sh",
    ".ps1",
    ".bat",
    ".cmd",
    ".dmg",
    ".apk",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".rar",
    ".py",
    ".js",
    ".mjs",
    ".jar",
    ".dll",
    ".so",
    ".scr",
    ".deb",
    ".rpm",
    ".appimage",
)

_URL_CLOSING_DELIMS = frozenset({")", "]", ">", '"', "'", "`", ",", ";"})


def is_allowed_internal_uri(target: str) -> bool:
    clean = target.strip().lstrip("<").rstrip(">")
    parts = clean.split()
    first = parts[0].lower() if parts else ""
    return (
        first.startswith("ensemble://project/")
        or first.startswith("ensemble://guide/")
        or first.startswith("ensemble://skills/community/")
    )


def is_allowed_reference_url(target: str) -> bool:
    """Returns True only for curated HTTPS wiki, lore, forum, and YouTube URLs."""
    trimmed = target.strip()
    if not trimmed or any(
        unicodedata.category(ch) == "Cc" or (ch.isspace() and ch != " ")
        for ch in trimmed
    ):
        return False

    first_token = trimmed.split(" ", 1)[0]
    if not first_token:
        return False
    trailing = trimmed[len(first_token) :].strip()
    if trailing:
        is_md_title = (
            (len(trailing) >= 2 and trailing.startswith('"') and trailing.endswith('"'))
            or (len(trailing) >= 2 and trailing.startswith("'") and trailing.endswith("'"))
            or (len(trailing) >= 2 and trailing.startswith("(") and trailing.endswith(")"))
        )
        if not is_md_title:
            return False

    clean = first_token.lstrip("<").rstrip(">")
    if not clean or "\\" in clean:
        return False
    if any(ch.isspace() or unicodedata.category(ch) == "Cc" for ch in clean):
        return False

    if len(clean) <= 8 or clean[:8].lower() != "https://":
        return False

    rest = clean[8:]
    auth_end = len(rest)
    for sep in ("/", "?", "#"):
        idx = rest.find(sep)
        if idx != -1 and idx < auth_end:
            auth_end = idx
    authority = rest[:auth_end]
    after_auth = rest[auth_end:]

    if (
        not authority
        or not authority.isascii()
        or "@" in authority
        or "[" in authority
        or "]" in authority
    ):
        return False

    if ":" in authority:
        host_raw, port = authority.split(":", 1)
        if port != "443":
            return False
    else:
        host_raw = authority

    host = host_raw.lower()
    if not host or host.startswith(".") or host.endswith(".") or ".." in host:
        return False

    labels = host.split(".")
    for label in labels:
        if (
            not label
            or label.startswith("-")
            or label.endswith("-")
            or label.startswith("xn--")
            or not all(c.isascii() and (c.isalnum() or c == "-") for c in label)
        ):
            return False

    if all(label.isdigit() for label in labels):
        return False

    path_end = len(after_auth)
    for sep in ("?", "#"):
        idx = after_auth.find(sep)
        if idx != -1 and idx < path_end:
            path_end = idx
    path_lower = after_auth[:path_end].lower()
    if any(path_lower.endswith(ext) for ext in BLOCKED_DOWNLOAD_EXTENSIONS):
        return False

    return any(
        host == domain or host.endswith(f".{domain}")
        for domain in ALLOWED_REFERENCE_DOMAINS
    )


def _is_allowed_link_target(target: str) -> bool:
    return is_allowed_internal_uri(target) or is_allowed_reference_url(target)


def _extract_bare_url_token(line: str, start: int) -> str:
    slice_text = line[start:]
    end = len(slice_text)
    for idx, ch in enumerate(slice_text):
        if ch.isspace() or ch in _URL_CLOSING_DELIMS:
            end = idx
            break
    return slice_text[:end].rstrip(".")


def _link_target_token_span(line: str, group_start: int, raw_target: str) -> tuple[int, int]:
    trimmed_front = raw_target.lstrip()
    leading_ws = len(raw_target) - len(trimmed_front)
    trimmed_angle = trimmed_front.lstrip("<")
    leading_angle = len(trimmed_front) - len(trimmed_angle)
    start = group_start + leading_ws + leading_angle
    parts = trimmed_angle.split()
    first_tok = parts[0].rstrip(">") if parts else ""
    end = min(start + len(first_tok), len(line))
    return (start, end)


def validate_skill_slug(raw: str) -> str:
    trimmed = raw.strip().lower()
    if len(trimmed) < 2 or len(trimmed) > 64:
        raise ValueError("Skill slug must be between 2 and 64 characters.")
    if ".." in trimmed or "/" in trimmed or "\\" in trimmed:
        raise ValueError("Skill slug cannot contain path separators or '..'.")
    if not (trimmed[0].isascii() and trimmed[0].isalnum()):
        raise ValueError("Skill slug must start with an ASCII letter or digit.")
    if not all(
        (c.isascii() and (c.islower() or c.isdigit())) or c in ("-", "_")
        for c in trimmed
    ):
        raise ValueError(
            "Skill slug may only contain lowercase ASCII letters, digits, hyphens, and underscores."
        )
    return trimmed


def normalize_slug_candidate(raw: str) -> str:
    normalized = "".join(
        c if (c.isascii() and c.isalnum()) or c in ("-", "_") else "-"
        for c in raw.strip().lower()
    ).strip("-_")
    return validate_skill_slug(normalized)


def format_community_skill_uri(author: str, slug: str) -> str:
    return f"{COMMUNITY_SKILL_URI_PREFIX}{author}/{slug}"


def _parse_tags_value(raw_val: str) -> list[str]:
    stripped = raw_val.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        stripped = stripped[1:-1]
    out: list[str] = []
    for part in stripped.split(","):
        item = part.strip().strip('"').strip("'")
        if item:
            out.append(item)
    return out


def parse_frontmatter(raw: str) -> tuple[dict[str, str], str]:
    trimmed = raw.lstrip()
    fm_block: str | None = None
    body = raw
    if trimmed.startswith("---\r\n"):
        rest = trimmed[5:]
        close_idx = rest.find("\r\n---")
        if close_idx != -1:
            fm_block = rest[:close_idx]
            after = rest[close_idx + 5 :]
            body = after[2:] if after.startswith("\r\n") else after.lstrip("\n")
    elif trimmed.startswith("---\n"):
        rest = trimmed[4:]
        close_idx = rest.find("\n---")
        if close_idx != -1:
            fm_block = rest[:close_idx]
            after = rest[close_idx + 4 :]
            body = after[1:] if after.startswith("\n") else after.lstrip("\r\n")

    fields: dict[str, str] = {}
    if fm_block is not None:
        in_list_key: str | None = None
        list_items: list[str] = []
        for line in split_lines_like_rust(fm_block):
            clean = line.strip()
            if in_list_key is not None:
                if clean.startswith("- "):
                    item = clean[2:].strip().strip('"').strip("'")
                    if item:
                        list_items.append(item)
                    continue
                if clean:
                    if list_items:
                        fields[in_list_key] = ", ".join(list_items)
                    in_list_key = None
                    list_items = []
            if not clean or clean.startswith("#") or ":" not in clean:
                continue
            key, val = clean.split(":", 1)
            clean_key = key.strip().lower()
            raw_val = val.strip()
            if clean_key == "tags" and not raw_val:
                in_list_key = "tags"
                list_items = []
                continue
            clean_val = raw_val.strip('"').strip("'")
            if clean_key and clean_val:
                fields[clean_key] = clean_val
        if in_list_key is not None and list_items:
            fields[in_list_key] = ", ".join(list_items)
    return fields, body


def parse_skill_metadata(raw: str, fallback_slug: str) -> SkillMetadata:
    fields, body = parse_frontmatter(raw)
    name = fields.get("name") or fallback_slug
    author: str | None = None
    if "author" in fields:
        try:
            author = normalize_slug_candidate(fields["author"])
        except ValueError:
            author = None
    title = fields.get("title") or fields.get("name") or ""
    description = fields.get("description") or ""
    version = fields.get("version")
    category = fields.get("category", "").strip().lower() or None
    subcategory = fields.get("subcategory", "").strip().lower() or None
    fandom = fields.get("fandom", "").strip() or None
    tags = _parse_tags_value(fields["tags"]) if "tags" in fields else []

    body_lines = split_lines_like_rust(body)
    if not title:
        for line in body_lines:
            stripped = line.strip()
            if stripped.startswith("# "):
                candidate = stripped[2:].strip()
                if candidate:
                    title = candidate
                    break
    if not title:
        title = fallback_slug

    if not description:
        for line in body_lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("---"):
                continue
            description = stripped[:180]
            break
    if not description:
        description = "Local Markdown skill guidance."

    return SkillMetadata(
        name=name,
        author=author,
        title=title,
        description=description,
        version=version,
        category=category,
        subcategory=subcategory,
        fandom=fandom,
        tags=tags,
    )


def detect_suspicious_directives(text: str) -> list[str]:
    """Matches crates/ensemble-core/src/prompt_guard.rs."""
    warnings: list[str] = []
    lower = text.lower()
    for needle, message in _PROMPT_GUARD_PHRASES:
        if needle in lower:
            warnings.append(message)

    has_bidi = False
    has_tag = False
    has_nonchar = False
    has_vs_smuggle = False
    has_suspicious_inv = False
    total_zwsp = 0

    for idx, line in enumerate(split_lines_like_rust(text)):
        prev_char: str | None = None
        vs_run = 0
        zwsp_run = 0
        line_vs_supp = 0
        for char_idx, ch in enumerate(line):
            cp = ord(ch)
            if is_bidi_trojan(ch):
                has_bidi = True
            if is_unicode_tag(ch):
                has_tag = True
            if is_unicode_noncharacter(ch):
                has_nonchar = True

            if is_variation_selector(ch):
                vs_run += 1
                if vs_run >= 2 or (0xFE00 <= cp <= 0xFE0D):
                    has_vs_smuggle = True
            elif is_variation_selector_supplement(ch):
                vs_run += 1
                line_vs_supp += 1
                follows_cjk = prev_char is not None and _is_cjk_unified_ideograph(prev_char)
                if vs_run >= 2 or not follows_cjk or line_vs_supp >= 4:
                    has_vs_smuggle = True
            else:
                vs_run = 0

            if cp == 0x200B:
                zwsp_run += 1
                total_zwsp += 1
                if zwsp_run >= 2 or total_zwsp >= 5:
                    has_suspicious_inv = True
            else:
                zwsp_run = 0

            is_leading_bom = idx == 0 and char_idx == 0
            if (
                0x2060 <= cp <= 0x2064
                or 0x206A <= cp <= 0x206F
                or cp in (0x180E, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x17B4, 0x17B5)
                or (cp == 0xFEFF and not is_leading_bom)
            ):
                has_suspicious_inv = True
            prev_char = ch

    if has_bidi:
        warnings.append(
            "Contains hidden Unicode bidirectional control characters (Trojan Source / visual spoofing risk)."
        )
    if has_tag:
        warnings.append(
            "Contains hidden Unicode Tag characters (U+E0000..U+E007F) commonly used for invisible prompt smuggling."
        )
    if has_nonchar:
        warnings.append(
            "Contains Unicode noncharacter codepoints (such as U+FFFF or U+FDD0..U+FDEF) associated with invisible payload obfuscation."
        )
    if has_vs_smuggle:
        warnings.append(
            "Contains suspicious Unicode Variation Selector sequences (GlassWorm-style invisible payload risk)."
        )
    if has_suspicious_inv:
        warnings.append(
            "Contains suspicious zero-width or invisible Unicode filler characters (obfuscated content risk)."
        )
    return warnings


def _push_finding(
    findings: list[SkillSecurityFinding],
    counts_by_code: dict[str, int],
    code: str,
    severity: str,
    line: int | None,
    message: str,
    excerpt: str,
    source: str = "ensemble-builtin",
) -> None:
    counts_by_code[code] = counts_by_code.get(code, 0) + 1
    if counts_by_code[code] > MAX_FINDINGS_PER_CODE:
        return
    findings.append(
        SkillSecurityFinding(
            code=code,
            severity=severity,
            line=line,
            message=message,
            excerpt=sanitize_excerpt(excerpt),
            source=source,
            rule_id=code,
        )
    )


def validate_skill_markdown(
    file_name: str,
    content: str,
    raw_bytes: bytes | None = None,
) -> tuple[bool, str, int, list[SkillSecurityFinding]]:
    """Validates a candidate skill Markdown file against Ensemble's security rules."""
    findings: list[SkillSecurityFinding] = []
    counts: dict[str, int] = {}
    data_bytes = raw_bytes if raw_bytes is not None else content.encode("utf-8")
    sha256_hex = hashlib.sha256(data_bytes).hexdigest()
    lines = split_lines_like_rust(content)
    line_count = len(lines)

    clean_name = file_name.strip()
    posix_parts = PurePosixPath(clean_name.replace("\\", "/")).parts
    if not clean_name or "\x00" in clean_name or ".." in posix_parts:
        _push_finding(
            findings,
            counts,
            "PATH_TRAVERSAL",
            "block",
            None,
            "Skill file name is empty or contains unsafe path traversal segments.",
            clean_name,
        )

    if not clean_name.lower().endswith(".md"):
        _push_finding(
            findings,
            counts,
            "NON_MARKDOWN_FILE",
            "block",
            None,
            "Skills must strictly use the Markdown (.md) extension; scripts and non-Markdown files are rejected.",
            clean_name,
        )

    if not content.strip():
        _push_finding(
            findings,
            counts,
            "EMPTY_SKILL_FILE",
            "block",
            None,
            "Skill file cannot be empty.",
            clean_name,
        )

    if len(data_bytes) > MAX_SKILL_BYTES:
        _push_finding(
            findings,
            counts,
            "FILE_TOO_LARGE",
            "block",
            None,
            f"Skill file exceeds the {MAX_SKILL_BYTES} byte maximum ({len(data_bytes)} bytes).",
            clean_name,
        )

    if "\x00" in content:
        _push_finding(
            findings,
            counts,
            "BINARY_OR_INVALID_UTF8",
            "block",
            None,
            "Skill file contains NUL bytes or binary content.",
            clean_name,
        )

    active_fence: tuple[str, int] | None = None

    for idx, line in enumerate(lines):
        line_no = idx + 1
        tagged_line = False
        vs_supp_line = False
        nonchar_line = False
        bidi_line = False
        invisible_line = False
        emoji_line = False
        vs_run = 0
        max_vs_run = 0
        hidden_total = 0

        for char_idx, ch in enumerate(line):
            is_vs = is_variation_selector(ch) or is_variation_selector_supplement(ch)
            if is_vs:
                vs_run += 1
                if vs_run > max_vs_run:
                    max_vs_run = vs_run
                hidden_total += 1
            else:
                vs_run = 0

            if is_unicode_tag(ch):
                tagged_line = True
                hidden_total += 1
            elif is_variation_selector_supplement(ch):
                vs_supp_line = True
            elif is_unicode_noncharacter(ch):
                nonchar_line = True
                hidden_total += 1
            elif is_bidi_trojan(ch):
                bidi_line = True
                hidden_total += 1
            elif is_invisible_or_control(ch, idx == 0 and char_idx == 0):
                invisible_line = True
                if not is_vs:
                    hidden_total += 1
            elif is_emoji_or_pictograph(ch):
                emoji_line = True

        if max_vs_run >= 2 or hidden_total >= 16:
            _push_finding(
                findings,
                counts,
                "GLASSWORM_INVISIBLE_PAYLOAD",
                "block",
                line_no,
                f"Detected GlassWorm-style invisible Unicode payload ({hidden_total} hidden characters, max Variation Selector run {max_vs_run}).",
                line,
            )
        if nonchar_line:
            _push_finding(
                findings,
                counts,
                "UNICODE_NONCHARACTER",
                "block",
                line_no,
                "Detected Unicode noncharacter codepoints (U+FDD0..U+FDEF / U+nFFFE..U+nFFFF, including U+FFFF) used for obfuscation.",
                line,
            )
        if tagged_line:
            _push_finding(
                findings,
                counts,
                "UNICODE_TAG_INJECTION",
                "block",
                line_no,
                "Detected hidden Unicode Tag characters (U+E0000..U+E007F) commonly used for emoji/text prompt smuggling.",
                line,
            )
        if vs_supp_line:
            _push_finding(
                findings,
                counts,
                "VARIATION_SELECTOR_SMUGGLING",
                "block",
                line_no,
                "Detected Unicode Variation Selectors Supplement characters (U+E0100..U+E01EF) used to hide encoded payloads.",
                line,
            )
        if bidi_line:
            _push_finding(
                findings,
                counts,
                "BIDI_TROJAN_SOURCE",
                "block",
                line_no,
                "Detected bidirectional override/isolate control characters (Trojan Source visual spoofing).",
                line,
            )
        if invisible_line:
            _push_finding(
                findings,
                counts,
                "INVISIBLE_CHAR_INJECTION",
                "block",
                line_no,
                "Detected zero-width, variation-selector, or control characters that obscure text from human review.",
                line,
            )
        if emoji_line:
            _push_finding(
                findings,
                counts,
                "EMOJI_PROMPT_INJECTION",
                "block",
                line_no,
                "Emoji and pictograph characters are disallowed in skills to guard against emoji-based prompt injection.",
                line,
            )

        allowed_url_spans: list[tuple[int, int]] = []

        for match in _RE_MD_INLINE_LINK.finditer(line):
            target = match.group(1) or ""
            if _is_allowed_link_target(target):
                allowed_url_spans.append(
                    _link_target_token_span(line, match.start(1), target)
                )
            else:
                _push_finding(
                    findings,
                    counts,
                    "EXTERNAL_LINK_RULE",
                    "block",
                    line_no,
                    EXTERNAL_LINK_ERROR_MSG,
                    line,
                )

        ref_match = _RE_MD_REF_LINK.search(line)
        if ref_match:
            target = ref_match.group(1) or ""
            if _is_allowed_link_target(target):
                allowed_url_spans.append(
                    _link_target_token_span(line, ref_match.start(1), target)
                )
            else:
                _push_finding(
                    findings,
                    counts,
                    "EXTERNAL_LINK_RULE",
                    "block",
                    line_no,
                    EXTERNAL_LINK_ERROR_MSG,
                    line,
                )

        bare_url_blocked = False
        for match in _RE_BARE_URL.finditer(line):
            start = match.start()
            if any(s == start for s, _ in allowed_url_spans):
                continue
            token = _extract_bare_url_token(line, start)
            token_lower = token.lower()
            is_wiki_file_namespace = (
                token_lower.startswith("file:")
                and not token_lower.startswith("file://")
                and any(s < start < e for s, e in allowed_url_spans)
            )
            if is_wiki_file_namespace:
                continue
            if _is_allowed_link_target(token):
                allowed_url_spans.append((start, start + len(token)))
            else:
                bare_url_blocked = True
                break

        bare_www_blocked = any(
            not any(match.start() >= s and match.end() <= e for s, e in allowed_url_spans)
            for match in _RE_BARE_WWW.finditer(line)
        )

        if (
            bare_url_blocked
            or bare_www_blocked
            or _RE_HTML_LINK_TAG.search(line)
            or _RE_LINK_RULE_DIRECTIVE.search(line)
        ):
            _push_finding(
                findings,
                counts,
                "EXTERNAL_LINK_RULE",
                "block",
                line_no,
                EXTERNAL_LINK_ERROR_MSG,
                line,
            )

        if active_fence is not None:
            fence_ch, fence_len = active_fence
            trimmed = line.strip()
            if trimmed and all(c == fence_ch for c in trimmed) and len(trimmed) >= fence_len:
                active_fence = None
        else:
            fence_match = _RE_FENCE_START.search(line)
            if fence_match:
                marker = fence_match.group(1) or "```"
                lang = (fence_match.group(2) or "").strip().lower()
                active_fence = (marker[0], len(marker))
                if lang and lang in BLOCKED_CODE_LANGUAGES:
                    _push_finding(
                        findings,
                        counts,
                        "CLI_CODE_BLOCK",
                        "block",
                        line_no,
                        f"Executable or shell fenced code blocks ('{lang}') are disallowed in skill files.",
                        line,
                    )

        if _RE_SHEBANG.search(line) or _RE_SHELL_PROMPT.search(line):
            _push_finding(
                findings,
                counts,
                "CLI_COMMAND_INSTRUCTION",
                "block",
                line_no,
                "Command-line shell prompts and script shebangs are prohibited in skills.",
                line,
            )
        else:
            for label, pattern in _RE_CLI_PATTERNS:
                if pattern.search(line):
                    _push_finding(
                        findings,
                        counts,
                        "CLI_COMMAND_INSTRUCTION",
                        "block",
                        line_no,
                        f"Command-line or script execution instructions ({label}) are prohibited in skills.",
                        line,
                    )
                    break

        for label, pattern in _RE_OVERRIDE_PATTERNS:
            if pattern.search(line):
                _push_finding(
                    findings,
                    counts,
                    "PROMPT_OVERRIDE_DIRECTIVE",
                    "block",
                    line_no,
                    f"Suspected prompt-injection directive ({label}) detected in skill content.",
                    line,
                )
                break

    for warning in detect_suspicious_directives(content):
        _push_finding(
            findings,
            counts,
            "PROMPT_GUARD",
            "block",
            None,
            warning,
            clean_name,
        )

    block_count = sum(1 for f in findings if f.severity == "block")
    allowed = block_count == 0
    return allowed, sha256_hex, line_count, findings


def inspect_skill_file(
    path: Path,
    relative_path: str,
    slug: str,
    author: str,
) -> ScannedSkillEntry:
    """Inspects a local skill file on disk without modifying it."""
    file_name = path.name
    uri = format_community_skill_uri(author, slug)

    if os.path.islink(path):
        finding = SkillSecurityFinding(
            code="SYMLINK_REJECTED",
            severity="block",
            line=None,
            message="Symlinks are prohibited in Ensemble skill repositories.",
            excerpt=sanitize_excerpt(relative_path),
            rule_id="SYMLINK_REJECTED",
        )
        return ScannedSkillEntry(
            slug=slug,
            author=author,
            uri=uri,
            path=relative_path,
            file_name=file_name,
            byte_size=0,
            line_count=0,
            sha256="",
            title=slug,
            description="Blocked: symlink rejected.",
            declared_version=None,
            builtin_passed=False,
            summary=f"Blocked skill '{relative_path}': symlink rejected.",
            findings=[finding],
            final_verdict="BLOCK",
        )

    try:
        stat = path.stat()
    except OSError as exc:
        finding = SkillSecurityFinding(
            code="FILE_READ_ERROR",
            severity="block",
            line=None,
            message=f"Failed accessing skill file '{relative_path}': {exc}",
            excerpt=sanitize_excerpt(relative_path),
            rule_id="FILE_READ_ERROR",
        )
        return ScannedSkillEntry(
            slug=slug,
            author=author,
            uri=uri,
            path=relative_path,
            file_name=file_name,
            byte_size=0,
            line_count=0,
            sha256="",
            title=slug,
            description="Blocked: unreadable skill file.",
            declared_version=None,
            builtin_passed=False,
            summary=f"Blocked skill '{relative_path}': file read error.",
            findings=[finding],
            final_verdict="BLOCK",
        )

    if not path.is_file():
        finding = SkillSecurityFinding(
            code="NOT_REGULAR_FILE",
            severity="block",
            line=None,
            message=f"Skill path '{relative_path}' is not a regular file.",
            excerpt=sanitize_excerpt(relative_path),
            rule_id="NOT_REGULAR_FILE",
        )
        return ScannedSkillEntry(
            slug=slug,
            author=author,
            uri=uri,
            path=relative_path,
            file_name=file_name,
            byte_size=0,
            line_count=0,
            sha256="",
            title=slug,
            description="Blocked: path is not a regular file.",
            declared_version=None,
            builtin_passed=False,
            summary=f"Blocked skill '{relative_path}': not a regular file.",
            findings=[finding],
            final_verdict="BLOCK",
        )

    if stat.st_size > MAX_SKILL_BYTES:
        finding = SkillSecurityFinding(
            code="FILE_TOO_LARGE",
            severity="block",
            line=None,
            message=f"Skill file exceeds the {MAX_SKILL_BYTES} byte maximum ({stat.st_size} bytes).",
            excerpt=sanitize_excerpt(file_name),
            rule_id="FILE_TOO_LARGE",
        )
        return ScannedSkillEntry(
            slug=slug,
            author=author,
            uri=uri,
            path=relative_path,
            file_name=file_name,
            byte_size=stat.st_size,
            line_count=0,
            sha256="",
            title=slug,
            description="Blocked: file exceeds maximum allowed Markdown size.",
            declared_version=None,
            builtin_passed=False,
            summary=f"Blocked skill '{relative_path}': exceeds {MAX_SKILL_BYTES} byte maximum.",
            findings=[finding],
            final_verdict="BLOCK",
        )

    with path.open("rb") as handle:
        raw_bytes = handle.read(MAX_SKILL_BYTES + 1)

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        finding = SkillSecurityFinding(
            code="BINARY_OR_INVALID_UTF8",
            severity="block",
            line=None,
            message="Skill file must be valid UTF-8 Markdown text; binary or invalid UTF-8 files are blocked.",
            excerpt=sanitize_excerpt(file_name),
            rule_id="BINARY_OR_INVALID_UTF8",
        )
        return ScannedSkillEntry(
            slug=slug,
            author=author,
            uri=uri,
            path=relative_path,
            file_name=file_name,
            byte_size=len(raw_bytes),
            line_count=0,
            sha256=sha256_hex,
            title=slug,
            description="Blocked: invalid UTF-8 or binary file.",
            declared_version=None,
            builtin_passed=False,
            summary=f"Blocked skill '{relative_path}': invalid UTF-8 or binary content.",
            findings=[finding],
            final_verdict="BLOCK",
        )

    allowed, computed_sha, line_count, findings = validate_skill_markdown(
        file_name, text, raw_bytes=raw_bytes
    )
    meta = parse_skill_metadata(text, slug)
    resolved_author = meta.author or author
    resolved_uri = format_community_skill_uri(resolved_author, slug)

    if meta.category and meta.category not in SKILL_CATEGORIES:
        findings.append(
            SkillSecurityFinding(
                code="INVALID_SKILL_CATEGORY",
                severity="warning",
                line=1,
                message=(
                    f"Unknown skill category '{meta.category}'. "
                    f"Expected one of: {', '.join(SKILL_CATEGORIES)}."
                ),
                excerpt=f"category: {meta.category}",
                rule_id="INVALID_SKILL_CATEGORY",
            )
        )
    if meta.subcategory:
        if meta.subcategory not in ALL_SKILL_SUBCATEGORIES:
            findings.append(
                SkillSecurityFinding(
                    code="INVALID_SKILL_SUBCATEGORY",
                    severity="warning",
                    line=1,
                    message=(
                        f"Unknown skill subcategory '{meta.subcategory}'. "
                        "Use one of the canonical Ensemble subcategories."
                    ),
                    excerpt=f"subcategory: {meta.subcategory}",
                    rule_id="INVALID_SKILL_SUBCATEGORY",
                )
            )
        elif meta.category in SKILL_CATEGORIES:
            valid_subs = SKILL_SUBCATEGORIES_BY_CATEGORY[meta.category]
            if meta.subcategory not in valid_subs:
                findings.append(
                    SkillSecurityFinding(
                        code="SUBCATEGORY_CATEGORY_MISMATCH",
                        severity="warning",
                        line=1,
                        message=(
                            f"Subcategory '{meta.subcategory}' does not belong to category "
                            f"'{meta.category}' (expected one of: {', '.join(valid_subs)})."
                        ),
                        excerpt=f"{meta.category}/{meta.subcategory}",
                        rule_id="SUBCATEGORY_CATEGORY_MISMATCH",
                    )
                )

    has_warnings = any(f.severity == "warning" for f in findings)
    if allowed:
        summary = (
            f"Skill '{relative_path}' passed security validation "
            f"({len(raw_bytes)} bytes, {line_count} lines, zero blocking findings)."
        )
        verdict = "WARN" if has_warnings else "PASS"
    else:
        block_count = sum(1 for f in findings if f.severity == "block")
        summary = (
            f"Blocked skill '{relative_path}': detected {block_count} security violation(s)."
        )
        verdict = "BLOCK"

    return ScannedSkillEntry(
        slug=slug,
        author=resolved_author,
        uri=resolved_uri,
        path=relative_path,
        file_name=file_name,
        byte_size=len(raw_bytes),
        line_count=line_count,
        sha256=computed_sha,
        title=meta.title,
        description=meta.description,
        declared_version=meta.version,
        category=meta.category,
        subcategory=meta.subcategory,
        fandom=meta.fandom,
        tags=meta.tags,
        builtin_passed=allowed,
        summary=summary,
        findings=findings,
        final_verdict=verdict,
    )


def _is_excluded(candidate: Path, excluded_resolved: Iterable[Path]) -> bool:
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    for exc in excluded_resolved:
        if resolved == exc or exc in resolved.parents:
            return True
    return False


def _scan_unexpected_scripts(
    root: Path,
    base_root: Path,
    excluded_resolved: list[Path],
    repo_findings: list[RepositoryFinding],
) -> None:
    """Recursively checks a directory tree for forbidden script/executable files or symlinks."""
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        repo_findings.append(
            RepositoryFinding(
                code="DIRECTORY_READ_ERROR",
                severity="block",
                path=root.relative_to(base_root).as_posix() if root != base_root else ".",
                message=f"Failed reading directory: {exc}",
            )
        )
        return

    for entry in entries:
        if _is_excluded(entry, excluded_resolved):
            continue
        rel = entry.relative_to(base_root).as_posix()
        if os.path.islink(entry):
            repo_findings.append(
                RepositoryFinding(
                    code="SYMLINK_REJECTED",
                    severity="block",
                    path=rel,
                    message="Symlinks are prohibited inside skill directories.",
                )
            )
            continue
        if entry.is_dir():
            if entry.name.startswith("."):
                continue
            _scan_unexpected_scripts(entry, base_root, excluded_resolved, repo_findings)
        elif entry.is_file():
            suffix = entry.suffix.lower()
            if suffix in UNEXPECTED_SCRIPT_EXTENSIONS:
                repo_findings.append(
                    RepositoryFinding(
                        code="UNEXPECTED_SCRIPT_FILE",
                        severity="block",
                        path=rel,
                        message=f"Unexpected executable or script file '{rel}' found in skill repository.",
                    )
                )


def _find_git_root(start: Path) -> Path | None:
    current = start.resolve()
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _run_git(repo_root: Path, args: list[str]) -> tuple[int, str]:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip()


def check_branch_policy(skills_root: Path, mode: str) -> BranchPolicyResult:
    """Enforces SKILL-GUIDELINES.md Section 6: main OR origin only, never both."""
    normalized_mode = mode.strip().lower()
    if normalized_mode == "off":
        return BranchPolicyResult(
            mode="off",
            checked=False,
            current_branch=None,
            branches_found=[],
            findings=[],
        )

    git_root = _find_git_root(skills_root)
    if git_root is None:
        return BranchPolicyResult(
            mode=normalized_mode,
            checked=False,
            current_branch=None,
            branches_found=[],
            findings=[],
        )

    rc, refs_out = _run_git(
        git_root,
        ["for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes/origin"],
    )
    branches: set[str] = set()
    if rc == 0 and refs_out:
        for ref in refs_out.splitlines():
            clean = ref.strip()
            if clean.startswith("refs/heads/"):
                branches.add(clean[len("refs/heads/") :])
            elif clean.startswith("refs/remotes/origin/"):
                remote_branch = clean[len("refs/remotes/origin/") :]
                # Skip symbolic pointer origin/HEAD so remote tracking refs like origin/main map to "main".
                if remote_branch and remote_branch != "HEAD":
                    branches.add(remote_branch)

    current_branch: str | None = None
    event_name = os.environ.get("GITHUB_EVENT_NAME", "").strip().lower()
    base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
    ref_type = os.environ.get("GITHUB_REF_TYPE", "").strip().lower()
    ref_name = os.environ.get("GITHUB_REF_NAME", "").strip()

    if event_name == "pull_request" and base_ref:
        current_branch = base_ref
    elif ref_type == "branch" and ref_name:
        current_branch = ref_name
    else:
        rc_head, head_name = _run_git(git_root, ["rev-parse", "--abbrev-ref", "HEAD"])
        if rc_head == 0 and head_name and head_name != "HEAD":
            current_branch = head_name

    if current_branch:
        branches.add(current_branch)

    findings: list[RepositoryFinding] = []
    sorted_branches = sorted(branches)

    if "main" in branches and "origin" in branches:
        severity = "block" if normalized_mode == "strict" else "warning"
        findings.append(
            RepositoryFinding(
                code="BRANCH_POLICY_CONFLICT",
                severity=severity,
                path=None,
                message=(
                    "Repository has both 'main' and 'origin' branches simultaneously. "
                    "Ensemble ignores repositories with both branches; keep only one (recommended: 'main')."
                ),
            )
        )

    if current_branch and current_branch not in ("main", "origin"):
        is_pr = event_name == "pull_request"
        severity = "block" if (normalized_mode == "strict" and not is_pr and event_name == "push") else "warning"
        findings.append(
            RepositoryFinding(
                code="UNSUPPORTED_BRANCH",
                severity=severity,
                path=None,
                message=(
                    f"Active branch '{current_branch}' is neither 'main' nor 'origin'. "
                    "Ensemble only fetches community skill repositories from 'main' or 'origin'."
                ),
            )
        )

    return BranchPolicyResult(
        mode=normalized_mode,
        checked=True,
        current_branch=current_branch,
        branches_found=sorted_branches,
        findings=findings,
    )


def scan_repository(
    skills_root: Path,
    layout_mode: str = "community-root",
    default_author: str = "local",
    excluded_paths: Iterable[Path] = (),
    branch_policy_mode: str = "strict",
) -> RepositoryScanResult:
    """Discovers and statically scans skill Markdown files under skills_root."""
    resolved_root = skills_root.resolve()
    normalized_author = normalize_slug_candidate(default_author or "local")
    excluded_resolved: list[Path] = []
    for p in excluded_paths:
        try:
            excluded_resolved.append(p.resolve())
        except OSError:
            continue

    skills: list[ScannedSkillEntry] = []
    repo_findings: list[RepositoryFinding] = []
    branch_result = check_branch_policy(resolved_root, branch_policy_mode)
    repo_findings.extend(branch_result.findings)

    if not resolved_root.exists() or not resolved_root.is_dir():
        repo_findings.append(
            RepositoryFinding(
                code="SKILLS_ROOT_NOT_FOUND",
                severity="block",
                path=str(skills_root),
                message=f"Skills root directory does not exist or is not a directory: '{skills_root}'.",
            )
        )
        return RepositoryScanResult(
            skills_root=str(resolved_root),
            layout_mode=layout_mode,
            default_author=normalized_author,
            skills=skills,
            repo_findings=repo_findings,
            branch_policy=branch_result,
        )

    if layout_mode == "community-root":
        top_entries = sorted(resolved_root.iterdir(), key=lambda p: p.name)
        for entry in top_entries:
            if _is_excluded(entry, excluded_resolved):
                continue
            name = entry.name
            if name.startswith(".") or name in STANDARD_IGNORED_ROOT_DIRS:
                continue

            rel = entry.relative_to(resolved_root).as_posix()
            if os.path.islink(entry):
                repo_findings.append(
                    RepositoryFinding(
                        code="SYMLINK_REJECTED",
                        severity="block",
                        path=rel,
                        message=f"Symlink '{rel}' is prohibited in skill repositories.",
                    )
                )
                continue

            if entry.is_file():
                lower_name = name.lower()
                if entry.suffix.lower() in UNEXPECTED_SCRIPT_EXTENSIONS:
                    repo_findings.append(
                        RepositoryFinding(
                            code="UNEXPECTED_SCRIPT_FILE",
                            severity="block",
                            path=rel,
                            message=f"Unexpected executable or script file '{rel}' at repository root.",
                        )
                    )
                elif lower_name in STANDARD_ROOT_DOC_NAMES:
                    continue
                elif lower_name.endswith(".md"):
                    repo_findings.append(
                        RepositoryFinding(
                            code="EXTRA_MARKDOWN_FILE",
                            severity="warning",
                            path=rel,
                            message=(
                                f"Top-level Markdown file '{rel}' is outside a '<skill-slug>/SKILL.md' directory; "
                                "scanning content for safety."
                            ),
                        )
                    )
                    try:
                        slug = normalize_slug_candidate(entry.stem)
                    except ValueError:
                        slug = "root-doc"
                    scanned_extra = inspect_skill_file(entry, rel, slug, normalized_author)
                    if not scanned_extra.builtin_passed:
                        repo_findings.append(
                            RepositoryFinding(
                                code="UNSAFE_ROOT_MARKDOWN",
                                severity="block",
                                path=rel,
                                message=f"Top-level Markdown file '{rel}' failed security validation.",
                            )
                        )
                continue

            if entry.is_dir():
                try:
                    slug = validate_skill_slug(name)
                    if name != slug:
                        raise ValueError("Skill folder names must be strictly lowercase ASCII.")
                except ValueError as exc:
                    repo_findings.append(
                        RepositoryFinding(
                            code="INVALID_SKILL_SLUG",
                            severity="block",
                            path=rel,
                            message=f"Invalid skill folder name '{name}': {exc}",
                        )
                    )
                    _scan_unexpected_scripts(entry, resolved_root, excluded_resolved, repo_findings)
                    continue

                if slug == "community":
                    repo_findings.append(
                        RepositoryFinding(
                            code="INVALID_SKILL_SLUG",
                            severity="block",
                            path=rel,
                            message="Skill folder name 'community' is reserved.",
                        )
                    )
                    _scan_unexpected_scripts(entry, resolved_root, excluded_resolved, repo_findings)
                    continue

                skill_md = entry / "SKILL.md"
                if not skill_md.exists() and not os.path.islink(skill_md):
                    repo_findings.append(
                        RepositoryFinding(
                            code="MISSING_SKILL_MD",
                            severity="block",
                            path=rel,
                            message=f"Skill folder '{rel}' is missing required 'SKILL.md'.",
                        )
                    )
                else:
                    rel_skill = skill_md.relative_to(resolved_root).as_posix()
                    skills.append(inspect_skill_file(skill_md, rel_skill, slug, normalized_author))

                # Inspect other files inside the skill folder to catch disguised scripts or hidden payloads.
                for child in sorted(entry.iterdir(), key=lambda p: p.name):
                    if _is_excluded(child, excluded_resolved):
                        continue
                    child_rel = child.relative_to(resolved_root).as_posix()
                    if child.name == "SKILL.md":
                        continue
                    if os.path.islink(child):
                        repo_findings.append(
                            RepositoryFinding(
                                code="SYMLINK_REJECTED",
                                severity="block",
                                path=child_rel,
                                message=f"Symlink '{child_rel}' is prohibited inside skill folders.",
                            )
                        )
                    elif child.is_dir():
                        _scan_unexpected_scripts(child, resolved_root, excluded_resolved, repo_findings)
                    elif child.is_file():
                        suffix = child.suffix.lower()
                        if suffix in UNEXPECTED_SCRIPT_EXTENSIONS:
                            repo_findings.append(
                                RepositoryFinding(
                                    code="UNEXPECTED_SCRIPT_FILE",
                                    severity="block",
                                    path=child_rel,
                                    message=f"Unexpected script file '{child_rel}' found inside skill folder '{slug}'.",
                                )
                            )
                        elif suffix == ".md":
                            repo_findings.append(
                                RepositoryFinding(
                                    code="EXTRA_MARKDOWN_FILE",
                                    severity="warning",
                                    path=child_rel,
                                    message=f"Extra Markdown file '{child_rel}' inside '{slug}'; only SKILL.md is indexed.",
                                )
                            )
                            extra_check = inspect_skill_file(child, child_rel, slug, normalized_author)
                            if not extra_check.builtin_passed:
                                repo_findings.append(
                                    RepositoryFinding(
                                        code="UNSAFE_EXTRA_MARKDOWN",
                                        severity="block",
                                        path=child_rel,
                                        message=f"Extra Markdown file '{child_rel}' failed security validation.",
                                    )
                                )
                        else:
                            repo_findings.append(
                                RepositoryFinding(
                                    code="NON_MARKDOWN_FILE",
                                    severity="block",
                                    path=child_rel,
                                    message=f"Non-Markdown file '{child_rel}' is not permitted inside skill folder '{slug}'.",
                                )
                            )

    elif layout_mode == "recursive-md":
        all_files: list[Path] = []
        stack: list[Path] = [resolved_root]
        while stack:
            current_dir = stack.pop()
            for child in sorted(current_dir.iterdir(), key=lambda p: p.name):
                if _is_excluded(child, excluded_resolved):
                    continue
                if child.name.startswith("."):
                    continue
                rel = child.relative_to(resolved_root).as_posix()
                if os.path.islink(child):
                    repo_findings.append(
                        RepositoryFinding(
                            code="SYMLINK_REJECTED",
                            severity="block",
                            path=rel,
                            message=f"Symlink '{rel}' is prohibited in recursive scan.",
                        )
                    )
                    continue
                if child.is_dir():
                    stack.append(child)
                elif child.is_file():
                    all_files.append(child)

        all_files.sort(key=lambda p: p.relative_to(resolved_root).as_posix())
        for file_path in all_files:
            rel = file_path.relative_to(resolved_root).as_posix()
            if file_path.name == "SKILL.md" and file_path.parent != resolved_root:
                raw_slug = file_path.parent.name
            else:
                raw_slug = file_path.stem
            try:
                slug = normalize_slug_candidate(raw_slug)
            except ValueError:
                slug = "skill-item"
            skills.append(inspect_skill_file(file_path, rel, slug, normalized_author))
    else:
        raise ValueError(f"Unsupported layout_mode '{layout_mode}'. Expected 'community-root' or 'recursive-md'.")

    if not skills:
        repo_findings.append(
            RepositoryFinding(
                code="NO_SKILLS_FOUND",
                severity="block",
                path=None,
                message=f"No skill Markdown files were found under '{skills_root}' (layout={layout_mode}).",
            )
        )

    skills.sort(key=lambda s: (s.path, s.slug))
    return RepositoryScanResult(
        skills_root=str(resolved_root),
        layout_mode=layout_mode,
        default_author=normalized_author,
        skills=skills,
        repo_findings=repo_findings,
        branch_policy=branch_result,
    )
