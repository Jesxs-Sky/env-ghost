#!/usr/bin/env python3
"""Deterministic local environment, Docker port, and Git exposure scanner."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".dart_tool",
    "target",
    ".idea",
    ".vscode",
    "coverage",
}

SOURCE_EXTENSIONS = {
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".py",
    ".dart",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".php",
    ".rb",
}

CONTAINER_SHELL_EXTENSIONS = {".sh", ".yml", ".yaml"}

SYSTEM_VARS_ALLOWLIST = {
    "PATH",
    "HOME",
    "PWD",
    "USER",
    "SHELL",
    "TERM",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "CI",
    "HOSTNAME",
}

CODE_ENV_PATTERNS = [
    re.compile(r"\bprocess\.env\.([A-Z][A-Z0-9_]*)\b"),
    re.compile(r"\bprocess\.env\[['\"]([A-Z][A-Z0-9_]*)['\"]\]"),
    re.compile(r"\bimport\.meta\.env\.([A-Z][A-Z0-9_]*)\b"),
    re.compile(r"\bos\.getenv\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\.get\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]\s*\]"),
    re.compile(r"\bPlatform\.environment\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]\s*\]"),
    re.compile(r"\bString\.fromEnvironment\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
]

INTERPOLATION_PATTERN = re.compile(r"\$\{([A-Z][A-Z0-9_]*)(?:[:?\-+][^}]*)?\}")

SAFE_PLACEHOLDER_HINTS = (
    "your_",
    "example",
    "changeme",
    "placeholder",
    "dummy",
    "sample",
    "localhost",
    "127.0.0.1",
    "xxx",
    "***",
    "todo",
    "replace_me",
    "secret_here",
)

SUSPICIOUS_SECRET_PATTERNS = [
    (re.compile(r"^sk-[A-Za-z0-9]{20,}"), "Matches OpenAI-style API key"),
    (re.compile(r"^sk_live_[A-Za-z0-9]{16,}"), "Matches Stripe live secret key"),
    (re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}"), "Matches GitHub personal/OAuth token"),
    (re.compile(r"^AKIA[0-9A-Z]{16}$"), "Matches AWS access key ID"),
    (re.compile(r"^xox[baprs]-[A-Za-z0-9-]{16,}"), "Matches Slack API token"),
    (
        re.compile(r"^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "Matches real JWT token",
    ),
]

URI_CREDENTIALS_PATTERN = re.compile(
    r"^(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s]+:([^@\s]+)@",
    re.IGNORECASE,
)


def is_ignored_path(path: Path, root: Path) -> bool:
    """Return True if any path segment relative to root belongs to IGNORED_DIRS."""
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        return True
    return any(part in IGNORED_DIRS for part in rel_parts)


def parse_env_template(template_path: Path) -> dict[str, str]:
    """Parse key-value pairs from .env.example without executing anything."""
    entries: dict[str, str] = {}
    if not template_path.is_file():
        return entries

    content = template_path.read_text(encoding="utf-8", errors="replace")
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue

        key, raw_val = line.split("=", 1)
        key = key.strip()
        if not re.match(r"^[A-Z][A-Z0-9_]*$", key):
            continue

        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        elif " #" in val:
            val = val.split(" #", 1)[0].strip()

        entries[key] = val

    return entries


def scan_code_references(root: Path) -> dict[str, list[str]]:
    """Scan source and container files for environment variable references."""
    refs: dict[str, list[str]] = {}

    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file() or is_ignored_path(file_path, root):
            continue

        name_lower = file_path.name.lower()
        suffix = file_path.suffix.lower()
        is_dockerfile = name_lower == "dockerfile" or name_lower.startswith("dockerfile.")
        is_compose = "compose" in name_lower and suffix in {".yml", ".yaml"}

        if suffix not in SOURCE_EXTENSIONS and suffix not in CONTAINER_SHELL_EXTENSIONS and not is_dockerfile:
            continue

        rel_str = file_path.relative_to(root).as_posix()
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        for line_num, line in enumerate(lines, start=1):
            found_keys: set[str] = set()

            if suffix in SOURCE_EXTENSIONS:
                for pattern in CODE_ENV_PATTERNS:
                    found_keys.update(pattern.findall(line))

            if is_dockerfile or is_compose or suffix == ".sh":
                found_keys.update(INTERPOLATION_PATTERN.findall(line))

            for key in found_keys:
                if key in SYSTEM_VARS_ALLOWLIST:
                    continue
                location = f"{rel_str}:{line_num}"
                refs.setdefault(key, [])
                if location not in refs[key]:
                    refs[key].append(location)

    return refs


def scan_compose_ports(root: Path) -> list[dict[str, Any]]:
    """Detect duplicate host ports mapped across Docker Compose files."""
    port_map: dict[str, list[str]] = {}

    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file() or is_ignored_path(file_path, root):
            continue
        name_lower = file_path.name.lower()
        if not ("compose" in name_lower and file_path.suffix.lower() in {".yml", ".yaml"}):
            continue

        rel_str = file_path.relative_to(root).as_posix()
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()

        in_services = False
        current_service = "unknown"
        in_ports = False
        ports_indent = 0

        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            indent = len(raw_line) - len(raw_line.lstrip(" "))

            if indent == 0:
                in_services = stripped.startswith("services:")
                in_ports = False
                continue

            if not in_services:
                continue

            if indent == 2 and stripped.endswith(":") and not stripped.startswith("-"):
                current_service = stripped[:-1].strip()
                in_ports = False
                continue

            if stripped.startswith("ports:"):
                in_ports = True
                ports_indent = indent
                continue

            if in_ports:
                if indent <= ports_indent and not stripped.startswith("-"):
                    in_ports = False
                    continue

                host_port = _extract_host_port(stripped)
                if host_port:
                    label = f"{rel_str} -> {current_service} ({stripped.lstrip('- ').strip()})"
                    port_map.setdefault(host_port, []).append(label)

    conflicts = []
    for host_port, mappings in sorted(port_map.items()):
        if len(mappings) > 1:
            conflicts.append({"host_port": host_port, "mappings": mappings})
    return conflicts


def _extract_host_port(port_line: str) -> str | None:
    """Extract normalized host port from short or long Docker Compose port syntax."""
    clean = port_line.lstrip("- ").strip().strip("\"'")

    if clean.startswith("published:"):
        val = clean.split(":", 1)[1].strip().strip("\"'")
        return val if val else None

    if ":" not in clean:
        return None

    default_match = re.match(r"^\$\{[A-Z0-9_]+:-(\d+)\}:", clean)
    if default_match:
        return default_match.group(1)

    parts = clean.split(":")
    if len(parts) == 2:
        host_part = parts[0]
    elif len(parts) == 3:
        host_part = parts[1]
    else:
        return None

    host_part = host_part.split("/")[0].strip()
    return host_part if host_part else None


def check_git_exposure(root: Path) -> list[dict[str, Any]]:
    """Verify that all live .env* files on disk are ignored by Git and untracked."""
    exposures: list[dict[str, Any]] = []
    allowed_templates = {".env.example", ".env.template", ".env.sample"}

    env_files = [
        p
        for p in sorted(root.rglob(".env*"))
        if p.is_file()
        and not is_ignored_path(p, root)
        and p.name.lower() not in allowed_templates
    ]

    if not env_files:
        return exposures

    has_git = (root / ".git").exists()
    gitignore_path = root / ".gitignore"
    gitignore_lines: list[str] = []
    if gitignore_path.is_file():
        gitignore_lines = [
            line.strip()
            for line in gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    for env_file in env_files:
        rel_str = env_file.relative_to(root).as_posix()
        ignored = False
        tracked = False

        if has_git:
            try:
                ignore_res = subprocess.run(
                    ["git", "check-ignore", "-q", rel_str],
                    cwd=root,
                    capture_output=True,
                    check=False,
                )
                ignored = ignore_res.returncode == 0

                track_res = subprocess.run(
                    ["git", "ls-files", "--error-unmatch", rel_str],
                    cwd=root,
                    capture_output=True,
                    check=False,
                )
                tracked = track_res.returncode == 0
            except (FileNotFoundError, subprocess.SubprocessError):
                pass

        if not ignored and gitignore_lines:
            ignored = _matches_gitignore_fallback(env_file.name, gitignore_lines)

        if not ignored or tracked:
            if tracked:
                reason = "File is actively tracked by Git index (run git rm --cached and rotate secrets)"
            elif not gitignore_path.is_file():
                reason = "No .gitignore file found at repository root"
            else:
                reason = "File is not excluded by .gitignore rules"

            exposures.append(
                {
                    "file": rel_str,
                    "tracked_in_git": tracked,
                    "reason": reason,
                }
            )

    return exposures


def _matches_gitignore_fallback(filename: str, rules: list[str]) -> bool:
    """Fallback matcher when git binary or .git folder is unavailable."""
    ignored = False
    for rule in rules:
        if rule == f"!{filename}":
            return False
        if rule in {".env", "*.env"} and filename == ".env":
            ignored = True
        elif rule == ".env.*" and filename.startswith(".env."):
            ignored = True
        elif rule == filename:
            ignored = True
    return ignored


def detect_leaked_defaults(template_entries: dict[str, str]) -> list[dict[str, str]]:
    """Flag potential real credentials inside .env.example."""
    leaks: list[dict[str, str]] = []
    safe_db_passwords = {"password", "pass", "secret", "root", "admin"}

    for key, val in sorted(template_entries.items()):
        if not val:
            continue

        val_lower = val.lower()
        if any(hint in val_lower for hint in SAFE_PLACEHOLDER_HINTS):
            continue
        if val.startswith("<") and val.endswith(">"):
            continue

        for pattern, reason in SUSPICIOUS_SECRET_PATTERNS:
            if pattern.match(val):
                leaks.append({"name": key, "reason": reason})
                break
        else:
            uri_match = URI_CREDENTIALS_PATTERN.match(val)
            if uri_match:
                password = uri_match.group(1).lower()
                if (
                    not any(hint in password for hint in SAFE_PLACEHOLDER_HINTS)
                    and password not in safe_db_passwords
                ):
                    leaks.append(
                        {
                            "name": key,
                            "reason": "Database/broker URI contains non-placeholder password",
                        }
                    )

    return leaks


def run_audit(root: Path) -> dict[str, Any]:
    """Execute full environment audit and return structured report dictionary."""
    template_path = root / ".env.example"
    template_entries = parse_env_template(template_path)
    code_refs = scan_code_references(root)

    phantom_vars = [
        {"name": key, "references": locations[:10]}
        for key, locations in sorted(code_refs.items())
        if key not in template_entries
    ]

    orphan_vars = sorted(key for key in template_entries if key not in code_refs)

    port_conflicts = scan_compose_ports(root)
    git_exposure = check_git_exposure(root)
    leaked_defaults = detect_leaked_defaults(template_entries)

    total_issues = (
        len(phantom_vars)
        + len(orphan_vars)
        + len(port_conflicts)
        + len(git_exposure)
        + len(leaked_defaults)
    )

    return {
        "status": "clean" if total_issues == 0 else "issues_found",
        "root": str(root.resolve()),
        "template_file": ".env.example",
        "template_exists": template_path.is_file(),
        "summary": {
            "phantom_count": len(phantom_vars),
            "orphan_count": len(orphan_vars),
            "port_conflict_count": len(port_conflicts),
            "git_exposure_count": len(git_exposure),
            "leaked_default_count": len(leaked_defaults),
        },
        "phantom_vars": phantom_vars,
        "orphan_vars": orphan_vars,
        "port_conflicts": port_conflicts,
        "git_exposure": git_exposure,
        "leaked_defaults": leaked_defaults,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit local environment variables, Docker ports, and .gitignore exposure."
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Target project root directory (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=["json", "text"],
        default="json",
        help="Output format (default: json)",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(json.dumps({"error": f"Directory not found: {root}"}), file=sys.stderr)
        return 1

    report = run_audit(root)

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(f"Env Ghost Audit ({report['root']}) -> {report['status'].upper()}")
        print(
            f"Phantom: {s['phantom_count']} | Orphan: {s['orphan_count']} | "
            f"Ports: {s['port_conflict_count']} | Git Exposure: {s['git_exposure_count']} | "
            f"Leaked Defaults: {s['leaked_default_count']}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())