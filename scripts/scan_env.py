#!/usr/bin/env python3
"""Deterministic local environment, Docker port, and Git exposure scanner."""

from __future__ import annotations

import argparse
import json
import math
import re
import socket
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
    "tests",
    "examples",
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
    "NODE_OPTIONS",
    "PYTHONPATH",
}

CODE_ENV_PATTERNS = [
    re.compile(r"\bprocess\.env\.([A-Z][A-Z0-9_]*)\b"),
    re.compile(r"\bprocess\.env\[['\"]([A-Z][A-Z0-9_]*)['\"]\]"),
    re.compile(r"\bimport\.meta\.env\.([A-Z][A-Z0-9_]*)\b"),
    re.compile(r"\bos\.getenv\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\.get\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]\s*\]"),
    re.compile(r"\b(?:os\.)?Getenv\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
    re.compile(r"\b(?:os\.)?LookupEnv\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
    re.compile(r"\b(?:std::)?env::var\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
    re.compile(r"\bPlatform\.environment\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]\s*\]"),
    re.compile(r"\bString\.fromEnvironment\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"),
    re.compile(r"\$_ENV\[['\"]([A-Z][A-Z0-9_]*)['\"]\]"),
    re.compile(r"\bgetenv\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]\s*\)"),
]

JS_DESTRUCTURE_PATTERN = re.compile(
    r"\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:process|import\.meta)\.env\b"
)

ZOD_ENV_MARKER_PATTERN = re.compile(
    r"\bcreateEnv\s*\(|(?:env|config)\w*\s*=\s*z\.object\s*\(",
    re.IGNORECASE,
)

ZOD_FIELD_PATTERN = re.compile(r"^\s*([A-Z][A-Z0-9_]{1,63})\s*:\s*z\.")

PYDANTIC_CLASS_PATTERN = re.compile(r"^class\s+\w+\([^)]*\bBaseSettings\b[^)]*\)\s*:")
PYDANTIC_FIELD_PATTERN = re.compile(r"^\s{2,8}([A-Z][A-Z0-9_]{1,63})\s*:")

DOCKERFILE_DIRECTIVE_PATTERN = re.compile(
    r"^\s*(?:ARG|ENV)\s+([A-Z][A-Z0-9_]*)(?:=|\s|$)"
)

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
    "replace_with",
    "secret_here",
)

SENSITIVE_KEY_HINTS = (
    "SECRET",
    "KEY",
    "TOKEN",
    "PASS",
    "PWD",
    "AUTH",
    "CREDENTIAL",
    "PRIVATE",
    "SALT",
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

HEX_SECRET_PATTERN = re.compile(r"^[0-9a-fA-F]{32,}$")

DOMAIN_ORDER = [
    "Application",
    "Database & Cache",
    "Authentication & Security",
    "External Services",
]


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def load_project_config(root: Path) -> dict[str, Any]:
    """Load optional .envghost.json configuration from project root."""
    config_path = root / ".envghost.json"
    default_config: dict[str, Any] = {
        "template_file": ".env.example",
        "ignore_vars": [],
        "ignore_paths": [],
    }
    if not config_path.is_file():
        return default_config
    try:
        loaded = json.loads(config_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            default_config.update(loaded)
    except (OSError, json.JSONDecodeError):
        pass
    return default_config


def is_ignored_path(path: Path, root: Path, extra_ignored: set[str] | None = None) -> bool:
    """Return True if any path segment relative to root is ignored."""
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        return True
    ignored = IGNORED_DIRS | (extra_ignored or set())
    return any(part in ignored for part in rel_parts)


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


def parse_env_keys_only(env_path: Path) -> set[str]:
    """Extract ONLY key names from a live .env file; never retain values."""
    keys: set[str] = set()
    if not env_path.is_file():
        return keys

    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key = line.split("=", 1)[0].strip()
        if re.match(r"^[A-Z][A-Z0-9_]*$", key):
            keys.add(key)

    return keys


def _extract_js_destructured_keys(text: str) -> set[str]:
    """Extract environment variable names from JS/TS destructuring assignments."""
    keys: set[str] = set()
    for match in JS_DESTRUCTURE_PATTERN.finditer(text):
        body = match.group(1)
        for item in body.split(","):
            token = item.strip()
            if not token:
                continue
            token = token.split(":", 1)[0].split("=", 1)[0].strip()
            if re.match(r"^[A-Z][A-Z0-9_]*$", token):
                keys.add(token)
    return keys


def _extract_zod_schema_keys(raw_text: str, lines: list[str]) -> dict[str, list[int]]:
    """Extract environment keys declared in Zod or @t3-oss/env schemas."""
    found: dict[str, list[int]] = {}
    if not ZOD_ENV_MARKER_PATTERN.search(raw_text):
        return found

    for idx, line in enumerate(lines, start=1):
        match = ZOD_FIELD_PATTERN.match(line)
        if match:
            found.setdefault(match.group(1), []).append(idx)
    return found


def _extract_pydantic_settings_keys(lines: list[str]) -> dict[str, list[int]]:
    """Extract typed environment fields from Pydantic BaseSettings subclasses."""
    found: dict[str, list[int]] = {}
    in_settings_class = False

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if PYDANTIC_CLASS_PATTERN.match(raw_line):
            in_settings_class = True
            continue

        if in_settings_class:
            if not raw_line.startswith((" ", "\t")):
                in_settings_class = False
                continue
            if stripped.startswith(("def ", "async def ", "class ")):
                continue

            match = PYDANTIC_FIELD_PATTERN.match(raw_line)
            if match:
                found.setdefault(match.group(1), []).append(idx)

    return found


def _extract_compose_env_keys(lines: list[str]) -> dict[str, list[int]]:
    """Extract environment keys declared under Docker Compose environment blocks."""
    found: dict[str, list[int]] = {}
    in_env_block = False
    env_indent = 0

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if stripped.startswith("environment:"):
            in_env_block = True
            env_indent = indent
            continue

        if in_env_block:
            if indent <= env_indent and not stripped.startswith("-"):
                in_env_block = False
                continue

            if stripped.startswith("-"):
                item = stripped[1:].strip().strip("\"'")
                key = item.split("=", 1)[0].strip()
                if re.match(r"^[A-Z][A-Z0-9_]*$", key):
                    found.setdefault(key, []).append(idx)
            elif ":" in stripped:
                key = stripped.split(":", 1)[0].strip()
                if re.match(r"^[A-Z][A-Z0-9_]*$", key):
                    found.setdefault(key, []).append(idx)

    return found


def scan_code_references(
    root: Path,
    allowlist: set[str],
    extra_ignored_paths: set[str],
) -> dict[str, list[str]]:
    """Scan source, schema, and container files for environment variable references."""
    refs: dict[str, list[str]] = {}

    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file() or is_ignored_path(file_path, root, extra_ignored_paths):
            continue

        name_lower = file_path.name.lower()
        suffix = file_path.suffix.lower()
        is_dockerfile = name_lower == "dockerfile" or name_lower.startswith("dockerfile.")
        is_compose = "compose" in name_lower and suffix in {".yml", ".yaml"}

        if suffix not in SOURCE_EXTENSIONS and suffix not in CONTAINER_SHELL_EXTENSIONS and not is_dockerfile:
            continue

        rel_str = file_path.relative_to(root).as_posix()
        try:
            raw_text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        lines = raw_text.splitlines()

        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            for key in _extract_js_destructured_keys(raw_text):
                if key not in allowlist:
                    refs.setdefault(key, [])
                    loc = f"{rel_str}:destructure"
                    if loc not in refs[key]:
                        refs[key].append(loc)

            for key, line_nums in _extract_zod_schema_keys(raw_text, lines).items():
                if key not in allowlist:
                    refs.setdefault(key, [])
                    for ln in line_nums:
                        loc = f"{rel_str}:{ln}"
                        if loc not in refs[key]:
                            refs[key].append(loc)

        if suffix == ".py":
            for key, line_nums in _extract_pydantic_settings_keys(lines).items():
                if key not in allowlist:
                    refs.setdefault(key, [])
                    for ln in line_nums:
                        loc = f"{rel_str}:{ln}"
                        if loc not in refs[key]:
                            refs[key].append(loc)

        if is_compose:
            for key, line_nums in _extract_compose_env_keys(lines).items():
                if key not in allowlist:
                    refs.setdefault(key, [])
                    for ln in line_nums:
                        loc = f"{rel_str}:{ln}"
                        if loc not in refs[key]:
                            refs[key].append(loc)

        for line_num, line in enumerate(lines, start=1):
            found_keys: set[str] = set()

            if suffix in SOURCE_EXTENSIONS:
                for pattern in CODE_ENV_PATTERNS:
                    found_keys.update(pattern.findall(line))

            if is_dockerfile:
                found_keys.update(DOCKERFILE_DIRECTIVE_PATTERN.findall(line))
                found_keys.update(INTERPOLATION_PATTERN.findall(line))
            elif is_compose or suffix == ".sh":
                found_keys.update(INTERPOLATION_PATTERN.findall(line))

            for key in found_keys:
                if key in allowlist:
                    continue
                location = f"{rel_str}:{line_num}"
                refs.setdefault(key, [])
                if location not in refs[key]:
                    refs[key].append(location)

    return refs


def scan_compose_files(
    root: Path,
    extra_ignored_paths: set[str],
    check_live_ports: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], list[dict[str, str]]]:
    """Detect duplicate host ports, live port collisions, and missing env_file targets."""
    port_map: dict[str, list[str]] = {}
    missing_env_files: list[dict[str, str]] = []

    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file() or is_ignored_path(file_path, root, extra_ignored_paths):
            continue
        name_lower = file_path.name.lower()
        if not ("compose" in name_lower and file_path.suffix.lower() in {".yml", ".yaml"}):
            continue

        rel_str = file_path.relative_to(root).as_posix()
        compose_dir = file_path.parent
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()

        in_services = False
        services_indent = 0
        service_indent: int | None = None
        current_service = "unknown"
        in_ports = False
        ports_indent = 0
        in_env_file = False
        env_file_indent = 0
        pending_env_path: str | None = None
        pending_env_required = True

        def _flush_pending_env_file() -> None:
            nonlocal pending_env_path, pending_env_required
            if pending_env_path and pending_env_required:
                candidate = (compose_dir / pending_env_path).resolve()
                fallback_root = (root / pending_env_path).resolve()
                if not candidate.is_file() and not fallback_root.is_file():
                    missing_env_files.append(
                        {
                            "service": current_service,
                            "compose_file": rel_str,
                            "env_file": pending_env_path,
                            "reason": "Referenced env_file does not exist on disk",
                        }
                    )
            pending_env_path = None
            pending_env_required = True

        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            indent = len(raw_line) - len(raw_line.lstrip(" "))

            if stripped == "services:" or stripped.startswith("services:"):
                _flush_pending_env_file()
                in_services = True
                services_indent = indent
                service_indent = None
                in_ports = False
                in_env_file = False
                continue

            if in_services and indent <= services_indent:
                _flush_pending_env_file()
                in_services = False
                in_ports = False
                in_env_file = False
                continue

            if not in_services:
                continue

            if (
                service_indent is None
                and indent > services_indent
                and stripped.endswith(":")
                and not stripped.startswith("-")
            ):
                service_indent = indent

            if (
                service_indent is not None
                and indent == service_indent
                and stripped.endswith(":")
                and not stripped.startswith("-")
            ):
                _flush_pending_env_file()
                current_service = stripped[:-1].strip()
                in_ports = False
                in_env_file = False
                continue

            if stripped.startswith("ports:"):
                _flush_pending_env_file()
                in_ports = True
                ports_indent = indent
                in_env_file = False
                continue

            if stripped.startswith("env_file:"):
                _flush_pending_env_file()
                in_ports = False
                rest = stripped[len("env_file:") :].strip().strip("\"'")
                if rest:
                    pending_env_path = rest
                    _flush_pending_env_file()
                    in_env_file = False
                else:
                    in_env_file = True
                    env_file_indent = indent
                continue

            if in_ports:
                if indent <= ports_indent and not stripped.startswith("-"):
                    in_ports = False
                else:
                    host_port = _extract_host_port(stripped)
                    if host_port:
                        label = f"{rel_str} -> {current_service} ({stripped.lstrip('- ').strip()})"
                        port_map.setdefault(host_port, []).append(label)
                    continue

            if in_env_file:
                if indent <= env_file_indent and not stripped.startswith("-"):
                    _flush_pending_env_file()
                    in_env_file = False
                    continue

                if stripped.startswith("-"):
                    _flush_pending_env_file()
                    item = stripped[1:].strip()
                    if item.startswith("path:"):
                        pending_env_path = item[len("path:") :].strip().strip("\"'")
                    else:
                        pending_env_path = item.strip("\"'")
                        _flush_pending_env_file()
                elif stripped.startswith("required:"):
                    val = stripped[len("required:") :].strip().lower()
                    pending_env_required = val not in {"false", "0", "no"}

        _flush_pending_env_file()

    conflicts = [
        {"host_port": host_port, "mappings": mappings}
        for host_port, mappings in sorted(port_map.items())
        if len(mappings) > 1
    ]

    live_in_use: list[dict[str, str]] = []
    if check_live_ports:
        for host_port, mappings in sorted(port_map.items()):
            if host_port.isdigit() and _is_localhost_port_open(int(host_port)):
                live_in_use.append(
                    {
                        "host_port": host_port,
                        "service": mappings[0],
                        "reason": f"Port {host_port} is already bound by an active local process",
                    }
                )

    return conflicts, live_in_use, missing_env_files


def _is_localhost_port_open(port: int) -> bool:
    """Return True if TCP port is actively accepting connections on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.15)
        return sock.connect_ex(("127.0.0.1", port)) == 0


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


def check_git_exposure(root: Path, extra_ignored_paths: set[str]) -> list[dict[str, Any]]:
    """Verify that all live .env* files on disk are ignored by Git and untracked."""
    exposures: list[dict[str, Any]] = []
    allowed_templates = {".env.example", ".env.template", ".env.sample"}

    env_files = [
        p
        for p in sorted(root.rglob(".env*"))
        if p.is_file()
        and not is_ignored_path(p, root, extra_ignored_paths)
        and p.name.lower() not in allowed_templates
        and p.name.lower() not in {".envghost.json", ".envghost.example.json"}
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
    """Flag potential real credentials inside .env.example via signatures and entropy."""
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

        matched_signature = False
        for pattern, reason in SUSPICIOUS_SECRET_PATTERNS:
            if pattern.match(val):
                leaks.append({"name": key, "reason": reason})
                matched_signature = True
                break
        if matched_signature:
            continue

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
            continue

        is_sensitive_key = any(hint in key for hint in SENSITIVE_KEY_HINTS)
        if is_sensitive_key and " " not in val and "/" not in val:
            entropy = shannon_entropy(val)
            if HEX_SECRET_PATTERN.match(val) and entropy >= 3.3:
                leaks.append(
                    {
                        "name": key,
                        "reason": "High-entropy hexadecimal value on sensitive key resembles a real secret",
                    }
                )
            elif len(val) >= 24 and entropy >= 3.8:
                leaks.append(
                    {
                        "name": key,
                        "reason": "High-entropy value on sensitive key resembles a real secret",
                    }
                )

    return leaks


def _classify_domain(key: str) -> str:
    """Classify an environment variable name into a canonical functional domain."""
    if key == "DATABASE_URL" or key.startswith(
        ("DB_", "POSTGRES_", "MYSQL_", "MONGO_", "MONGODB_", "REDIS_", "CACHE_", "ELASTICSEARCH_")
    ) or key.endswith(("_DB_URL", "_DATABASE_URL")):
        return "Database & Cache"

    if key.startswith(
        (
            "JWT_",
            "SECRET_",
            "APP_SECRET",
            "SESSION_",
            "AUTH_",
            "OAUTH_",
            "ENCRYPTION_",
            "COOKIE_",
            "BCRYPT_",
            "SALT_",
        )
    ) or key.endswith(("_SECRET", "_SECRET_KEY", "_PRIVATE_KEY")):
        return "Authentication & Security"

    if key.endswith(("_API_KEY", "_TOKEN", "_WEBHOOK", "_WEBHOOK_SECRET")) or key.startswith(
        (
            "STRIPE_",
            "OPENAI_",
            "ANTHROPIC_",
            "GEMINI_",
            "AWS_",
            "S3_",
            "SMTP_",
            "MAIL_",
            "RESEND_",
            "TWILIO_",
            "FIREBASE_",
            "SUPABASE_",
        )
    ):
        return "External Services"

    return "Application"


def _infer_placeholder(key: str) -> tuple[str, str]:
    """Return (safe_placeholder, inline_comment) inferred from variable naming conventions."""
    if key in {"NODE_ENV", "APP_ENV"}:
        return "development", "development | staging | production"
    if key == "SMTP_PORT":
        return "587", "587 (STARTTLS) or 465 (SSL)"
    if key == "PORT" or key.endswith("_PORT"):
        return "3000", "Local service port"
    if key == "DEBUG" or key.startswith(("ENABLE_", "IS_")):
        return "false", "true | false"
    if "POSTGRES" in key or key == "DATABASE_URL":
        return "postgresql://postgres:changeme@localhost:5432/app_db", "PostgreSQL connection string"
    if "MYSQL" in key:
        return "mysql://root:changeme@localhost:3306/app_db", "MySQL connection string"
    if "MONGO" in key:
        return "mongodb://localhost:27017/app_db", "MongoDB connection string"
    if "REDIS" in key:
        return "redis://localhost:6379", "Redis connection string"
    if key.endswith(("_URL", "_ORIGIN", "_URI")):
        return "http://localhost:3000", "Service endpoint URL"
    if key == "SMTP_HOST":
        return "smtp.example.com", "Outbound SMTP host"
    if key == "SMTP_USER" or key.endswith("_EMAIL"):
        return "noreply@example.com", "Email address"
    if key.endswith(("_PASS", "_PASSWORD")):
        return "changeme_local_password", "Local development password"
    if key.endswith(("_EXPIRES_IN", "_TTL")):
        return "3600", "Expiration window"
    if "SECRET" in key or "PRIVATE_KEY" in key or "ENCRYPTION_KEY" in key:
        return "replace_with_32_char_random_secret", "Generate with: openssl rand -hex 32"
    if key == "AWS_ACCESS_KEY_ID":
        return "your_aws_access_key_id", "IAM access key ID"
    if key == "AWS_SECRET_ACCESS_KEY":
        return "your_aws_secret_access_key", "IAM secret access key"
    if key == "AWS_REGION":
        return "us-east-1", "AWS region identifier"
    if key.endswith(("_API_KEY", "_TOKEN", "_KEY")):
        return "your_api_key_here", "Obtain from provider dashboard"
    return "changeme", "Configure local value"


def build_template_patch(phantom_vars: list[dict[str, Any]]) -> str:
    """Build deterministic grouped .env.example lines for all phantom variables."""
    if not phantom_vars:
        return ""

    grouped: dict[str, list[str]] = {domain: [] for domain in DOMAIN_ORDER}
    for item in phantom_vars:
        key = item["name"]
        domain = _classify_domain(key)
        placeholder, comment = _infer_placeholder(key)
        grouped[domain].append(f"{key}={placeholder} # {comment}")

    sections: list[str] = []
    for domain in DOMAIN_ORDER:
        lines = grouped[domain]
        if lines:
            sections.append(f"# --- {domain} ---\n" + "\n".join(lines))

    return "\n\n".join(sections) + "\n"


def apply_template_sync(template_path: Path, patch: str) -> bool:
    """Create or append grouped phantom variables to .env.example safely."""
    if not patch.strip():
        return False

    if not template_path.is_file():
        template_path.write_text(patch, encoding="utf-8")
        return True

    existing = template_path.read_text(encoding="utf-8", errors="replace")
    separator = "\n\n" if existing and not existing.endswith("\n\n") else ("\n" if existing and not existing.endswith("\n") else "")
    template_path.write_text(f"{existing}{separator}{patch}", encoding="utf-8")
    return True


def run_audit(
    root: Path,
    check_live_ports: bool = False,
    extra_ignore_vars: set[str] | None = None,
) -> dict[str, Any]:
    """Execute full environment audit and return structured report dictionary."""
    config = load_project_config(root)
    template_name = str(config.get("template_file", ".env.example"))
    template_path = root / template_name

    allowlist = SYSTEM_VARS_ALLOWLIST | set(config.get("ignore_vars", [])) | (extra_ignore_vars or set())
    extra_ignored_paths = set(config.get("ignore_paths", []))

    template_entries = parse_env_template(template_path)
    code_refs = scan_code_references(root, allowlist, extra_ignored_paths)

    phantom_vars = [
        {"name": key, "references": locations[:10]}
        for key, locations in sorted(code_refs.items())
        if key not in template_entries
    ]

    orphan_vars = sorted(key for key in template_entries if key not in code_refs)

    local_env_path = root / ".env"
    local_env_exists = local_env_path.is_file()
    missing_in_local_env: list[str] = []
    if local_env_exists:
        local_keys = parse_env_keys_only(local_env_path)
        missing_in_local_env = sorted(
            key for key in template_entries if key not in local_keys and key not in allowlist
        )

    port_conflicts, live_ports_in_use, missing_compose_env_files = scan_compose_files(
        root, extra_ignored_paths, check_live_ports=check_live_ports
    )
    git_exposure = check_git_exposure(root, extra_ignored_paths)
    leaked_defaults = detect_leaked_defaults(template_entries)
    suggested_patch = build_template_patch(phantom_vars)

    total_issues = (
        len(phantom_vars)
        + len(orphan_vars)
        + len(missing_in_local_env)
        + len(port_conflicts)
        + len(live_ports_in_use)
        + len(missing_compose_env_files)
        + len(git_exposure)
        + len(leaked_defaults)
    )

    return {
        "status": "clean" if total_issues == 0 else "issues_found",
        "root": str(root.resolve()),
        "template_file": template_name,
        "template_exists": template_path.is_file(),
        "local_env_exists": local_env_exists,
        "summary": {
            "phantom_count": len(phantom_vars),
            "orphan_count": len(orphan_vars),
            "missing_local_count": len(missing_in_local_env),
            "port_conflict_count": len(port_conflicts),
            "live_port_collision_count": len(live_ports_in_use),
            "missing_env_file_count": len(missing_compose_env_files),
            "git_exposure_count": len(git_exposure),
            "leaked_default_count": len(leaked_defaults),
        },
        "phantom_vars": phantom_vars,
        "orphan_vars": orphan_vars,
        "missing_in_local_env": missing_in_local_env,
        "port_conflicts": port_conflicts,
        "live_ports_in_use": live_ports_in_use,
        "missing_compose_env_files": missing_compose_env_files,
        "git_exposure": git_exposure,
        "leaked_defaults": leaked_defaults,
        "suggested_template_patch": suggested_patch,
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
    parser.add_argument(
        "--check-live-ports",
        action="store_true",
        help="Check whether Compose host ports are currently bound on 127.0.0.1",
    )
    parser.add_argument(
        "--ignore-vars",
        default="",
        help="Comma-separated variable names to ignore during audit",
    )
    parser.add_argument(
        "--sync-template",
        action="store_true",
        help="Automatically append grouped phantom variables with safe placeholders to .env.example",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 when any configuration drift or security issue is found",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(json.dumps({"error": f"Directory not found: {root}"}), file=sys.stderr)
        return 1

    extra_ignore = {v.strip() for v in args.ignore_vars.split(",") if v.strip()}
    report = run_audit(
        root,
        check_live_ports=args.check_live_ports,
        extra_ignore_vars=extra_ignore,
    )

    if args.sync_template and report["suggested_template_patch"]:
        template_path = root / report["template_file"]
        apply_template_sync(template_path, report["suggested_template_patch"])
        report = run_audit(
            root,
            check_live_ports=args.check_live_ports,
            extra_ignore_vars=extra_ignore,
        )

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        print(f"Env Ghost Audit ({report['root']}) -> {report['status'].upper()}")
        print(
            f"Phantom: {s['phantom_count']} | Orphan: {s['orphan_count']} | "
            f"Missing Local: {s['missing_local_count']} | Compose Ports: {s['port_conflict_count']} | "
            f"Live Ports: {s['live_port_collision_count']} | Missing env_file: {s['missing_env_file_count']} | "
            f"Git Exposure: {s['git_exposure_count']} | Leaked Defaults: {s['leaked_default_count']}"
        )

    if args.strict and report["status"] != "clean":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())