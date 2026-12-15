# env-ghost

[![CI](https://github.com/Jesxs-Sky/env-ghost/actions/workflows/ci.yml/badge.svg)](https://github.com/Jesxs-Sky/env-ghost/actions/workflows/ci.yml)

Deterministic local environment auditor and **Agent Skill** (`SKILL.md`) that detects phantom environment variables, orphan template entries, missing Compose `env_file` targets, Docker Compose host port collisions, and unignored `.env` files in Git—without ever exposing live credentials.

## Features

- **Phantom Variable & Typed Schema Detection:** Scans JS/TS (including `process.env` destructuring and Zod / `@t3-oss/env` schemas), Python (`os.getenv` and `pydantic-settings`), Dart/Flutter, Go, Rust, PHP, Java/Kotlin, Ruby, `Dockerfile`, and `docker-compose.yml`.
- **Deterministic Template Sync (`--sync-template`):** Automatically groups missing phantom variables by functional domain (`Application`, `Database & Cache`, `Authentication & Security`, `External Services`) with safe synthetic placeholders.
- **Orphan & Local Drift Checks:** Flags unused keys in `.env.example` and alerts when your local `.env` is missing documented keys (reading key names only, never secret values).
- **Docker & Live Port Collision Audit:** Detects duplicate host ports across Compose services, missing `env_file:` paths, and active port collisions on `127.0.0.1` (`--check-live-ports`).
- **Git & Template Leak Protection:** Verifies `.env*` files against `.gitignore` / `git ls-files` and flags high-entropy secrets (including hex strings), API key signatures, or embedded DB passwords in `.env.example`.
- **Zero Dependencies:** Built purely with the Python 3.10+ standard library.

## Installation

### As an Agent Skill (Claude Code, Cursor, Gemini CLI, Codex)

```bash
npx skills add Jesxs-Sky/env-ghost
```

### Standalone CLI Usage

Run an audit on any project root:

```bash
python3 scripts/scan_env.py --root . --check-live-ports --format json
```

Automatically sync missing phantom variables into `.env.example`:

```bash
python3 scripts/scan_env.py --root . --sync-template --format text
```

Use `--strict` in CI/CD pipelines or pre-commit hooks to exit with code `2` whenever configuration drift or security risks are detected:

```bash
python3 scripts/scan_env.py --root . --strict --format text
```

## Quick Demo

Test `env-ghost` immediately against the included sample project:

```bash
python3 scripts/scan_env.py --root examples/broken-project --format text
```

## Optional Project Configuration (`.envghost.json`)

Copy `.envghost.example.json` to `.envghost.json` at your project root to customize template names or ignore specific keys/paths:

```json
{
  "template_file": ".env.example",
  "ignore_vars": ["CUSTOM_RUNTIME_FLAG"],
  "ignore_paths": ["legacy", "fixtures"]
}
```

## Repository Structure

```text
env-ghost/
├── .github/workflows/ci.yml       # Multi-version Python CI workflow
├── SKILL.md                       # Agent Skill instructions, security gates, and workflow
├── scripts/
│   └── scan_env.py                # Zero-dependency deterministic Python scanner
├── references/
│   └── SECRET_PATTERNS.md         # Domain grouping rules and safe dummy placeholders
├── assets/
│   └── ONBOARDING_TEMPLATE.md     # Markdown template for developer onboarding guides
├── evals/
│   └── evals.json                 # Trigger and behavior evaluation cases
├── examples/
│   └── broken-project/            # Sample project with intentional drift for quick testing
├── tests/
│   └── test_scan_env.py           # Unit and zero-leakage security test suite
├── .envghost.example.json         # Optional per-project configuration sample
├── CHANGELOG.md                   # Release history
├── LICENSE
└── README.md
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).