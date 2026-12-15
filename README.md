# env-ghost

Deterministic local environment auditor and **Agent Skill** (`SKILL.md`) that detects phantom environment variables, orphan template entries, Docker Compose host port collisions, and unignored `.env` files in Git—without ever exposing live credentials.

## Features

- **Phantom Variable Detection:** Scans JS/TS (including `process.env` destructuring), Python, Dart/Flutter, Go, Rust, PHP, Java/Kotlin, Ruby, `Dockerfile`, and `docker-compose.yml` for keys missing from `.env.example`.
- **Orphan & Local Drift Checks:** Flags unused keys in `.env.example` and alerts when your local `.env` is missing documented keys (reading key names only, never secret values).
- **Docker & Live Port Collision Audit:** Detects duplicate host ports across Compose services (2-space or 4-space indentation) and optionally checks whether ports are already bound on `127.0.0.1` (`--check-live-ports`).
- **Git & Template Leak Protection:** Verifies `.env*` files against `.gitignore` / `git ls-files` and flags high-entropy secrets (including hex strings), API key signatures, or embedded DB passwords accidentally left in `.env.example`.
- **Zero Dependencies:** Built purely with the Python 3.10+ standard library.

## Installation

### As an Agent Skill (Claude Code, Cursor, Gemini CLI, Codex)

```bash
npx skills add Jesxs-Sky/env-ghost
```

### Standalone CLI Usage

Clone the repository or copy `scripts/scan_env.py` into your project:

```bash
python3 scripts/scan_env.py --root . --check-live-ports --format json
```

Use `--strict` in CI/CD pipelines or pre-commit hooks to exit with code `2` whenever configuration drift or security risks are detected:

```bash
python3 scripts/scan_env.py --root . --strict --format text
```

## Example Prompts (When Installed as a Skill)

- *"Audit this repository's environment variables and sync missing keys into `.env.example`."*
- *"Check why Docker Compose is failing with port conflicts and verify `.env` files are ignored by Git."*
- *"Prepare this repo for team onboarding and generate `ONBOARDING.md`."*

## Optional Project Configuration (`.envghost.json`)

Place an optional `.envghost.json` file at your project root to customize template names or ignore specific keys/paths:

```json
{
  "template_file": ".env.example",
  "ignore_vars": ["CUSTOM_RUNTIME_FLAG"],
  "ignore_paths": ["legacy"]
}
```

## Repository Structure

```text
env-ghost/
├── SKILL.md                       # Agent Skill instructions, security gates, and workflow
├── scripts/
│   └── scan_env.py                # Zero-dependency deterministic Python scanner
├── references/
│   └── SECRET_PATTERNS.md         # Domain grouping rules and safe dummy placeholders
├── assets/
│   └── ONBOARDING_TEMPLATE.md     # Markdown template for developer onboarding guides
├── evals/
│   └── evals.json                 # Trigger and behavior evaluation cases
├── tests/
│   └── test_scan_env.py           # Unit and zero-leakage security test suite
├── LICENSE
└── README.md
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).