---
name: env-ghost
description: Audits local repositories to detect phantom environment variables (referenced in source code or containers but missing from .env.example), orphan variables, Docker Compose host port collisions, and unignored .env files in Git. Use when the user asks to sync environment variables, audit .env files, prepare a repository for team onboarding, debug missing configuration errors, or resolve container port conflicts. Do NOT use for cloud secret vault provisioning, CI/CD deployment pipelines, or generating production cryptographic keys.
license: MIT
compatibility: Requires Python 3.10+ (standard library only; no external packages). Optional git CLI for .gitignore verification.
allowed-tools: Read Write Edit Grep Glob Bash(python3 *)
metadata:
  author: Jesxs-Sky
  version: "1.0.0"
  category: devtools-security
---

# Env Ghost — Local Environment & Port Auditor

Audit, synchronize, and harden local environment configurations across source code, `.env.example` templates, container definitions (`Dockerfile`, `docker-compose.yml`), and `.gitignore` without ever exposing real credentials.

## Scope & Boundaries

* **In Scope:** Static code scanning for environment lookups, `.env.example` synchronization with safe placeholders, `.gitignore` hardening, Docker Compose host port conflict detection, and developer `ONBOARDING.md` generation.
* **Out of Scope:** Reading live secret values, rotating keys in external providers (AWS, Vercel, GitHub), or modifying live runtime environments.

## Non-Negotiable Security Rules

1. **Strict Secret Isolation:** NEVER call `Read`, `Grep`, or shell commands (`cat`, `head`, `tail`, `grep`, `echo`) on live secret files: `.env`, `.env.local`, `.env.*.local`, `.env.production`, `*.pem`, `*.key`, or `credentials.json`. All inspection of active environment files MUST go exclusively through `scripts/scan_env.py`, which parses key names and structural metadata without outputting secret values.
2. **Output Sanitization:** If a real token or password is ever encountered in source comments or `.env.example`, NEVER echo the raw secret back in chat responses or logs. Mask it immediately (e.g., `sk-***REDACTED***`).
3. **Synthetic Placeholders Only:** Every value added to `.env.example` or `ONBOARDING.md` MUST use safe, non-functional dummy values following `references/SECRET_PATTERNS.md`.
4. **Human-in-the-Loop Gate:** Apply safe additive fixes automatically, but ALWAYS pause and request explicit user confirmation before executing destructive or runtime-altering edits.

| Action Type | Allowed Behavior | Examples |
| :--- | :--- | :--- |
| **Safe Additive Fixes** | Apply automatically | Appending missing keys to `.env.example`, creating `.env.example`, adding `.env` rules to `.gitignore` |
| **Confirmation Required** | Propose diff and wait for approval | Changing host ports in `docker-compose.yml`, deleting `orphan_vars` from `.env.example`, overwriting an existing `ONBOARDING.md` |

## Execution Workflow

### Phase 1: Discovery & Deterministic Scan

1. Identify the target project root (default: `.`). If the user points to a specific service inside a monorepo, target that sub-directory.
2. Locate `scripts/scan_env.py` relative to this `SKILL.md` directory and run:

```bash
python3 <path-to-skill>/scripts/scan_env.py --root <target-root> --format json
```

3. If the scanner exits with code `1` or reports an invalid directory, report the exact error to the user and halt execution.

### Phase 2: Triage & Severity Classification

Parse the JSON output and classify every finding by severity before making edits:

1. **CRITICAL — Git Exposure (`git_exposure`):** Live `.env*` files on disk that are not excluded by `.gitignore`.
2. **HIGH — Leaked Template Defaults (`leaked_defaults`):** Values inside `.env.example` matching real API key signatures, JWTs, or database URIs containing non-placeholder passwords.
3. **MEDIUM — Port Collisions (`port_conflicts`) & Phantom Variables (`phantom_vars`):**
   * Duplicate host ports mapped across `docker-compose.yml` services.
   * Environment keys referenced in source code (`process.env.*`, `os.getenv`, `import.meta.env`, `Platform.environment`) or container files (`${VAR}`) that are missing from `.env.example`.
4. **LOW — Orphan Variables (`orphan_vars`):** Keys present in `.env.example` with zero references across the codebase or container files.

### Phase 3: Context-Aware Remediation

Read `references/SECRET_PATTERNS.md` to map each variable name to its inferred data type and safe placeholder, then execute fixes in order:

1. **Harden `.gitignore` (if `git_exposure` > 0):**
   * Check `.gitignore` first to avoid duplicate lines.
   * Append `.env`, `.env.*`, and `!.env.example` under a `# Environment variables` header.
   * If `git status` indicates an `.env` file is already tracked by Git, warn the user to run `git rm --cached <file>` and rotate the exposed credentials.
2. **Redact Unsafe Template Defaults (if `leaked_defaults` > 0):**
   * Replace any flagged real-looking value in `.env.example` with its corresponding safe placeholder from `references/SECRET_PATTERNS.md`.
3. **Synchronize `.env.example` (if `phantom_vars` > 0 or `!template_exists`):**
   * Preserve all existing keys, ordering, and comments in `.env.example`.
   * Group newly added variables under clear domain headers (`# --- Application ---`, `# --- Database & Cache ---`, `# --- Authentication & Security ---`, `# --- External Services ---`) with a concise inline comment describing expected format.
4. **Propose Port & Orphan Resolutions (Confirmation Gate):**
   * For `port_conflicts`, suggest the next available sequential host port (e.g., `3000` -> `3001`, `5432` -> `5433`) and ask before editing `docker-compose.yml`.
   * For `orphan_vars`, list the unused keys and ask whether to remove them or keep them as reserved variables.
5. **Generate Onboarding Guide (Optional):**
   * Only when the user asks to prepare the project for collaborators or onboarding, read `assets/ONBOARDING_TEMPLATE.md` and write `ONBOARDING.md` with the complete variable reference table.

### Phase 4: Verification & Final Report

Re-run the scanner to confirm all automated fixes resolved the detected drift:

```bash
python3 <path-to-skill>/scripts/scan_env.py --root <target-root> --format json
```

Present the final outcome using this exact structure (respond in the same language the user used in their prompt):

```markdown
### Env Ghost Audit Summary
- **Target:** `<target-root>`
- **Final Status:** `CLEAN` | `ACTION REQUIRED`

#### Applied Fixes
- [List synced variables, hardened `.gitignore` rules, or redacted defaults]

#### Pending Confirmation / Manual Action
- [List port conflicts, orphan variables awaiting approval, or Git cache warnings — omit section if none]
```

## Edge Cases

* **No `.env.example` exists:** Create `.env.example` from scratch using all detected `phantom_vars` organized by functional domain.
* **Monorepo structure:** If multiple `.env.example` files exist across sub-packages (`apps/*`, `services/*`), run the scanner per package rather than merging unrelated variables into the root template.
* **Default values in Compose (`${VAR:-default}`):** Treat `VAR` as a valid environment dependency and include it in `.env.example` with the fallback value noted in the comment.