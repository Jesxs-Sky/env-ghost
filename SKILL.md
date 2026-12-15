---
name: env-ghost
description: Audits local repositories to detect phantom environment variables (referenced in source code, Zod/Pydantic schemas, or containers but missing from .env.example), orphan variables, missing keys in local .env files, missing Compose env_file paths, Docker Compose host port collisions, and unignored .env files in Git. Use when the user asks to sync environment variables, audit .env files, prepare a repository for team onboarding, debug missing configuration errors, or resolve container port conflicts. Do NOT use for cloud secret vault provisioning, CI/CD deployment pipelines, or generating production cryptographic keys.
license: MIT
compatibility: Requires Python 3.10+ (standard library only; no external packages). Optional git CLI for .gitignore verification.
allowed-tools: Read Write Edit Grep Glob Bash(python3 *)
metadata:
  author: Jesxs-Sky
  version: "1.2.0"
  category: devtools-security
---

# Env Ghost - Local Environment & Port Auditor

Audit, synchronize, and harden local environment configurations across source code, typed schemas, `.env.example` templates, container definitions (`Dockerfile`, `docker-compose.yml`), and `.gitignore` without ever exposing real credentials.

## Scope & Boundaries

* **In Scope:** Static code and schema scanning (JS/TS destructuring, Zod/`@t3-oss/env`, Python/`pydantic-settings`, Dart, Go, Rust, PHP, Dockerfiles, and Compose), deterministic `.env.example` synchronization with safe placeholders, `.gitignore` hardening, Docker Compose and localhost port conflict detection, and developer `ONBOARDING.md` generation.
* **Out of Scope:** Reading or editing live `.env` secret files, rotating keys in external providers (AWS, Vercel, GitHub), or modifying running containers/processes.

## Non-Negotiable Security Rules

1. **Strict Secret Isolation:** NEVER call `Read`, `Write`, `Edit`, `Grep`, or shell commands (`cat`, `head`, `tail`, `grep`, `echo`) on live secret files: `.env`, `.env.local`, `.env.*.local`, `.env.production`, `*.pem`, `*.key`, or `credentials.json`. All inspection of active environment files MUST go exclusively through `scripts/scan_env.py`, which parses key names and structural metadata without outputting secret values.
2. **Output Sanitization:** If a real token or password is ever encountered in source comments or `.env.example`, NEVER echo the raw secret back in chat responses or logs. Mask it immediately (e.g., `sk-***REDACTED***`).
3. **Synthetic Placeholders Only:** Every value added to `.env.example` or `ONBOARDING.md` MUST use safe, non-functional dummy values following `references/SECRET_PATTERNS.md`.
4. **Human-in-the-Loop Gate:** Apply safe additive fixes automatically, but ALWAYS pause and request explicit user confirmation before executing destructive or runtime-altering edits.

| Action Type | Allowed Behavior | Examples |
| :--- | :--- | :--- |
| **Safe Additive Fixes** | Apply automatically | Appending missing keys to `.env.example` (`--sync-template`), creating `.env.example`, adding `.env` rules to `.gitignore` |
| **Confirmation Required** | Propose diff and wait for approval | Changing host ports in `docker-compose.yml`, deleting `orphan_vars` from `.env.example`, overwriting an existing `ONBOARDING.md` |
| **Strictly Manual (User Only)** | Report key names only; never edit | Adding keys to local `.env`, creating missing local `.env.*` files referenced by Compose `env_file:`, running `git rm --cached`, stopping live processes |

## Execution Workflow

### Phase 1: Discovery & Deterministic Scan

1. Identify the target project root (default: `.`). If the user points to a specific service inside a monorepo, target that sub-directory.
2. Resolve the absolute path to `scripts/scan_env.py` inside the directory where this `SKILL.md` resides, and run it against the target project root (include `--check-live-ports` when debugging startup or port errors):

```bash
python3 "<SKILL_DIR>/scripts/scan_env.py" --root "<TARGET_ROOT>" --check-live-ports --format json
```

3. If the scanner exits with code `1` or reports an invalid directory, report the exact error to the user and halt execution.

### Phase 2: Triage & Severity Classification

Parse the JSON output and classify every finding by severity before making edits:

1. **CRITICAL - Git Exposure (`git_exposure`):** Live `.env*` files on disk that are not excluded by `.gitignore` or are actively tracked in the Git index (`tracked_in_git: true`).
2. **HIGH - Leaked Template Defaults (`leaked_defaults`):** Values inside `.env.example` matching real API key signatures, high-entropy secrets, or database URIs containing non-placeholder passwords.
3. **MEDIUM - Container & Schema Drift (`port_conflicts`, `live_ports_in_use`, `missing_compose_env_files`, `phantom_vars`):**
   * `port_conflicts`: Duplicate host ports mapped across `docker-compose.yml` services.
   * `live_ports_in_use`: Compose host ports currently bound by an active process on `127.0.0.1`.
   * `missing_compose_env_files`: Required `env_file` entries in `docker-compose.yml` missing on disk.
   * `phantom_vars`: Environment keys referenced in source code, Zod/Pydantic schemas, or container files that are missing from `.env.example`.
4. **LOW - Local Drift (`missing_in_local_env`) & Orphan Variables (`orphan_vars`):**
   * `missing_in_local_env`: Keys documented in `.env.example` that are missing from the developer's local `.env` file.
   * `orphan_vars`: Keys present in `.env.example` with zero references across the codebase or container files.

### Phase 3: Context-Aware Remediation

Read `references/SECRET_PATTERNS.md` if custom formatting is needed, then execute fixes in strict order:

1. **Harden `.gitignore` (if `git_exposure` count is greater than 0):**
   * Check `.gitignore` first to avoid duplicate lines.
   * Append `.env`, `.env.*`, and `!.env.example` under a `# Environment variables` header.
   * If `tracked_in_git` is `true`, instruct the user to run `git rm --cached <file>` and rotate the exposed credentials immediately.
2. **Redact Unsafe Template Defaults (if `leaked_defaults` count is greater than 0):**
   * Replace any flagged real-looking value in `.env.example` with its corresponding safe placeholder from `references/SECRET_PATTERNS.md`.
3. **Synchronize `.env.example` (if `phantom_vars` count is greater than 0 or `template_exists` is `false`):**
   * Run the scanner's deterministic template sync to append all grouped phantom variables with safe synthetic placeholders:

```bash
python3 "<SKILL_DIR>/scripts/scan_env.py" --root "<TARGET_ROOT>" --sync-template --format json
```

4. **Handle Port Collisions, Missing Compose `env_file`, Local Drift & Orphans:**
   * **`port_conflicts` (Confirmation Gate):** Suggest the next available sequential host port (e.g., `3000` -> `3001`, `5432` -> `5433`) and ask for approval before editing `docker-compose.yml`.
   * **`live_ports_in_use` (Advisory Only):** Inform the user which local port is already occupied so they can stop the conflicting process or request a Compose port remap. Do NOT edit `docker-compose.yml` automatically.
   * **`missing_compose_env_files` & `missing_in_local_env` (Manual Action):** List the missing `.env` files or key names so the user can copy them from `.env.example` and populate real local values safely.
   * **`orphan_vars` (Confirmation Gate):** List the unused keys and ask whether to delete them or keep them as reserved variables.
5. **Generate Onboarding Guide (Optional):**
   * Only when the user asks to prepare the project for collaborators or onboarding, read `assets/ONBOARDING_TEMPLATE.md` and write `ONBOARDING.md` with the complete variable reference table.

### Phase 4: Verification & Final Report

Re-run the scanner to confirm all automated fixes resolved the detected drift:

```bash
python3 "<SKILL_DIR>/scripts/scan_env.py" --root "<TARGET_ROOT>" --format json
```

Present the final outcome using this exact structure (write all prose and explanations in the same language the user used in their prompt):

```markdown
### Env Ghost Audit Summary
- **Target:** `<target-root>`
- **Final Status:** `CLEAN` | `ACTION REQUIRED`

#### Applied Fixes
- [List synced variables, hardened `.gitignore` rules, or redacted defaults]

#### Pending Confirmation / Manual Action
- [List Compose port conflicts, live occupied ports, missing env_file paths, missing local `.env` keys, orphan variables awaiting approval, or Git cache warnings - omit section if none]
```

## Edge Cases

* **No `.env.example` exists:** `--sync-template` creates `.env.example` from scratch using all detected `phantom_vars` organized by functional domain.
* **Custom project configuration (`.envghost.json`):** Respect optional `.envghost.json` overrides (`template_file`, `ignore_vars`, `ignore_paths`) if present in the target repository.
* **Monorepo structure:** If multiple `.env.example` files exist across sub-packages (`apps/*`, `services/*`), run the scanner per package rather than merging unrelated variables into the root template.