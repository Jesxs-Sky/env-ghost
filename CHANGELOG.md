# Changelog

All notable changes to `env-ghost` are documented in this file.

## [1.2.0] - 2026-12-14

### Added
- Static extraction for typed environment schemas: Zod / `@t3-oss/env` (`createEnv`, `z.object`) and Python `pydantic-settings` (`BaseSettings`).
- Docker Compose `env_file:` verification to detect missing environment files on disk (ignoring entries marked `required: false`).
- Deterministic `--sync-template` CLI flag and `suggested_template_patch` JSON output to group phantom variables with safe placeholders.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) testing Python 3.10, 3.11, and 3.12.
- Interactive demo sandbox under `examples/broken-project/`.

## [1.1.0] - 2026-12-14

### Added
- JavaScript/TypeScript `process.env` destructuring support.
- Shannon entropy leak detection (including hexadecimal secrets) in `.env.example`.
- Live `127.0.0.1` port collision check (`--check-live-ports`) and local `.env` key-only drift comparison (`missing_in_local_env`).
- `--strict` exit code mode for CI/CD pipelines and `unittest` test suite.

## [1.0.0] - 2026-12-14

### Added
- Initial release of `env-ghost` Agent Skill (`SKILL.md`), zero-dependency Python scanner, safe placeholder reference (`references/SECRET_PATTERNS.md`), and onboarding template (`assets/ONBOARDING_TEMPLATE.md`).