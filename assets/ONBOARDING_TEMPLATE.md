# Local Development Onboarding — {{PROJECT_NAME}}

Welcome to **{{PROJECT_NAME}}**. Follow this guide to configure your local environment variables, verify service ports, and start the project safely.

## 1. Prerequisites

* Git
* Runtime & package manager required by this repository (see `README.md`)
* Docker & Docker Compose (if running containerized services)

## 2. Environment Setup

1. Copy the environment template to create your local `.env` file:

```bash
cp .env.example .env
```

2. Open `.env` and replace placeholder values (`your_*`, `changeme*`) with your local credentials.
3. **Never commit `.env` or `.env.local` files.** Only `.env.example` is tracked in Git.

## 3. Environment Variables Reference

| Variable | Domain | Required | Example / Default | Description |
| :--- | :--- | :--- | :--- | :--- |
{{ENV_TABLE_ROWS}}

## 4. Local Service Ports

{{DOCKER_SERVICES_SECTION}}

## 5. Verification Checklist

Before opening a pull request that introduces new configuration keys:

1. Add the new variable with a safe dummy value to `.env.example`.
2. Ensure no real tokens or passwords are present in `.env.example`.
3. Verify that `git status` does not list any untracked `.env` files.