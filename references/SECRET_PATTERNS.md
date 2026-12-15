# Environment Variable Classification & Safe Placeholders

Use this reference when inferring variable domains, formatting comments, and selecting non-sensitive placeholders for `.env.example` or `ONBOARDING.md`.

## 1. Domain Grouping Rules

Group newly discovered variables in `.env.example` under these four canonical headers in order:

1. `# --- Application ---`
   * **Matches:** `NODE_ENV`, `APP_ENV`, `ENV`, `PORT`, `HOST`, `APP_URL`, `BASE_URL`, `PUBLIC_URL`, `CORS_ORIGIN`, `LOG_LEVEL`, `DEBUG`, `TZ`
2. `# --- Database & Cache ---`
   * **Matches:** `DATABASE_URL`, `DB_*`, `POSTGRES_*`, `MYSQL_*`, `MONGO_*`, `MONGODB_URI`, `REDIS_*`, `CACHE_*`, `ELASTICSEARCH_*`
3. `# --- Authentication & Security ---`
   * **Matches:** `JWT_*`, `SECRET_KEY`, `APP_SECRET`, `SESSION_*`, `AUTH_*`, `OAUTH_*`, `ENCRYPTION_KEY`, `COOKIE_*`, `BCRYPT_*`, `SALT_*`
4. `# --- External Services ---`
   * **Matches:** `*_API_KEY`, `*_TOKEN`, `*_WEBHOOK*`, `STRIPE_*`, `OPENAI_*`, `AWS_*`, `S3_*`, `SMTP_*`, `MAIL_*`, `RESEND_*`, `TWILIO_*`, `FIREBASE_*`, `SUPABASE_*`

## 2. Safe Placeholder Matrix

Never use real keys or high-entropy random strings that resemble production credentials. Map variable suffixes and patterns to these exact safe defaults:

| Variable Pattern | Inferred Type | Safe Placeholder | Inline Comment Hint |
| :--- | :--- | :--- | :--- |
| `NODE_ENV`, `APP_ENV` | Enum string | `development` | `# development \| staging \| production` |
| `PORT`, `*_PORT` | TCP Port (int) | `3000` (or service default) | `# Local server port` |
| `DEBUG`, `ENABLE_*`, `IS_*` | Boolean | `false` | `# true \| false` |
| `*_URL`, `*_ORIGIN`, `*_HOST` | HTTP/WS URL | `http://localhost:3000` | `# Base URL without trailing slash` |
| `DATABASE_URL`, `POSTGRES_URL` | PostgreSQL URI | `postgresql://postgres:changeme@localhost:5432/app_db` | `# PostgreSQL connection string` |
| `MYSQL_URL` | MySQL URI | `mysql://root:changeme@localhost:3306/app_db` | `# MySQL connection string` |
| `MONGODB_URI`, `MONGO_URL` | MongoDB URI | `mongodb://localhost:27017/app_db` | `# MongoDB connection string` |
| `REDIS_URL` | Redis URI | `redis://localhost:6379` | `# Redis connection string` |
| `JWT_SECRET`, `SECRET_KEY`, `*_SECRET` | Signing secret | `replace_with_32_char_random_secret` | `# Generate with: openssl rand -hex 32` |
| `JWT_EXPIRES_IN`, `*_TTL` | Duration | `7d` (or `3600`) | `# Token expiration window` |
| `*_API_KEY`, `*_TOKEN` | External credential | `your_api_key_here` | `# Obtain from provider dashboard` |
| `AWS_ACCESS_KEY_ID` | Cloud key ID | `your_aws_access_key_id` | `# IAM access key ID` |
| `AWS_SECRET_ACCESS_KEY` | Cloud secret | `your_aws_secret_access_key` | `# IAM secret access key` |
| `AWS_REGION` | Region code | `us-east-1` | `# AWS region identifier` |
| `SMTP_HOST` | Mail server | `smtp.example.com` | `# Outbound SMTP host` |
| `SMTP_PORT` | Mail port | `587` | `# 587 (STARTTLS) or 465 (SSL)` |
| `SMTP_USER`, `*_EMAIL` | Email address | `noreply@example.com` | `# Sender email address` |
| `SMTP_PASS`, `*_PASSWORD` | Password | `changeme_local_password` | `# Local development password` |

## 3. Formatting Conventions for `.env.example`

* Keep keys in `UPPER_SNAKE_CASE`.
* Never wrap simple alphanumeric placeholders in quotes unless they contain spaces or `#` characters.
* When a variable comes from a Docker Compose fallback expression (`${VAR:-fallback}`), set the placeholder to `fallback` (if non-sensitive) and document `# Default fallback: fallback`.