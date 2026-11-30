# Security Policy · 보안 정책

## Deployment model · 배포 모델

This console is **self-hosted** and talks only to **your own**
[`gcp-ai-usage-caps-api`](https://github.com/ldu1225/gcp-ai-usage-caps-api) deployment. It has no built-in API URL,
project ID, or key, and refuses to start without explicit configuration.

- Never commit `.env` or `.local_admin_hash` (both are gitignored and excluded from Cloud Build via `.gcloudignore`).
- Issue a dedicated, least-privilege Caps API key for each console (`CAPS_API_PROJECT=... bash deploy.sh` stores it
  directly in Secret Manager without printing it).
- Rotate the deployed console's key with `ROTATE_API_KEY=1 CAPS_API_PROJECT=... bash deploy.sh`.
- Revoke any exposed key immediately from your Caps API (`scripts/issue_api_key.sh --project HUB --revoke KEY_ID`).

## Reporting a vulnerability · 취약점 제보

Do **not** open a public issue. Use GitHub **Security → Report a vulnerability** (private vulnerability reporting)
on this repository.
