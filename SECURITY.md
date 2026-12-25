# Security Policy

## Reporting a Vulnerability

Please do **not** open public GitHub issues or pull requests for security vulnerabilities.
Report security concerns privately to the repository maintainers through the repository's
Security tab (Report a vulnerability).

## Security Rules for This Provider

- Never pass Storage Protect passwords as CLI arguments (`-pa=...`).
- Keep `verify_ssl=True` by default for Operations Center REST API connections.
- Reject every command other than `SELECT` and `QUERY` (v0.1 is read-only).
- Redact credentials and authorization headers from all logs and exceptions.
