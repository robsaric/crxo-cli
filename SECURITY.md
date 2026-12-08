# Security Policy

## Reporting a Vulnerability

Email security@crxo.com (or desk@crxo.com) with reproduction steps, affected version, and impact. Do not open public GitHub issues for undisclosed vulnerabilities.

- Security contact: https://crxo.com/.well-known/security.txt
- Live CRXO security posture: https://crxo.com/trust/crxo
- Target initial response: within 2 business days

## Scope & Privacy Invariant

`@crxo/cli` runs locally and never uploads raw source code, `.env` values, secrets, or Git diffs. The bundled GitHub Action (`action/review.mjs`) is strictly read-only with zero network calls. Please report any finding that violates these guarantees or bypasses a deterministic rule (`CRXO-001` to `CRXO-026`).
