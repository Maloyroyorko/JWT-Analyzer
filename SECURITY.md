# Security Policy

JWT Sentinel is an offline JWT inspection and signature-analysis utility. It reads operator-supplied token and key files, and does not connect to endpoints, retrieve remote keys, or transmit tokens.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature when available. Do not publish live tokens, keys, or personal information in issues.

## Sensitive data

- Protect all tokens, keys, decoded claims and exported reports.
- Never use unverified claims for authorization. A valid signature alone is not sufficient to establish application trust.
- Review issuer, audience, expiry and application-specific claim policy with trusted keys.
- Treat structural findings as indicators rather than evidence of a server-side vulnerability.

## Release status

A release candidate is not an independent security certification. Native desktop usability and independent review are required before stable sign-off.
