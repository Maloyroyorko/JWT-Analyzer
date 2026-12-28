# Security Policy

## Supported use

JWT Sentinel supports local JWT inspection, verification with operator-supplied keys, local JWKS auditing, and bounded GET-only endpoint checks on systems the operator owns or is explicitly authorized to assess.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature when available. Do not publish live tokens, private keys, personal data, or exploitable details in public issues.

## Sensitive data

- JWTs and signing keys are secrets. Never include production credentials in public reports.
- Reports may contain decoded claims and endpoint URLs; store them as sensitive assessment artifacts.
- The optional endpoint check sends up to four GET requests to the exact configured URL: no token, supplied token, tampered signature, and `alg=none`.
- Redirects are not followed. Response bodies are fingerprinted and discarded.
- Non-loopback plain HTTP is refused. Use HTTPS for remote endpoints.
- The tool does not fetch attacker-supplied `jku` or `x5u` URLs.

## Scope and limitations

Token structure findings are indicators, not proof of a remote vulnerability. Endpoint responses require manual interpretation. Use only explicitly authorized targets.
