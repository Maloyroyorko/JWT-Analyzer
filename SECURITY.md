# Security Policy

## Supported use

JWT Sentinel is intended for local JWT inspection, cryptographic verification with keys supplied by the operator, local JWKS auditing, and low-impact testing of endpoints the operator owns or is explicitly authorized to assess.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting feature when available. Do not publish live tokens, private keys, personal data, or exploitable details in public issues.

## Sensitive data handling

- JWTs and signing keys are secrets. Do not paste production tokens into public issue reports.
- Reports may contain decoded claims and endpoint URLs. Store and share them as sensitive assessment artifacts.
- The optional endpoint comparison sends up to four GET requests: no token, supplied token, tampered signature and `alg=none` to the exact configured URL. It refuses non-loopback plain HTTP and does not follow redirects.
- The tool does not fetch attacker-supplied `jku` or `x5u` URLs.
- Never treat decoded claims as authenticated until signature and application claim policy have been verified.

## Scope and limitations

A finding based only on token structure is an indicator, not proof that a server is vulnerable. Confirm application behavior in a controlled environment with an explicit test plan and permission.
