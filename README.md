# JWT Sentinel

**Advanced JWT Security Analyzer**  
Created by **Maloy Roy Orko — Web Security Insights**

JWT Sentinel is a local-first Python CLI and desktop application for inspecting compact JWTs, checking JOSE headers and claims, verifying signatures against explicitly supplied keys, reviewing local JWKS files, and performing bounded GET-only checks against endpoints you are authorized to test.

> **Version:** 0.3.0 · **Status:** active development. This is a security-assessment utility, not a complete replacement for application-specific authorization testing or a production JWT verifier.

## Capabilities

- Strict compact-JWT parsing, duplicate JSON member rejection, canonical base64url checks, non-finite NumericDate checks, and a 1 MiB input limit.
- JOSE header and claim indicators: `alg`, `kid`, `jku`, `x5u`, embedded JWK, `crit`, `b64`, `exp`, `nbf`, `iat`, `iss`, and `aud`.
- Explicit-key signature verification: HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, and EdDSA (depending on key type and cryptography backend).
- Local JWKS inspection and deterministic key selection by unique `kid`, with `alg`, `use`, and `key_ops` checks. RSA, EC, OKP and octet JWKs are supported for local verification.
- Caller-supplied issuer and audience policy checks, plus clock leeway.
- Opt-in endpoint checks: no-token baseline, supplied token, tampered-signature token, and `alg=none` token. At most four GET requests; no redirects followed; response bodies are fingerprinted and discarded.
- Finding correlation and operator-defined severity overrides (presentation only; no finding is hidden).
- JSON and escaped HTML reports.
- Tkinter desktop GUI with token loading, PEM/HMAC verification, local JWKS verification, issuer/audience checks and JSON/HTML export.
- Deterministic malformed-input regression and mutation tests.
- Windows/Linux GitHub Actions test and executable-build workflows.

## Important interpretation limits

A decoded JWT is untrusted input until its signature and application-specific claim policy are verified. A token-side indicator does not prove that a remote service is vulnerable.

The endpoint check is deliberately narrow. It sends up to four GET requests to the exact URL supplied by the operator. It does not follow redirects, crawl routes, change HTTP methods, or execute exploit payloads. A 2xx response is only an indicator and must be manually reviewed against endpoint semantics. Only use it on systems you own or have explicit permission to assess. HTTPS is required except for loopback HTTP lab targets.

JWT Sentinel does not fetch `jku` or `x5u` URLs, crack secrets, or perform broad API discovery. Local JWKS files are read from disk; remote key retrieval is intentionally not automatic.

## Requirements

- Python 3.10+
- `cryptography` for cryptographic signature verification and JWK conversion
- Tkinter for the desktop GUI (availability depends on your Python distribution)

## Install

```bash
git clone https://github.com/Maloyroyorko/JWT-Analyzer.git
cd JWT-Analyzer
python -m venv .venv
# Kali/Linux
source .venv/bin/activate
# Windows PowerShell
# .venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[crypto]"
```

## CLI

Prefer `--file` or standard input for live tokens. Putting a bearer token directly in a shell command can expose it through shell history or process listings.

```bash
# Decode and inspect
jwt-sentinel --file token.txt

# Verify with a PEM public/private key or HMAC key file
jwt-sentinel --file token.txt --key-file verification-key.pem

# Verify against a local JWKS using the token's unique kid
jwt-sentinel --file token.txt --jwks jwks.json

# Inspect a JWKS without a token
jwt-sentinel --jwks jwks.json

# Apply explicit issuer/audience policy and clock leeway
jwt-sentinel --file token.txt --issuer https://issuer.example --audience api://demo --leeway 30

# Save JSON and HTML
jwt-sentinel --file token.txt --json report.json --html report.html

# Run bounded GET-only probes against an authorized HTTPS endpoint
jwt-sentinel --file token.txt --probe-url https://lab.example/api/me --confirm-authorized

# Apply presentation-only severity overrides
jwt-sentinel --file token.txt --severity-config severity.json --json report.json

# Read from stdin
cat token.txt | jwt-sentinel

# Equivalent module entry point
python -m jwt_sentinel --file token.txt
```

Severity configuration example:

```json
{
  "JWT-ALG-NONE": "high",
  "JWT-EXP-MISSING": "low"
}
```

Allowed values: `info`, `low`, `medium`, `high`, `critical`. Overrides are included with the original severity in the report. They do not alter verification state or confidence.

## Desktop GUI

Launch:

```bash
jwt-sentinel-gui
# or
python sentinel_gui.py
```

The GUI supports token analysis, loading a token file, issuer/audience checks, explicit PEM/HMAC verification, local JWKS verification, and JSON/HTML report export.

## Tests

Run the full local regression suite:

```bash
python -m unittest discover -s tests -v
```

The suite includes deterministic malformed-input mutation tests, duplicate JSON member cases, oversized and deeply nested input cases, HMAC/RSA/ECDSA/JWKS verification, claim policy checks, severity correlation, and a local loopback-only endpoint test. GitHub Actions runs the suite on Windows and Ubuntu with Python 3.10, 3.11 and 3.12.

## Standalone executables

Build on the target operating system:

```bash
python -m pip install -e ".[crypto]" pyinstaller
pyinstaller --clean --onefile --name jwt-sentinel sentinel_cli.py
pyinstaller --clean --onefile --windowed --name jwt-sentinel-gui sentinel_gui.py
```

The output is placed in `dist/`. The GitHub Actions build workflow creates CLI and GUI executables for Windows and Linux, runs a CLI smoke check, and generates SHA-256 checksum manifests. Pushing a `v*` tag triggers the release workflow. A stable release should only be created after the CI matrix and build workflow succeed.

## Security and privacy

- JWT parsing and local JWKS analysis run locally.
- No telemetry or token upload is implemented.
- Treat JWTs, HMAC secrets, private keys, decoded claims and reports as sensitive.
- The endpoint feature sends the supplied bearer token to the exact configured URL after explicit acknowledgement.
- Never trust decoded claims without signature and policy validation.
- Findings that depend on server behavior require manual confirmation.

See [SECURITY.md](SECURITY.md) for responsible reporting and scope.

## Standards references

- [RFC 7519 — JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 8725 — JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 7517 — JSON Web Key](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7797 — JWS Unencoded Payload Option](https://www.rfc-editor.org/rfc/rfc7797)
- [RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens](https://www.rfc-editor.org/rfc/rfc9068)

## Development milestones

- [x] M01 — Compact JWT parser and decoder
- [x] M02 — JOSE header and claims analysis
- [x] M03 — Explicit-key signature verification
- [x] M04 — Algorithm and key security indicators
- [x] M05 — Local JWKS inspection and verification
- [x] M06 — Parsing, cryptographic and claim-policy regression coverage
- [x] M07 — Bounded opt-in endpoint verifier probes
- [x] M08 — Finding correlation and configurable severity presentation
- [x] M09 — HTML reporting and expanded desktop GUI
- [x] M10 — Deterministic malformed-input fuzz/regression suite
- [x] M11 — Documentation and installation instructions
- [x] M12 — Cross-platform executable build workflow

Milestone completion means the described code and tests are present. It is not a claim of independent security certification or universal vulnerability detection.

## Credits

**Maloy Roy Orko**  
**Web Security Insights**  
https://www.websecurityinsights.my.id/

Repository: https://github.com/Maloyroyorko/JWT-Analyzer

## License

CC0 1.0 Universal. See [LICENSE](LICENSE).
