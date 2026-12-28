# JWT Sentinel

**Advanced JWT Security Analyzer** by **Maloy Roy Orko — Web Security Insights**.

JWT Sentinel is a local-first desktop and command-line utility for decoding JWTs, reviewing JOSE headers and claims, verifying signatures against explicitly supplied keys, and inspecting local JWKS documents.

> **Project status:** early development (0.2.0). This is a useful initial analyzer, not a complete application penetration-testing framework. Findings are evidence-based indicators unless explicitly marked as cryptographically confirmed.

## Features

- Strict compact-JWT structure and JSON parsing.
- JOSE header review: `alg`, `kid`, `jku`, `x5u`, embedded `jwk`.
- Claim review: `exp`, `nbf`, `iat`, `iss`, `aud` and basic type checks.
- Explicit-key signature verification for HMAC, RSA PKCS#1 v1.5, RSA-PSS, ECDSA and EdDSA when supported by the installed `cryptography` backend.
- Local JWKS review for malformed entries, duplicate `kid`, symmetric key exposure indicators and undersized RSA moduli.
- Deterministic local JWKS key selection and signature verification for RSA, EC, OKP and HMAC keys (with strict `kid`, `alg`, `use` and `key_ops` checks).
- JSON and escaped HTML reports, CLI and Tkinter desktop interface.
- Caller-supplied issuer/audience policy checks with configurable clock leeway.
- Opt-in authorized endpoint comparison: at most four GET requests (no token, supplied token, tampered signature, and `alg=none`) (no token, then bearer token), redirects disabled, response bodies omitted from reports.
- Windows and Linux build workflows, unit tests and GitHub Actions.

## What it does not claim

A token decoder cannot prove that a remote application accepts `alg=none`, is vulnerable to algorithm confusion, ignores expiration, trusts attacker-controlled JWKS URLs, or is susceptible to SSRF. Those require testing the actual verifier and its trust configuration. JWT Sentinel labels token-side observations as indicators and does not turn them into confirmed server vulnerabilities.

The tool does **not** perform remote JWKS URL fetching, automatic secret cracking, exploit payload delivery, or broad endpoint scanning. Its opt-in endpoint comparison sends only two GET requests to the exact supplied URL, does not follow redirects, and does not retain response bodies. A response difference is not proof of a vulnerability. This avoids unsafe network behavior and keeps analysis reproducible and local.

## Requirements

- Python 3.10+
- Optional: `cryptography` for signature verification
- Tkinter (usually included with standard Python distributions) for the desktop UI

## Install from source

```bash
git clone https://github.com/Maloyroyorko/JWT-Analyzer.git
cd JWT-Analyzer
python -m venv .venv
# Linux / Kali
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[crypto]"
```

## CLI usage

Avoid placing live bearer tokens directly in shell commands because command history and process listings may expose them. Prefer a file or standard input.

```bash
jwt-sentinel --file token.txt
jwt-sentinel --file token.txt --key-file verification-key.pem
jwt-sentinel --file token.txt --json report.json --html report.html
jwt-sentinel --file token.txt --issuer https://issuer.example --audience api://demo
# Sends exactly two GET requests; use only on an endpoint you are authorized to test:
jwt-sentinel --file token.txt --probe-url https://lab.example/api/me --confirm-authorized
jwt-sentinel --jwks jwks.json  # inspect local key set
jwt-sentinel --file token.txt --jwks jwks.json  # select by kid and verify signature
cat token.txt | jwt-sentinel
```

You can also run without installing the console entry point:

```bash
python -m jwt_sentinel --file token.txt
```

## Desktop GUI

```bash
jwt-sentinel-gui
```

Or:

```bash
python sentinel_gui.py
```

The GUI supports token analysis, loading a token file, verifying with a locally selected key file, and saving a JSON report.

## Build standalone executables

Build on the target operating system (Windows builds should run on Windows; Linux builds should run on Linux):

```bash
python -m pip install -e ".[crypto]" pyinstaller
pyinstaller --clean --onefile --name jwt-sentinel sentinel_cli.py
pyinstaller --clean --onefile --windowed --name jwt-sentinel-gui sentinel_gui.py
```

Artifacts are created under `dist/`. GitHub Actions has a Windows/Linux matrix workflow. Run it manually from **Actions → Build executables → Run workflow**, or push a version tag (for example `v0.1.0`). Workflow artifacts are downloadable from the run; a tagged build is not automatically a GitHub Release.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Security and privacy

- Token parsing is performed locally.
- No telemetry or token upload is implemented.
- Treat tokens and signing keys as secrets; reports may contain sensitive claims.
- Use only keys you are authorized to use.
- Do not interpret an unverified JWT payload as trusted identity or authorization data.
- Verify issuer, audience, expiry, token type, algorithm allowlists and key provenance in the application being assessed.

## Standards

- [RFC 7519 — JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 8725 — JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 7517 — JSON Web Key](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens](https://www.rfc-editor.org/rfc/rfc9068)

## Roadmap

- [x] M01 — Compact JWT parser and decoder
- [x] M02 — JOSE header and claims analysis
- [x] M03 — Explicit-key signature verification foundation
- [x] M04 — Algorithm and key security indicators
- [x] M05 — Local JWKS inspection
- [x] M06 — Expanded parsing, claim-policy and HMAC regression coverage
- [x] M07 — Opt-in two-request authorized endpoint comparison (not a full verifier test suite)
- [ ] M08 — Finding correlation and configurable severity
- [x] M09 — HTML report (GUI remains basic)
- [ ] M10 — Fuzzing and security regression suite
- [x] M11 — Initial documentation and installation
- [x] M12 — Cross-platform executable build workflow

Milestone checkboxes describe code/workflow presence, not independent security certification or a completed stable release.

## Credits

**Created by Maloy Roy Orko**  
**Web Security Insights**  
https://www.websecurityinsights.my.id/

Repository: https://github.com/Maloyroyorko/JWT-Analyzer

## License

This project retains the repository's existing **CC0 1.0 Universal** license.
