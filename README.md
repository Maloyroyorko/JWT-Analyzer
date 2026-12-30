# 🛡️ JWT Sentinel

**Offline JWT security analysis, signature verification and local JWKS auditing**

[![Release](https://img.shields.io/badge/release-v1.0.0--rc.3-blue)](https://github.com/Maloyroyorko/JWT-Sentinel/releases/tag/v1.0.0-rc.3)
[![Tests](https://img.shields.io/badge/CI-6%2F6%20passed-brightgreen)](https://github.com/Maloyroyorko/JWT-Sentinel/actions/runs/52607077911)
[![License](https://img.shields.io/badge/license-CC0%201.0-lightgrey)](LICENSE)

Created by **Maloy Roy Orko — [Web Security Insights](https://www.websecurityinsights.my.id/)**.

JWT Sentinel is an offline Python CLI and desktop application for inspecting compact JSON Web Tokens (JWTs), analyzing JOSE headers and claims, verifying signatures against explicitly supplied trusted keys, inspecting local JSON Web Key Sets (JWKS), and exporting diagnostic reports. It is designed for application developers, security engineers, students, and authorized security reviewers who need local token analysis without transmitting credentials.

> **Current release:** v1.0.0 RC3 (`1.0.0rc3`) — Windows and Linux executables available.

## 📥 Downloads

**RC4 source update:** the new release is built and published after the automated Windows/Linux checks pass. Check [RC4 releases](https://github.com/Maloyroyorko/JWT-Sentinel/releases) and [build workflow](https://github.com/Maloyroyorko/JWT-Sentinel/actions/workflows/build.yml). RC3 downloads below are the previous version until RC4 is published.

**[Official release page](https://github.com/Maloyroyorko/JWT-Sentinel/releases/tag/v1.0.0-rc.3)**

| Operating system | Application | Download |
| --- | --- | --- |
| Windows | Desktop GUI | [jwt-sentinel-gui.exe](https://github.com/Maloyroyorko/JWT-Sentinel/releases/download/v1.0.0-rc.3/jwt-sentinel-gui.exe) |
| Windows | Command-line interface | [jwt-sentinel.exe](https://github.com/Maloyroyorko/JWT-Sentinel/releases/download/v1.0.0-rc.3/jwt-sentinel.exe) |
| Windows | SHA-256 manifest | [SHA256SUMS-windows.txt](https://github.com/Maloyroyorko/JWT-Sentinel/releases/download/v1.0.0-rc.3/SHA256SUMS-windows.txt) |
| Linux | Desktop GUI | [jwt-sentinel-gui](https://github.com/Maloyroyorko/JWT-Sentinel/releases/download/v1.0.0-rc.3/jwt-sentinel-gui) |
| Linux | Command-line interface | [jwt-sentinel](https://github.com/Maloyroyorko/JWT-Sentinel/releases/download/v1.0.0-rc.3/jwt-sentinel) |
| Linux | SHA-256 manifest | [SHA256SUMS-linux.txt](https://github.com/Maloyroyorko/JWT-Sentinel/releases/download/v1.0.0-rc.3/SHA256SUMS-linux.txt) |

Standalone binaries do not require a separate Python installation. Use the executable built for your platform; Linux builds were produced on Ubuntu CI and have not been manually verified on every distribution. The GUI requires a working desktop session.

### Windows — install and run

1. Download the Windows executable(s) and checksum manifest into a dedicated folder.
2. Open PowerShell in that folder and compare the displayed SHA-256 values with the official manifest.

```powershell
Get-FileHash .\jwt-sentinel.exe -Algorithm SHA256
Get-FileHash .\jwt-sentinel-gui.exe -Algorithm SHA256
Get-Content .\SHA256SUMS-windows.txt
```

3. Double-click `jwt-sentinel-gui.exe` to open the graphical interface, or launch it from PowerShell.

```powershell
.\jwt-sentinel-gui.exe
.\jwt-sentinel.exe --version
.\jwt-sentinel.exe --help
.\jwt-sentinel.exe --file .\token.txt
```

### Kali Linux / Ubuntu — install and run

Download both Linux binaries and the manifest from the release page into the same directory.

```bash
sha256sum -c SHA256SUMS-linux.txt
chmod +x jwt-sentinel jwt-sentinel-gui
./jwt-sentinel --version
./jwt-sentinel --help
./jwt-sentinel --file token.txt
./jwt-sentinel-gui
```

The desktop executable requires a graphical session. Use the CLI on a headless system. If a prebuilt binary is incompatible with your Linux distribution, follow the source installation instructions below.

## ✨ Features

| Capability | What JWT Sentinel provides |
| --- | --- |
| Compact JWT parsing | Header, payload, and signature structure; duplicate JSON member rejection; canonical Base64url checks; bounded input size and nesting. |
| JOSE inspection | Analysis of algorithm, key identifiers, key-reference headers, embedded JWKs and critical extensions. |
| Claims analysis | Checks of `exp`, `nbf`, `iat`, `iss`, `aud` and NumericDate types. |
| Signature verification | Verification with explicitly supplied PEM keys or HMAC secrets, with supported algorithms listed below. |
| Local JWKS auditing | Key inspection and deterministic selection using a unique `kid`, with declared key metadata checks. |
| Finding correlation | Grouped findings, counts, severity presentation overrides, and an explanation of the result. |
| Reports | Machine-readable JSON and safely escaped HTML exports. |
| Desktop application | Token file loading, local signature/JWKS verification, claim checks and report export. |
| CLI | Scriptable local analysis and reporting for Windows and Linux. |

Supported signature algorithms include `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, and EdDSA, depending on key type and the cryptography backend. Local RSA, EC, OKP and octet JWKs are supported for verification.

### What to expect — and what not to expect

- Inspection identifies token-side security indicators and potential configuration concerns.
- A signature result describes verification using the supplied key. It does not establish that the key is trusted by your application.
- Claims require application-specific validation even when a signature is valid.
- An exit code of zero means analysis/report generation completed; it is not an authorization or security verdict.
- The offline edition never sends tokens to endpoints, discovers APIs, automatically fetches remote keys, or cracks secrets.
- The CLI and GUI accept inputs up to the documented bounds; reports are assessment evidence, not proof of a remote vulnerability.

## 🖥️ Using the desktop GUI

1. Launch the desktop executable and open the **Token analyzer** tab.
2. Paste a synthetic JWT or load a local token text file.
3. Optionally enter the expected issuer and audience.
4. Analyze the token and explore the **Summary**, **Header**, **Claims**, **Signature / JWE**, **Findings**, and **Full report** tabs.
5. To verify a signature, use the **Keys & verification** tab to paste a trusted JWK, JWKS, PEM public key, or Base64url HMAC key. Existing key-file verification remains available.
6. Export JSON or HTML if needed.

Changing the token or claim-policy inputs invalidates previous analysis results. Reanalyze before exporting. Store your token, key files and reports securely.

### JSON editor

Open the JSON editor tab to load a decoded header or claims document from your current analysis, edit a separate copy, validate and format it, compare the document against the decoded header or claims, and optionally save a JSON file locally. A JSON match is separate from signature verification.

### New symmetric key

Open **Keys & verification**, select HS256, HS384, or HS512, and generate a new random key inside the app. The key remains in app memory and is masked by default. No key file is created. Load a trusted existing Base64url key or clear the current key when finished. The app does not guarantee secure memory erasure.

### Key library (current source)

The monochrome desktop workspace includes an in-memory key library. Choose a signature algorithm, choose the RSA bit length if applicable, then click **Generate**. Each key appears as a selectable row with its ID, type and size.

- HMAC: HS256, HS384, HS512.
- RSA: RS256, RS384, RS512, PS256, PS384, PS512; 2048/3072/4096 bits.
- ECDSA: ES256, ES384, ES512 (P-256, P-384, P-521).
- OKP: EdDSA (Ed25519).
- Inspect JWK or asymmetric PEM in the app. Private material is hidden until requested.
- **Create test JWT** signs a 15-minute synthetic JWT using the selected generated key, with a reserved test issuer and audience. The analyzer opens and verifies the new token locally.
- **Verify current JWT** checks the active token with the selected key.
- **Save selected key TXT** and **Save JWT TXT** export only on explicit request, to the configured folder. Secret/private exports and token exports require confirmation. TXT files are not encrypted; use a private storage folder and test material.

Keys are retained for the current app session; saved TXT files remain after closing. The existing verification tab accepts trusted key data separately. The JSON editor compares decoded JSON, not its signature.

#### Windows storage setup

The source includes `scripts/install-windows.ps1`, which installs a locally built Windows GUI executable after checking its SHA-256 against a separately trusted checksum, prompts for an application installation folder and a private export folder, and creates a desktop shortcut. Run it with the matching newly built executable and its verified checksum:

```powershell
.\scripts\install-windows.ps1 -Executable .\dist\jwt-sentinel-gui.exe -ExpectedSHA256 "<verified SHA-256>"
```

The portable app prompts for the same export folder at first launch if no preference exists. Change it from **Key library → Storage folder**. The new source functionality requires a new build; the RC3 release binaries listed above predate it.

### Signature and encryption metadata

The Signature / JWE tab reports declared algorithms, signature size and verification state for compact JWS tokens. For five-part compact JWE input, it inspects declared key-management and encryption algorithms and component sizes only. It does not decrypt or authenticate encrypted content. Signing and encryption are distinct operations.

## ⌨️ CLI usage

The following commands assume an installed source package; substitute `./jwt-sentinel` on Linux or `.\jwt-sentinel.exe` in Windows PowerShell when using a downloaded binary.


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

## 🔧 Install from source

Requirements: Python 3.10 or newer, Git, and Tkinter for the GUI. Install the `crypto` optional dependency group for signature verification and JWK conversion.

### Kali Linux / Debian / Ubuntu

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-tk
git clone https://github.com/Maloyroyorko/JWT-Sentinel.git
cd JWT-Sentinel
git checkout v1.0.0-rc.3
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[crypto]"
jwt-sentinel --version
jwt-sentinel-gui
```

### Windows PowerShell

Install Python 3.10+ with Tkinter from [python.org](https://www.python.org/downloads/) and install Git before running these commands.

```powershell
git clone https://github.com/Maloyroyorko/JWT-Sentinel.git
cd JWT-Sentinel
git checkout v1.0.0-rc.3
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[crypto]"
.\.venv\Scripts\jwt-sentinel.exe --version
.\.venv\Scripts\jwt-sentinel-gui.exe
```

You can also use `python -m jwt_sentinel` for CLI execution or `python sentinel_gui.py` to start the GUI from the source checkout.

## 🧪 Testing and release validation

```bash
python -m pip install -e ".[crypto,dev]"
python -m unittest discover -s tests -v
```

| Verification | v1.0.0 RC3 result |
| --- | --- |
| Local regression tests | 46/46 passed |
| CI matrix | 6/6 jobs passed (Windows and Ubuntu, Python 3.10, 3.11, 3.12) |
| Standalone CLI builds | Windows and Linux passed |
| Standalone GUI builds and automated smoke tests | Windows and Linux passed |
| SHA-256 checksum generation | Passed |
| GitHub prerelease asset upload | Published |
| Human Windows GUI usability review | Pending |
| Independent security review | Pending |

Evidence: [CI tests](https://github.com/Maloyroyorko/JWT-Sentinel/actions/runs/52607077911) · [Build and release workflow](https://github.com/Maloyroyorko/JWT-Sentinel/actions/runs/52607077823) · [Stable release sign-off checklist](https://github.com/Maloyroyorko/JWT-Sentinel/issues/2).

The suite covers strict parsing, deterministic malformed-input mutation, oversized and deeply nested inputs, cryptographic verification, local JWKS handling, claim policy, finding correlation, escaped report output, GUI result freshness and offline CLI operation.

## 📦 Build your own executables

Run on the target OS inside the source checkout and its virtual environment.

```bash
python -m pip install -e ".[crypto,dev]"
pyinstaller --clean --onefile --name jwt-sentinel sentinel_cli.py
pyinstaller --clean --onefile --windowed --name jwt-sentinel-gui sentinel_gui.py
```

Binaries are written to `dist/`. GitHub Actions provides cross-platform regression testing, build and smoke checks, SHA-256 manifests and tagged release publication. Release candidates are marked as prereleases; stable sign-off requires review evidence.

## 🔒 Security, privacy and limitations

- Token analysis and key verification take place locally; the offline edition does not transmit tokens or retrieve remote keys.
- Treat tokens, HMAC secrets, private keys, claims and report files as sensitive. Prefer synthetic tokens and test keys for learning.
- Supply only trusted verification keys from the appropriate application or issuer.
- Never treat decoded claims or a successful analysis command as authorization.
- JWT Sentinel is not a replacement for a vetted production JWT library, application-specific validation or independent security assessment.
- Report vulnerabilities responsibly through the process in [SECURITY.md](SECURITY.md).

## 📚 Standards references

- [RFC 7519 — JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519)
- [RFC 8725 — JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 7517 — JSON Web Key](https://www.rfc-editor.org/rfc/rfc7517)
- [RFC 7797 — JWS Unencoded Payload Option](https://www.rfc-editor.org/rfc/rfc7797)
- [RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens](https://www.rfc-editor.org/rfc/rfc9068)

## 🗺️ Development milestones

- [x] M01 — Compact JWT parser and decoder
- [x] M02 — JOSE header and claims analysis
- [x] M03 — Explicit-key signature verification
- [x] M04 — Algorithm and key security indicators
- [x] M05 — Local JWKS inspection and verification
- [x] M06 — Parsing, cryptographic and claim-policy regression coverage
- [x] M07 — Offline-only release scope (remote endpoint testing excluded)
- [x] M08 — Finding correlation and configurable severity presentation
- [x] M09 — HTML reporting and expanded desktop GUI
- [x] M10 — Deterministic malformed-input fuzz/regression suite
- [x] M11 — Documentation and installation instructions
- [x] M12 — Cross-platform executable build workflow

## 👤 Credits

**Maloy Roy Orko**  
**Web Security Insights**  
https://www.websecurityinsights.my.id/

Repository: https://github.com/Maloyroyorko/JWT-Sentinel

## 📄 License

CC0 1.0 Universal. See [LICENSE](LICENSE).
