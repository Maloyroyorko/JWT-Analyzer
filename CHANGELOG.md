# Changelog

## 1.0.0rc4 — Local signing-key workspace

- Selectable in-app key library with HMAC, RSA, RSA-PSS, ECDSA and Ed25519 test keys.
- Public JWK/PEM previews and explicit secret/private-key TXT export.
- Local demonstration JWT signing and verification.
- Configurable export folder and Windows installation script.
- Packaged GUI smoke check exercises RSA signing and verification.

## 1.0.0rc3 — In-app verification workspace

- Monochrome high-contrast desktop theme and clear-token control.
- In-memory key generation, loading, and verification with no automatic key files.
- Paste a trusted JWK, JWKS, asymmetric PEM public key or Base64url HMAC key.
- JSON header and claims comparison, separate from cryptographic verification.
- Signature metadata for supported algorithm families and metadata-only compact JWE inspection.

## 1.0.0rc2 — Desktop workspace

- High-contrast, readable desktop interface with dedicated token summary, header, claims, findings and full report views.
- Independent JSON document editor with validation, formatting and local export.
- Fresh random 256-, 384- and 512-bit HMAC key generation and exclusive private key-file creation.
- Prominent credit to Maloy Roy Orko and expanded GUI smoke checks.

## 1.0.0rc1 — Offline release candidate

- Offline token inspection, explicit-key verification and local JWKS analysis only.
- Removed remote endpoint testing from this edition.
- Hardened GUI verification state and bounded local file reads.
- Added packaged GUI smoke check and offline CLI regression coverage.
- Stable sign-off requires native desktop review and independent security review.

## 0.3.0 — Development milestone

- Added finding correlation and validated severity overrides.
- Added deterministic malformed-input mutation and boundary regression tests.
- Added strict JSON constant handling, parser recursion handling and a 1 MiB input bound.
- Added future `iat` detection and finite NumericDate validation.
- Expanded the desktop GUI with issuer/audience checks, local JWKS verification and HTML export.
- Added the `python -m jwt_sentinel` entry point.
- Reworked documentation and HTML report finding collection.
- Added build smoke checks and SHA-256 manifests to the cross-platform executable workflow.

This is an active development milestone, not an independently security-certified stable release.
