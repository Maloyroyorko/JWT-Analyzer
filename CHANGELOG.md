# Changelog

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
