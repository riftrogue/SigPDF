# SigPDF — Agent Instructions

## Project overview

SigPDF is a free, open-source, privacy-focused general-purpose TypeScript engine and planned offline-first PWA for verifying digitally signed PDF documents, particularly Indian government documents such as e-Aadhaar.

## Core principles

- TypeScript-first development.
- Entirely client-side PDF processing.
- No backend, accounts, analytics, tracking or external CDN dependencies.
- No automatic network requests during verification. Online revocation requires explicit consent.
- Never persist documents or passwords. Cache only application assets and public trust data.
- Verification engine independent of the UI.
- Browser-compatible architecture.
- Security, correctness and privacy over convenience.
- Never upload user documents.

## Development workflow

- Read the [requirements](SRS.md), [architecture](ARCHITECTURE.md) and [milestones](ROADMAP.md) before implementation.
- Implement one milestone at a time.
- Keep modules small, independent and testable.
- Prefer established cryptographic libraries over custom cryptographic implementations.
- Do not introduce unnecessary dependencies.
- Run tests and type checking after implementation.
- Document architectural decisions and limitations.
- Use synthetic fixtures. Never commit personal identity documents or use real Aadhaar fixtures.
- Consult official specifications for verification logic and document untested assumptions.
- Focus on the engine. Only begin UI development when explicitly requested.
- Keep the prototype as a local test harness. Add packages and directories only when needed.

## Git workflow

- Keep main tested and releasable.
- Work on dev.
- Use Semantic Versioning. Keep workspace versions synchronized, starting at 0.0.1.
- Target v0.1.0 for the first working milestone and v1.0.0 for stable release.
- Use Conventional Commits. Do not publish or deploy without explicit permission.
- Do not push to any remote repository.
- Do not create additional branches without approval.

## Verification requirements

- Distinguish cryptographic validity from certificate trust.
- Never report an unverified signature as valid.
- Preserve the original signed document.
- Explicitly report unsupported or indeterminate validation results.
- Treat all input PDFs as untrusted data.
