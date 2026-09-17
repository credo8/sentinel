# Change Log

## [Unreleased]

### Added

- New built-in security rules:
  - Command Injection
  - SSRF
  - Prototype Pollution
  - Weak Crypto
- External rules loader from `sentinel.dossierReglesExternes` (`.js/.cjs/.mjs`).
- Rule-level tests for core detections and parser scope behavior.
- Reliable E2E runner: `npm run test:e2e:retry` with retry logic for transient VS Code runtime failures.
- CI workflow (`.github/workflows/ci.yml`) for lint + compile verification on push/PR.
- Release workflow (`.github/workflows/release.yml`) to package VSIX and publish tagged releases.
- Inter-file taint support for `tsconfig` path aliases and monorepo workspaces imports.

### Changed

- Dashboard bulk correction now applies real fixes file by file through extension commands.
- Dashboard now keeps a correction history and resolved vulnerability tracking.
- Framework detection now uses AST import/require analysis with fallback text checks.
- AST scope extraction now uses Babel bindings for better lexical precision.
- Semgrep temporary files are now created in a dedicated OS temp directory.
- `vscode-test` launch args hardened to reduce update/noise issues in runtime tests.
- XSS corrections now include stack-contextual fixes (React/Vue/Next/Express/Nest guidance).

### Fixed

- Removed dead/unreachable code in integrated rules loading path.
- Improved Semgrep temporary file cleanup and legacy temp cleanup on startup.
- Updated manifest strings to avoid mojibake/encoding artifacts.
- Updated vulnerability hash tests to match the current hash strategy.
