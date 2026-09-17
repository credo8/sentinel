# Sentinel

Sentinel is a VS Code extension for local security analysis of JavaScript/TypeScript code.
It combines built-in AST rules and Semgrep scanning, then exposes diagnostics, hover details,
quick fixes, and a dashboard.

## Main Features

- Real-time file analysis while typing or on save/open.
- Full-project analysis command.
- Built-in detection rules:
  - SQL Injection
  - XSS
  - Hardcoded Secrets
  - Path Traversal
  - Command Injection
  - SSRF
  - Prototype Pollution
  - Weak Crypto
- Semgrep integration (optional but enabled by default).
- Quick fixes from code actions and dashboard actions.
- Export reports in JSON/HTML/CSV.

## Commands

- `Sentinel: Afficher le panneau de securite`
- `Sentinel: Analyser le projet complet`
- `Sentinel: Activer l'analyse automatique`
- `Sentinel: Desactiver l'analyse automatique`
- `Sentinel: Analyser le fichier actif`
- `Sentinel: Exporter le rapport`
- `Sentinel: Reinitialiser les diagnostics`
- `Sentinel: Appliquer toutes les corrections du fichier`
- `Sentinel: Desactiver une regle`

## Settings

- `sentinel.activationAutomatique`
- `sentinel.delaiAnalyse`
- `sentinel.reglesActives`
- `sentinel.severiteMinimale`
- `sentinel.activerCorrectionAuto`
- `sentinel.ignorerFichiers`
- `sentinel.dossierReglesExternes`

### External Rules Folder

You can load external rules by setting `sentinel.dossierReglesExternes` to a folder that
contains `.js`, `.cjs`, or `.mjs` files exporting one or many `RegleSecurite` objects.

Supported exports:

- `module.exports = regle`
- `module.exports = [regle1, regle2]`
- `module.exports.regle = regle`
- `module.exports.regles = [regle1, regle2]`
- `export default regle`
- `export default [regle1, regle2]`

## Development

```bash
npm install
npm run lint
npm run compile-tests
npm run compile
npm run test:e2e:retry
```

To run the extension in development, use VS Code launch config: `Run Extension`.

### Stable E2E Runtime

If `vscode-test` is flaky due to host runtime issues, use:

```bash
npm run test:e2e:retry
```

This command runs pretest once, then retries `vscode-test` on transient VS Code runtime errors.

## Known Limits

- External rules currently require JS modules (TypeScript rules must be precompiled).
- Semgrep output quality depends on installed Semgrep version and ruleset availability.
