# Application Security Architecture & Threat Model (Rust)

This document outlines the security architecture, threat model, and defense-in-depth safeguards implemented in the **AI Code Risk Analyzer** (`ai-code-risk-analyzer-api`) Rust platform.

---

## 1. Security Architecture Principles

1. **Zero Client-Side Secret Exposure**: `AICODERISK_GEMINI_API_KEY` (with fallback to `GEMINI_API_KEY` / `GOOGLE_API_KEY`) is loaded strictly on the server via `dotenvy` and `std::env::var`, never passed into Askama templates or browser responses.
2. **Runtime Firebase Config Isolation**: Browser Firebase config for **AI Code Risk Analyzer** (`ai-code-risk-analyzer`) is loaded dynamically at runtime from `AICODERISK_FIREBASE_*` (or legacy `FIREBASE_*`) environment variables or a gitignored `firebase-applet-config.json` file (never embedded at compile time via `include_str!` and never committed to Git). Production browser keys should be restricted in Google Cloud Console to allowed HTTP referrers and required Firebase APIs only. See [Firebase Migration Guide](firebase-migration.md) for non-destructive project migration steps.
3. **Mandatory Redaction of Scanned Secrets**: Any secret detected inside analyzed code or manifests is masked (`src/secrets/mod.rs::redact_secrets_in_text`) before storing evidence, sending snippets to Gemini, rendering reports, or exporting CSV/JSON/HTML/ZIP artifacts.
4. **Memory & XSS Safety**: Rust ownership prevents memory corruption; Tree-sitter parses untrusted code using bounded iterative traversal without executing target code; Askama auto-escapes all variables and `highlight_matches_html` escapes HTML before `<mark>` insertion.
5. **Prompt-Injection Defense**: Analyzed code is redacted, wrapped in inert blocks, and sent with strict `systemInstruction` boundaries and `responseSchema` JSON validation.
6. **Payload & Resource Limits**: Axum enforces `DefaultBodyLimit::max(150 * 1024 * 1024)` (150 MB), per-file input limits (50 MB `MAX_INPUT_BYTES`, with prioritized 256 KB context excerpting for Gemini AI on large files), multi-file bundle cap (`30` files), bounded in-memory audit cache (`60` entries), a `4s` OSV.dev advisory timeout, and a `20s` Gemini audit timeout.
7. **Pure-Rust TLS & Non-Root Container**: `reqwest` uses `rustls-tls`, and `Dockerfile` executes as unprivileged `appuser` with `no-new-privileges`.
8. **CI & Pre-Commit Secret Hygiene**: `.github/workflows/secret-hygiene.yml` runs full-history Gitleaks (`gitleaks-action@v2` with `.gitleaks.toml` allowlisting only deterministic SAST test fixtures) alongside tracked-file and compile-time checks.

---

## 2. Installing Local Pre-Commit Secret Guards

Activate the versioned pre-commit hook (`.githooks/pre-commit`) after cloning so secret files, raw keys, and accidental placeholder configurations are blocked before commit:

```bash
chmod +x .githooks/pre-commit scripts/install-hooks.sh
./scripts/install-hooks.sh
# Equivalent manual command:
git config core.hooksPath .githooks
```

Optional tools for enhanced local scanning:
- **Gitleaks**: Install `gitleaks` (e.g. `brew install gitleaks`); the bash hook automatically invokes `gitleaks protect --staged --redact --config .gitleaks.toml` when present.
- **pre-commit framework**: Run `pre-commit install` to also bind `.pre-commit-config.yaml`.

