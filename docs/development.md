# Developer Onboarding & Engineering Guide (Rust)

This guide describes how to set up, develop, test, and contribute to the **AI Code Risk Analyzer** full-stack Rust codebase.

---

## 1. Prerequisites & Environment Setup

- **Rust Toolchain**: `1.80+` (`rustup`, `cargo`, `rustc`)
- **Git**: Installed and configured
- **Google Gemini API Key**: [Obtain from Google AI Studio](https://aistudio.google.com/app/apikey) (Optional for static-only mode)

---

## 2. Quick Start

```bash
gh repo fork Jaspinder-12/Ai-Code-Risk-Analyzer-2.0 --clone
cd Ai-Code-Risk-Analyzer-2.0
cp .env.example .env
# Set AICODERISK_GEMINI_API_KEY="your-actual-api-key" (or legacy GEMINI_API_KEY) in .env
# Optional AI Code Risk Analyzer cloud sync: set AICODERISK_FIREBASE_* (or legacy FIREBASE_*) in .env
# or copy firebase-applet-config.example.json -> firebase-applet-config.json
cargo test
cargo run --release
```

> Never commit `.env`, `firebase-applet-config.json`, or compiled binaries under `bin/`. Always push clean branches to your fork and open a Pull Request.

Open `http://localhost:3000` in your browser.

---

## 3. Cargo Commands

| Command | Purpose |
|---|---|
| `cargo run` | Compiles and starts the Axum web server on `0.0.0.0:3000`. |
| `cargo run --release` | Builds and runs the optimized release binary. |
| `cargo check --all-targets` | Fast typecheck and template verification without linking. |
| `cargo test` | Runs all Rust unit tests (`static_scanner`, etc.). |
| `cargo clippy --all-targets` | Runs Rust linter checks. |
| `cargo fmt` | Formats code according to `rustfmt` standards. |

---

## 4. Architecture Boundaries

- **Handlers & Templates (`src/main.rs`, `templates/`)**: Validate HTTP/HTMX parameters, manage bounded in-memory audit history (`RwLock<VecDeque<CachedAudit>>`), and render Askama templates.
- **Static Engine (`src/static_scanner.rs`)**: Pure Rust deterministic regex scanner implementing Python Bandit rules (`B102`–`B608`).
- **AI Engine (`src/analyzer.rs`)**: Invokes `AICODERISK_GEMINI_MODEL` (default `gemini-4-hydrogen`) over HTTPS (`reqwest` with `rustls-tls`) using server-side `AICODERISK_GEMINI_API_KEY` (with `GEMINI_API_KEY` / `GOOGLE_API_KEY` fallback) and 20s timeout fallback.
- **Exporters (`src/exporter.rs`, `src/bundle.rs`)**: Pure Rust HTML escaping, `<mark>` keyword highlighting, CSV/JSON/Executive-HTML/Audit-ZIP generation, and offline source ZIP creation.
