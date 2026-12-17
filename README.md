<p align="center">
  <img src="static/logo.png" alt="AI Code Risk Analyzer Logo" width="128" height="128" />
</p>

<h1 align="center">AI Code Risk Analyzer</h1>

<p align="center">
  <strong>An AI-powered security analysis platform that detects vulnerabilities, identifies security risks, and provides actionable recommendations for improving code security.</strong>
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-Edition%202021-orange.svg" alt="Rust Edition 2021" /></a>
  <a href="https://github.com/tokio-rs/axum"><img src="https://img.shields.io/badge/Backend-Axum%200.7-blue.svg" alt="Backend: Axum 0.7" /></a>
  <a href="https://htmx.org/"><img src="https://img.shields.io/badge/UI-Askama%20%2B%20HTMX%20%2B%20Three.js-cyan.svg" alt="UI: Askama + HTMX + Three.js" /></a>
  <a href="https://ai-code-risk-analyzer.ai.studio"><img src="https://img.shields.io/badge/Live%20App-AI%20Code%20Risk%20Analyzer-0891b2.svg" alt="Live App: AI Code Risk Analyzer" /></a>
  <a href="https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0/actions/workflows/ci.yml"><img src="https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0/actions/workflows/ci.yml/badge.svg?branch=main" alt="Rust CI Quality Gate &amp; Build Verification" /></a>
</p>

---

## Live Application

- **Hosted Workbench**: [https://ai-code-risk-analyzer.ai.studio](https://ai-code-risk-analyzer.ai.studio)
- **Classic Light View**: [https://ai-code-risk-analyzer.ai.studio/?mode=classic](https://ai-code-risk-analyzer.ai.studio/?mode=classic)

---

## Overview

**AI Code Risk Analyzer** is an evidence-based, full-stack Rust static application security testing (SAST) and AI risk analysis platform (`ai-code-risk-analyzer-api`). It compiles to a single fast native binary powered by **Axum**, **Askama**, **HTMX**, **Tree-sitter AST parsers**, **Three.js 3D visualizations**, and optional **Gemini AI** contextual remediation—designed to analyze code safely without executing untrusted inputs.

---

## 📸 Screenshots & Visual Tour

| **Workbench View (3D Risk Heatmap + Editor + Taint Analysis)** | **Classic View (Structured Findings Grid & Fast Search)** |
| :---: | :---: |
| ![Workbench Mode](docs/screenshots/workbench-mode.png) | ![Classic View](docs/screenshots/classic-mode.png) |

| **Responsive Drawer: Presets, Settings, Theme & Export Options** | **Session Risk Trendline & Historical Health Graph** |
| :---: | :---: |
| ![Hamburger Menu & Theme Switcher](docs/screenshots/hamburger-menu-settings.png) | ![Security Risk Trendline](docs/screenshots/security-trendline.png) |

| **Vulnerability Analysis Card: CWE, ATT&CK, Evidence & AI Batch Remediation** |
| :---: |
| ![Detailed Finding Card](docs/screenshots/finding-details-remediation.png) |

---

## Key Features

- **Full-Stack Rust Binary Architecture**: Serves the complete SSR/HTMX workbench UI, Classic inspection view, REST APIs, and static assets directly from an Axum server with zero external runtime dependencies.
- **Tree-sitter Syntax-Aware AST & Taint Engine**: Parses **Python, JavaScript, TypeScript, Java, Go, and Rust** with exact line/column spans, import-alias resolution, multi-line call analysis, graceful recovery on malformed syntax, and intra-procedural source-to-sink taint tracking.
- **3D Thermal Risk Heatmap & Session Trendline**: Interactive WebGL/Three.js 3D bar topography (`Isometric`, `Top`, `Side`, and `Hotspot` camera presets with click-to-jump line focus) paired with a local/cloud historical session risk trendline.
- **Threat Intelligence Mapping**: Maps every verified finding to **MITRE CWE v4.16** definitions and **MITRE ATT&CK Enterprise v16.1** techniques with instant severity, CWE, confidence, and keyword filtering.
- **Deserialization & Startup Persistence Detectors**: Flags unsafe deserialization across Python, Java, PHP, JS/TS, Ruby, and C#, alongside malicious Python `.pth` startup imports, `sitecustomize.py` hooks, and `PYTHONPATH` persistence.
- **Dependency Supply-Chain & IaC Auditing**: Inspects `requirements.txt`, `pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`, Dockerfiles, Kubernetes manifests, GitHub Actions workflows, Terraform, `.env`, and AI agent configs with optional `OSV.dev` batch advisory lookups and offline rule fallbacks.
- **OWASP LLM & AI Security Checks**: Detects prompt template interpolation (`LLM01`), secrets/PII passed to prompts (`LLM02`), raw LLM outputs sent to `eval`/`exec`/SQL (`LLM05`), and excessive agent tool privileges (`LLM06`).
- **Context-Aware Secret Detection & Redaction**: Combines Shannon entropy analysis with placeholder/environment suppression and strict credential masking across evidence snippets, exports, API responses, and browser history.
- **Multi-Format Scoped Exports**: Generates filtered or full-scan **Printable PDF/HTML**, **CSV spreadsheets**, **Audit ZIP archives**, and **JSON reports** cleanly from `/api/export/:format`.
- **Optional Firebase Cloud Sync**: Supports Google Sign-In and Firestore cloud scan history synchronization alongside local browser storage.

---

## Technology Stack

| Layer | Technology | Role |
|---|---|---|
| **Core Runtime** | Rust (Edition 2021) + Tokio | Memory-safe concurrent execution and native binary packaging |
| **Web & Routing** | Axum `0.7` + Tower-HTTP | Async HTTP routes, 10 MB payload limit, structured `tracing` logs |
| **Parsers & Config** | `tree-sitter` `0.25` + `toml` + `serde_yaml_ng` | Multi-language AST analysis and structured config/IaC scanning |
| **Frontend UI** | Askama `0.12` + HTMX `2.0` + Tailwind CSS | Type-safe server templates with reactive partial swaps |
| **3D & Charts** | Three.js + TypeScript + Web Crypto API | 3D thermal risk towers, SVG trendlines, and `crypto.getRandomValues` helpers |
| **AI & Advisories** | `reqwest` (`rustls-tls`) + `serde_json` | Pure-Rust TLS client for Gemini contextual remediation and `OSV.dev` queries |
| **Archive Engine** | `zip` (`2.2`, Deflate) | In-memory Audit ZIP synthesis |

---

## Architecture & Endpoints

```text
Browser (HTMX + Tailwind + Line-Numbered Code Editor + 3D Heatmap + History Drawer)
   │
   ├── GET  /                          ──▶ Workbench & Classic View UI (embedded logo, PWA icons & SEO)
   ├── GET  /manifest.webmanifest      ──▶ Web App Manifest (AI Code Risk Analyzer)
   ├── POST /htmx/analyze              ──▶ Axum ──▶ Rust SAST Engine ──▶ Optional Gemini Audit
   ├── POST /api/analyze               ──▶ Single-file JSON analysis endpoint
   ├── POST /api/analyze-bundle        ──▶ Multi-file repository bundle scan (up to 30 files)
   ├── GET  /api/capabilities          ──▶ Parser tiers, rule catalog & CWE/ATT&CK versions
   ├── GET  /api/export/:format        ──▶ Scoped PDF / CSV / Audit ZIP / JSON downloads
   ├── GET  /firebase-applet-config.json ──▶ Validated runtime Firebase config (when configured)
   └── GET  /api/health                ──▶ Service (`ai-code-risk-analyzer-api`) & DB (`ai_code_risk_analyzer`) status
```

---

## Quick Start (Local Development)

### Prerequisites

- **Rust**: `1.85+` (`rustup`, `cargo`, `rustc`)
- **Google Gemini API Key** *(optional)*: Enables AI-powered contextual explanations; when omitted, the analyzer runs in deterministic Rust SAST mode.
- **Firebase Config** *(optional)*: Enables Google Sign-In and Firestore cloud scan history sync for the **AI Code Risk Analyzer** (`ai-code-risk-analyzer`) cloud workspace.

### Run Locally

```bash
# 1. Clone the repository
git clone https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0.git
cd Ai-Code-Risk-Analyzer-2.0

# 2. Configure environment variables
cp .env.example .env
# Edit .env and optionally set AICODERISK_GEMINI_API_KEY (or legacy GEMINI_API_KEY)
# and AICODERISK_FIREBASE_* (or legacy FIREBASE_*) values for AI Code Risk Analyzer
# Alternative Firebase setup: cp firebase-applet-config.example.json firebase-applet-config.json

# 3. Run the Rust test suite
cargo test

# 4. Build and start the server on port 3000
cargo run --release
```

Open **`http://localhost:3000`** in your browser.

> **Startup Firebase Validation**: When `AICODERISK_FIREBASE_*` / `FIREBASE_*` environment variables or `firebase-applet-config.json` are provided for **AI Code Risk Analyzer**, `validate_firebase_config()` verifies configuration completeness, rejects stray quotes/placeholders, and logs missing variable pairs cleanly before binding port `3000`. See [Firebase & Infrastructure Migration Guide](docs/firebase-migration.md) for non-destructive project migration instructions.

---

## Security, Secret Hygiene & CI

### Local Pre-Commit Hook Installation

This repository ships with `.gitleaks.toml` and `scripts/pre-commit-security.sh` wired via `.githooks/pre-commit` to block commits containing raw secrets, `.env` or `firebase-applet-config.json` files, compiled binaries, or unreplaced placeholder configs.

```bash
chmod +x .githooks/pre-commit scripts/pre-commit-security.sh
git config core.hooksPath .githooks
```

Or run the automated setup helper:

```bash
./scripts/install-hooks.sh
```

- Verify active hooks path: `git config --get core.hooksPath` (prints `.githooks`).
- Run manually against staged files: `./scripts/pre-commit-security.sh`.
- Optional CLI enhancement: install `gitleaks` locally (e.g., `brew install gitleaks`) to automatically run `gitleaks protect --staged --redact --config .gitleaks.toml` on commit.

### Continuous Integration Workflows

- **`.github/workflows/ci.yml` & `rust-ci.yml`**: Runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and release build verification under least-privilege `contents: read` token permissions.
- **`.github/workflows/security-scan.yml` & `secret-hygiene.yml`**: Runs Gitleaks (`gitleaks/gitleaks-action@v2` with `.gitleaks.toml`) and hygiene policy checks on pushes and pull requests.

---

## Docker Deployment

```bash
docker compose up -d
curl -fsS http://localhost:3000/api/health
```

---

## Contributing

1. Fork [`Jaspinder-12/Ai-Code-Risk-Analyzer-2.0`](https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0) to your GitHub account.
2. Enable pre-commit hygiene hooks (`git config core.hooksPath .githooks`).
3. Create a feature branch, verify `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` pass cleanly, and open a Pull Request against `main`.

---

## License

MIT License — Copyright (c) 2026 Jaspinder Singh. See [`LICENSE`](LICENSE) for details.
