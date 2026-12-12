<p align="center">
  <img src="static/logo.png" alt="AICodeRisk Logo" width="128" height="128" />
</p>

<h1 align="center">AICodeRisk — AI Code Risk Analyzer</h1>

<p align="center">
  <strong>Full-Stack Rust Security Workbench with Tree-sitter AST &amp; Taint Analysis, 3D Thermal Risk Heatmaps, Threat Intelligence, and Gemini Contextual Remediation</strong>
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-Edition%202021-orange.svg" alt="Rust Edition 2021" /></a>
  <a href="https://github.com/tokio-rs/axum"><img src="https://img.shields.io/badge/Backend-Axum%200.7-blue.svg" alt="Backend: Axum 0.7" /></a>
  <a href="https://htmx.org/"><img src="https://img.shields.io/badge/UI-Askama%20%2B%20HTMX%20%2B%20Three.js-cyan.svg" alt="UI: Askama + HTMX + Three.js" /></a>
  <a href="https://ais-pre-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app"><img src="https://img.shields.io/badge/Live%20App-Try%20AICodeRisk-0891b2.svg" alt="Live App: AICodeRisk" /></a>
  <a href="https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0/actions"><img src="https://img.shields.io/badge/CI%20%26%20Security-GitHub%20Actions-emerald.svg" alt="CI & Security: GitHub Actions" /></a>
</p>

---

## Live Application

- **Hosted Workbench**: [https://ais-pre-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app](https://ais-pre-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app)
- **Classic Light View**: [https://ais-pre-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app/?mode=classic](https://ais-pre-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app/?mode=classic)

---

## Overview

**AICodeRisk** is an evidence-based, full-stack Rust static application security testing (SAST) and AI risk analysis workbench. It compiles to a single fast native binary powered by **Axum**, **Askama**, **HTMX**, **Tree-sitter AST parsers**, **Three.js 3D visualizations**, and optional **Gemini AI** contextual remediation—designed to analyze code safely without executing untrusted inputs.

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
   ├── GET  /                          ──▶ Workbench & Classic View UI (embedded logo & favicons)
   ├── POST /htmx/analyze              ──▶ Axum ──▶ Rust V2 SAST Engine ──▶ Optional Gemini Audit
   ├── POST /api/analyze               ──▶ Single-file JSON analysis endpoint
   ├── POST /api/analyze-bundle        ──▶ Multi-file repository bundle scan (up to 30 files)
   ├── GET  /api/capabilities          ──▶ Parser tiers, rule catalog & CWE/ATT&CK versions
   ├── GET  /api/export/:format        ──▶ Scoped PDF / CSV / Audit ZIP / JSON downloads
   ├── GET  /firebase-applet-config.json ──▶ Validated runtime Firebase config (when configured)
   └── GET  /api/health                ──▶ Service status & registry health check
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
# Edit .env and optionally set GEMINI_API_KEY and/or FIREBASE_* values for AI Code Risk Analyzer
# Alternative Firebase setup: cp firebase-applet-config.example.json firebase-applet-config.json

# 3. Run the Rust test suite
cargo test

# 4. Build and start the server on port 3000
cargo run --release
```

Open **`http://localhost:3000`** in your browser.

> **Startup Firebase Validation**: When `FIREBASE_*` environment variables or `firebase-applet-config.json` are provided for **AI Code Risk Analyzer**, `validate_firebase_config()` verifies configuration completeness, rejects stray quotes/placeholders, and logs exact missing `.env` variable names to `stderr` before binding port `3000`.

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
