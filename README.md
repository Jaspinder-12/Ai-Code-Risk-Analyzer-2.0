# AICodeRisk: AI Code Risk Analyzer (Full-Stack Rust)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/Rust-1.85+-orange.svg)](https://www.rust-lang.org/)
[![Axum](https://img.shields.io/badge/Web-Axum%200.7-blue.svg)](https://github.com/tokio-rs/axum)
[![HTMX](https://img.shields.io/badge/UI-Askama%20%2B%20HTMX-green.svg)](https://htmx.org/)
[![Gemini 4 Hydrogen](https://img.shields.io/badge/AI-Gemini%204%20Hydrogen-cyan.svg)](https://ai.google.dev/)

> **An evidence-based, full-stack Rust security workbench built with Axum, Askama, HTMX, Tree-sitter AST parsers, intra-procedural taint analysis, CWE & MITRE ATT&CK v16.1 threat intelligence, dependency supply-chain OSV checks, OWASP LLM Top 10 checks, CI/CD auditing, and Gemini 4 Hydrogen contextual remediation.**

---

## 1. Key Features

- **100% Full-Stack Rust Architecture**: Native binary serving compile-time Askama/HTMX UI, REST endpoints (`/api/analyze`, `/api/analyze-bundle`, `/api/capabilities`), and exports.
- **Tree-sitter Syntax-Aware AST & Taint Engine (`src/parsers/mod.rs`, `src/detectors/ast_detectors.rs`)**: Parses **Python, JavaScript, TypeScript, Java, Go, and Rust** with exact line/column locations, import-alias resolution, multi-line call parsing, graceful syntax-error recovery, and intra-procedural source-to-sink taint traces without executing submitted code.
- **CWE & MITRE ATT&CK Threat Intelligence (`src/cwe/mod.rs`, `src/attack_mapping/mod.rs`, `src/rules/mod.rs`)**: Centralized rule registry mapping findings to authoritative MITRE CWE definitions and defensible MITRE ATT&CK Enterprise v16.1 techniques.
- **Context-Aware Secrets Engine & Mandatory Redaction (`src/secrets/mod.rs`)**: Shannon entropy scoring, placeholder/env suppression, and strict credential masking across evidence, API JSON, logs, exports, and browser storage.
- **Unsafe Deserialization & Python Startup Hooks (`src/detectors/deserialization.rs`, `src/detectors/startup_hooks.rs`)**: Detects unsafe serialization (`CWE-502`) across Python, Java, PHP, JS/TS, Ruby, C# as well as malicious `.pth` imports, `sitecustomize.py`, and `PYTHONPATH` persistence (`T1546.018`).
- **Dependency Supply-Chain & CI/CD Security (`src/dependencies/mod.rs`, `src/configuration_scanner/mod.rs`)**: Parses `requirements.txt`, `pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`, lockfiles, GitHub Actions, Dockerfiles, Kubernetes YAML, Terraform, `.env`, and AI agent configs with optional `OSV.dev` batch advisory lookups and offline fallback.
- **AI/LLM Security Checks (`src/ai_security/mod.rs`)**: Covers OWASP LLM Top 10 (`LLM01` prompt interpolation, `LLM02` secrets/PII in prompts, `LLM05` raw LLM output into `eval`/`exec`/SQL, `LLM06` excessive agent tools).
- **Gemini 4 Hydrogen Security Auditor (`src/analyzer.rs`)**: Secret-redacted outbound HTTPS call via `reqwest` (`rustls-tls`) with 10s timeout and deterministic Rust fallback.
- **Multi-Format Server-Side Exports (`src/exporter.rs`, `src/bundle.rs`)**: Scoped PDF/HTML, CWE/ATT&CK CSV spreadsheets, Audit ZIPs, JSON, and Offline Source ZIP.

---

## 2. Technology Stack

| Layer | Technology | Rationale |
|---|---|---|
| **Language & Runtime** | Rust (Edition 2021) + Tokio | Memory safety, zero-cost abstractions, native binary performance. |
| **Web Server & Routing** | Axum 0.7 + Tower-HTTP | Async HTTP routing, 10 MB body limit, structured tracing. |
| **AST & Config Parsers** | `tree-sitter` 0.25 + `toml` + `serde_yaml_ng` | Syntax-aware SAST across 6 primary languages + structured YAML/TOML configs. |
| **UI Rendering** | Askama 0.12 + HTMX 2.0 + Tailwind CSS | Compile-time type-safe HTML templates with reactive partial swaps. |
| **AI & Advisory Client** | `reqwest` (`rustls-tls`) + `serde_json` | Pure-Rust TLS client for Gemini 4 Hydrogen and OSV.dev advisory queries. |
| **Archive Engine** | `zip` (Deflate) | Pure-Rust in-memory ZIP synthesis for audit bundles & offline source ZIP. |

---

## 3. Architecture Overview

```text
Browser (HTMX + Tailwind + Line-Numbered Editor + Local History Drawer)
   │
   ├── POST /htmx/analyze          ──▶ Axum ──▶ Rust V2 SAST Engine ──▶ Gemini 4 Hydrogen
   ├── POST /api/analyze           ──▶ Single-file JSON V2 API (backward compatible)
   ├── POST /api/analyze-bundle    ──▶ Multi-file repository bundle analysis (up to 30 files)
   ├── GET  /api/capabilities      ──▶ Language parser/taint capability & CWE/Rule registry version
   ├── GET  /htmx/filter           ──▶ Askama Partial (SVG Chart + <mark> Cards)
   ├── GET  /api/export/:format    ──▶ CSV / JSON / Printable PDF / Audit ZIP
   └── GET  /api/download-project-zip ──▶ Offline Rust Project Archive (.zip)
```

---

## 4. Quick Start (Local Development)

### Prerequisites
- **Rust**: `1.80+` (`rustup`, `cargo`, `rustc`)
- **Google Gemini API Key**: Optional for static-only mode; required for AI explanations.

### Run Locally
```bash
# 1. Clone the repository
git clone https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0.git
cd Ai-Code-Risk-Analyzer-2.0

# 2. Configure environment variables (optional Firebase config uses .env FIREBASE_* or firebase-applet-config.json)
cp .env.example .env
# Edit .env and set GEMINI_API_KEY="your_api_key_here"
# Optional for cloud history sync: cp firebase-applet-config.example.json firebase-applet-config.json

# 3. Run unit tests
cargo test

# 4. Start the full-stack Rust server on port 3000
cargo run --release
```
Open `http://localhost:3000` in your browser.

> **Contributing via Fork**: Always fork the repository and open a Pull Request from a clean branch. Compiled binaries (`bin/`), `.env`, and `firebase-applet-config.json` are gitignored and enforced by CI secret hygiene checks.

---

## 5. Pre-Commit Secret & Config Hygiene

This repository includes `.gitleaks.toml` and `scripts/pre-commit-security.sh` (wired via `.githooks/pre-commit`) to block commits containing raw API keys, private keys, `.env`/`firebase-applet-config.json` files, compiled binaries, or unreplaced placeholder configs.

### Install Locally (`git config core.hooksPath`)

```bash
chmod +x .githooks/pre-commit scripts/pre-commit-security.sh
git config core.hooksPath .githooks
```

Or run the helper script:

```bash
./scripts/install-hooks.sh
```

- **Verify hook configuration**: `git config --get core.hooksPath` should output `.githooks`.
- **Optional Gitleaks CLI**: Install `gitleaks` (e.g., `brew install gitleaks`) so the hook runs `gitleaks protect --staged --redact --config .gitleaks.toml` in addition to built-in regex, path, and placeholder checks.
- **Run manually on staged changes**: `./scripts/pre-commit-security.sh`.

---

## 6. Docker Deployment

```bash
docker compose up -d
curl -s http://localhost:3000/api/health
```

---

## 7. License

MIT License — Copyright (c) 2026 Jaspinder Singh. See [`LICENSE`](LICENSE).
