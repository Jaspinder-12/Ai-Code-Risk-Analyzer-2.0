# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-11-29

### Added
- **AI Code Risk Analyzer Rust Security Engine**:
  - Tree-sitter AST parsing (`python`, `javascript`, `typescript`, `java`, `go`, `rust`) with import-alias resolution, column/span tracking, syntax-error recovery, and intra-procedural source-to-sink taint traces (`src/parsers/`, `src/detectors/ast_detectors.rs`).
  - Versioned **MITRE CWE v4.16** catalog (`src/cwe/`), centralized **VulnerabilityRule** & **LanguageCapability** registries (`src/rules/`), and **MITRE ATT&CK Enterprise v16.1** contextual mappings (`src/attack_mapping/`).
  - Context-aware **Secrets Engine** with entropy scoring, test/placeholder suppression, and mandatory credential redaction across reports, AI prompts, and exports (`src/secrets/`).
  - Cross-language **Unsafe Deserialization** (`CWE-502` + `CWE-1321`) and **Python Startup Hooks** (`.pth`, `sitecustomize.py`, `usercustomize.py`, `T1546.018`).
  - Multi-ecosystem **Dependency & Supply-Chain Scanner** (`src/dependencies/`) with optional live **OSV.dev** batch lookup and graceful offline fallback.
  - **OWASP LLM Top 10 (2025)** checks (`src/ai_security/`) and structured **CI/CD & Infrastructure Config Scanner** (`src/configuration_scanner/`).
  - `POST /api/analyze-bundle` multi-file endpoint and `GET /api/capabilities` capability inspection endpoint, plus transparent Severity vs Confidence risk scoring (`src/scoring/`).

### Changed
- Converted the entire full-stack application from TypeScript/React/Express to **100% Rust** (`Axum 0.7`, `Askama 0.12`, `HTMX 2.0`, `Tokio`, `Reqwest` with `rustls-tls`).
- Replaced client-side Recharts with server-rendered interactive SVG severity distribution charts and clickable tier filter tiles.
- Replaced client-side JSZip/Blob exporters with server-side Rust `zip` and Askama/HTML export handlers (`/api/export/:format`).
- Upgraded Gemini AI security auditing to `gemini-4-hydrogen` via pure-Rust HTTPS REST client with 10s timeout and deterministic fallback.
- Replaced Node/Vite Dockerfile and CI workflows with multi-stage Cargo release builds, `rustfmt`, `clippy`, and `cargo test`.

## [0.1.0] - 2026-11-05

### Added
- Initial project architecture, documentation, hybrid security workbench, search highlighting, confidence threshold slider, and multi-format export engine.
