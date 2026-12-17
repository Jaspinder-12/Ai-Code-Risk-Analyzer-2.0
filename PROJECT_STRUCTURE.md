# Project Directory Structure: AI Code Risk Analyzer (Full-Stack Rust)

## 1. Directory Tree

```text
Ai-Code-Risk-Analyzer-2.0/
├── .editorconfig                    # Universal IDE formatting configuration
├── .env.example                     # Environment variable template (AICODERISK_* + legacy fallbacks)
├── .gitignore                       # Ignores target/, bin/, .env*, firebase-applet-config.json, *.zip, *.bundle, *.patch
├── .gitleaks.toml                   # Gitleaks rules allowlisting only deterministic SAST test fixtures
├── .pre-commit-config.yaml          # Pre-commit framework configuration for Gitleaks
├── .githooks/pre-commit             # Local Git pre-commit hook blocking staged secrets and binaries
├── Cargo.toml                       # Rust crate manifest and dependencies
├── Cargo.lock                       # Deterministic Rust dependency lockfile
├── CHANGELOG.md                     # Semantic versioned release history
├── Dockerfile                       # Multi-stage Rust release build -> Debian slim runner
├── docker-compose.yml               # Container orchestration on port 3000
├── firebase-applet-config.example.json # Non-secret template for optional Firebase client config
├── LICENSE                          # MIT License
├── PROJECT_STRUCTURE.md             # This architecture layout document
├── README.md                        # Developer setup, architecture, and API guide
├── agent_system_prompt.txt          # Operational AI system prompt for Gemini auditor
├── metadata.json                    # Applet capability manifest
├── package.json                     # Workspace command bridge delegating to Cargo
├── skills.md                        # Formal functional specifications for all core modules
│
├── .github/workflows/ci.yml         # Rust CI pipeline (rustfmt, clippy, cargo test, build)
├── .github/workflows/secret-hygiene.yml # CI check blocking leaked keys, config files, and binaries
│
├── docs/
│   ├── architecture-decisions.md    # Architecture Decision Records (ADRs)
│   ├── development.md               # Rust developer setup & testing guide
│   ├── firebase-migration.md        # Safe Firebase/Firestore & env migration guide
│   └── security.md                  # Threat model, prompt-injection defense, TLS & secret isolation
│
├── static/
│   ├── app.css                      # Compiled Tailwind CSS v4 stylesheet
│   ├── htmx.min.js                  # Self-hosted HTMX 2.0.4 runtime
│   ├── input.css                    # Tailwind source entry
│   ├── pwa-192x192.png              # PWA standard icon (192x192)
│   ├── pwa-512x512.png              # PWA splash/share icon (512x512)
│   └── pwa-maskable-512x512.png     # PWA maskable icon with safe-zone padding
│
├── templates/                       # Compile-time checked Askama HTML templates
│   ├── index.html                   # Main Workbench & Classic View shell + Upload Guide modal
│   ├── results.html                 # SVG severity chart, search, confidence slider, cards & exports
│   ├── editor_fragment.html         # HTMX preset editor swap with out-of-band results reset
│   └── classic_results.html         # Classic Light Audit Sheet findings, filters, Raw JSON & export partial
│
└── src/                             # Full-stack Rust source code (AI Code Risk Analyzer)
    ├── main.rs                      # Axum HTTP server, /api/analyze*, /api/capabilities, HTMX & exports
    ├── models.rs                    # Backward-compatible V1 + V2 evidence/CWE/ATT&CK domain models
    ├── errors.rs                    # Typed AnalyzerError definitions (thiserror)
    ├── cwe/mod.rs                   # Versioned MITRE CWE v4.16 catalog (29 authoritative entries)
    ├── attack_mapping/mod.rs        # Versioned MITRE ATT&CK Enterprise v16.1 contextual mappings
    ├── rules/mod.rs                 # Centralized VulnerabilityRule registry + LanguageCapability matrix
    ├── secrets/mod.rs               # Entropy-aware secret detection, placeholder suppression & redaction
    ├── parsers/mod.rs               # Tree-sitter AST parsers (Py/JS/TS/Java/Go/Rust) + intra-procedural taint
    ├── detectors/
    │   ├── mod.rs                   # Priority 2/3 language heuristics (PHP, C/C++, C#, Ruby, Bash, SQL)
    │   ├── ast_detectors.rs         # AST + taint security detectors for Priority 1 languages
    │   ├── deserialization.rs       # Cross-language CWE-502 & prototype pollution scanner
    │   └── startup_hooks.rs         # Python .pth / sitecustomize / PYTHONPATH persistence detector
    ├── dependencies/mod.rs          # Manifest/lockfile parser, typosquat/script checks & OSV.dev batch client
    ├── ai_security/mod.rs           # OWASP LLM Top 10 2025 checks (LLM01, LLM02, LLM05, LLM06)
    ├── configuration_scanner/mod.rs # GitHub Actions, Dockerfile, Compose, K8s, Terraform, .env, agent configs
    ├── scoring/mod.rs               # Finding deduplication + transparent Severity vs Confidence risk scoring
    ├── remediation/mod.rs           # Evidence enrichment, safe code examples & secret redaction guard
    ├── presets.rs                   # Curated multi-language, secret, LLM, supply-chain & CI/CD presets
    ├── static_scanner.rs            # Unified deterministic V2 scan orchestrator + legacy compatibility facade
    ├── analyzer.rs                  # Hybrid V2 orchestrator (Deterministic Rust Engine + Gemini 4 Hydrogen)
    ├── exporter.rs                  # XSS-safe <mark> highlighter, CSV, PDF/HTML, Audit ZIP
    ├── bundle.rs                    # Offline full Rust repository ZIP archive builder
    └── regression_tests.rs          # Positive/negative/redaction/syntax-recovery/contract regression tests

## 2. Module Responsibilities

- **`src/parsers/` & `src/detectors/`**: Parse Priority 1 languages via Tree-sitter AST with alias resolution and source-to-sink taint tracking without executing target code; apply targeted rules for Priority 2/3 languages, deserialization (`CWE-502`), and startup hooks (`T1546.018`).
- **`src/secrets/` & `src/remediation/`**: Enforce mandatory secret redaction (`redact_secrets_in_text`) across all evidence, descriptions, AI prompts, and exports.
- **`src/dependencies/` & `src/configuration_scanner/`**: Audit third-party supply-chain manifests (with optional live OSV.dev advisory lookup and graceful offline fallback) and DevSecOps IaC/CI workflows.
- **`src/scoring/` & `src/analyzer.rs`**: Separate Severity tiers from Confidence scores, aggregate active vs suppressed findings transparently, and call Gemini (`gemini-4-hydrogen`) over pure-Rust TLS with automatic deterministic fallback.

