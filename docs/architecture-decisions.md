# Architecture Decision Records (ADRs)

This document records the architectural decisions, trade-offs, and design assumptions made during the engineering of the **AI Code Risk Analyzer (AICodeRisk)** full-stack Rust architecture.

---

## ADR-001: Hybrid Dual-Engine Architecture (Rust Static Rules + Gemini 4 Hydrogen)

### Status
**Accepted**

### Context
Analyzing Python code for security vulnerabilities requires both reproducible rule precision and natural-language contextual remediation.

### Decision
Implement a **dual-layer hybrid pipeline** completely in Rust:
1. Execute pre-compiled deterministic regex rules (`src/static_scanner.rs`) matching Python Bandit checks (`B102`–`B608`) in under 2ms.
2. Send static findings alongside untrusted code to Google Gemini (`gemini-4-hydrogen`) over HTTPS (`reqwest` with `rustls-tls`), using strict `systemInstruction` boundaries and `responseSchema` JSON validation.
3. Enforce a 10-second `tokio::time::timeout` circuit breaker with automatic fallback to deterministic static remediation if offline or unconfigured.

### Consequences
- **Positive**: Zero runtime dependency on Python or Node.js; memory-safe execution; guaranteed uptime even when offline.
- **Negative**: Static scanning is pattern-based rather than full CPython AST parsing.

---

## ADR-002: Axum + Askama Compile-Time Templates + HTMX over SPA

### Status
**Accepted**

### Context
Rewriting the entire project in Rust required choosing between a WebAssembly SPA (Leptos/Yew) and server-rendered HTML with HTMX.

### Decision
Serve server-rendered HTML fragments compiled at build time via **Askama** (`templates/`) over **Axum**, orchestrated by self-hosted **HTMX 2.0** (`static/htmx.min.js`) and compiled Tailwind CSS (`static/app.css`). Both static assets are embedded directly into the Rust binary via `include_str!`.

### Consequences
- **Positive**: Sub-millisecond first paint, compile-time HTML template type safety, zero WASM bundle downloads, single native binary deployment.
- **Negative**: Filter interactions perform lightweight server partial swaps against a bounded in-memory audit cache (`RwLock<VecDeque<CachedAudit>>`).

---

## ADR-003: Pure-Rust TLS (`rustls-tls`) & In-Memory Archive Generation

### Status
**Accepted**

### Context
Building portable Linux containers and binaries often fails when linking against system OpenSSL (`libssl-dev`) or spawning external compression utilities.

### Decision
Configure `reqwest` with `rustls-tls` and `zip` with pure-Rust `deflate` compression (`src/exporter.rs`, `src/bundle.rs`), eliminating all external C library or CLI dependencies at build and runtime.

### Consequences
- **Positive**: Compiles cleanly on Debian/Ubuntu/Alpine with only `gcc`/`cc` and produces zero-dependency runtime images.

---

## ADR-004: Server-Rendered SVG Severity Chart

### Status
**Accepted**

### Context
Replacing Recharts in a server-rendered HTMX UI without pulling large client charting libraries.

### Decision
Compute severity distributions, percentages, and bar coordinates in Rust (`src/main.rs`) and emit an accessible, clickable inline `<svg>` chart directly inside `templates/results.html`.

### Consequences
- **Positive**: Crisp vector charts with `hx-get` interactive filtering and zero client charting bundle size.

---

## ADR-005: Tree-sitter Native Rust Parsing & Evidence Separation (V2)

### Status
**Accepted**

### Context
Regex-only scanning misclassifies comments, misses multi-line calls and Python import aliases, and cannot distinguish tainted user inputs from static arguments.

### Decision
Integrate native **Tree-sitter 0.25** grammars in Rust (`python`, `javascript`, `typescript`, `java`, `go`, `rust`) paired with iterative AST traversal, import-alias resolution, and intra-procedural taint traces (`src/parsers/mod.rs`), while preserving Rust as the sole backend runtime and never executing untrusted target code. Keep CWE (`src/cwe/`), MITRE ATT&CK v16.1 (`src/attack_mapping/`), Severity, Confidence, and Dispositions cleanly separated.

### Consequences
- **Positive**: Exact line/column spans, resilient partial recovery on malformed code, zero host interpreter execution risk, and honest Priority 2/3 capability boundaries exposed via `/api/capabilities`.
- **Negative**: Inter-procedural call-graph analysis across multiple modules remains partial and is documented per finding in `limitations`.
