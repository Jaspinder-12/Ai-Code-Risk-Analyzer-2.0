# Core Modules and Skills Specification (Full-Stack Rust)

1. **`static_scanner` (`src/static_scanner.rs`)**: Deterministic Python Bandit AST scanner (`B102`, `B105`, `B201`, `B301`, `B307`, `B311`, `B324`, `B325`, `B377`, `B506`, `B602`, `B605`, `B608`) using `once_cell::sync::Lazy<Regex>`.
2. **`analyzer` (`src/analyzer.rs`)**: Hybrid audit orchestrator combining static findings with `gemini-4-hydrogen` over HTTPS (`reqwest` + `rustls-tls` + `User-Agent: aistudio-build`), 10s `tokio` timeout, and rule-based fallback.
3. **`exporter` (`src/exporter.rs`)**: XSS-safe `<mark>` highlighter, RFC-4180 CSV generator, printable Executive HTML/PDF generator, and in-memory Audit ZIP bundler (`zip` crate).
4. **`bundle` (`src/bundle.rs`)**: Packages the complete Rust Cargo workspace, templates, static assets, docs, and Git bundle/patch into `ai-code-risk-analyzer.zip`.
5. **`presets` (`src/presets.rs`)**: Six curated Python sample snippets (`sql-injection`, `command-injection`, `eval-exec`, `hardcoded-secrets`, `path-traversal-pickle`, `secure-clean`).
6. **`main` (`src/main.rs`)**: Axum HTTP server (`0.0.0.0:3000`), bounded `RwLock<VecDeque<CachedAudit>>` store, Askama SSR rendering, SVG severity chart builder, HTMX partial endpoints, and JSON API routes.

---

# Installed Coding Agent Skills (`https://github.com/MCCTeam/MCC-Skills`)

Installed under `.agents/skills/` (MIT License):

1. **`asd-ste100`** (`.agents/skills/asd-ste100/SKILL.md`): Rewrite ambiguous instructions, tool descriptions, errors, and status reports using ASD-STE100 structural rules.
2. **`beacon-scripting`** (`.agents/skills/beacon-scripting/SKILL.md`): Create, check, and test `.bcn` scripts, events, commands, and scheduled tasks.
3. **`dmcbk-plugin-authoring`** (`.agents/skills/dmcbk-plugin-authoring/SKILL.md`): Create source or compiled plugins with lifecycle, settings, localization, and tests.
4. **`dmcbk-marketplace-authoring`** (`.agents/skills/dmcbk-marketplace-authoring/SKILL.md`): Create schema-2 catalogues, versioned releases, platform assets, and checksums.
5. **`csharp-best-practices`** (`.agents/skills/csharp-best-practices/SKILL.md`): Write and review C# code, including async behavior and cancellation.
6. **`csharp-solid-principles`** (`.agents/skills/csharp-solid-principles/SKILL.md`): Review responsibilities, interfaces, dependencies, and maintainability.
7. **`dotnet-performance-profiling-and-optimization`** (`.agents/skills/dotnet-performance-profiling-and-optimization/SKILL.md`): Measure and diagnose CPU, memory, latency, and concurrency problems.
8. **`dotnet-security-review`** (`.agents/skills/dotnet-security-review/SKILL.md`): Review .NET application security and dependency risks.
