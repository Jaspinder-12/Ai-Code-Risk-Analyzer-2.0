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

---

# Installed Superpowers Skills (`https://github.com/obra/superpowers`)

Installed under `.agents/skills/` (MIT License):

1. **`using-superpowers`** (`.agents/skills/using-superpowers/SKILL.md`): Establishes how to find and invoke skills before responding or taking action.
2. **`brainstorming`** (`.agents/skills/brainstorming/SKILL.md`): Structured design and ideation workflow before creating features, components, or new functionality.
3. **`writing-plans`** (`.agents/skills/writing-plans/SKILL.md`): Create detailed multi-step implementation plans from specs or requirements before touching code.
4. **`executing-plans`** (`.agents/skills/executing-plans/SKILL.md`): Execute implementation plans inline in the current session with structured verification.
5. **`subagent-driven-development`** (`.agents/skills/subagent-driven-development/SKILL.md`): Execute implementation plans across independent tasks.
6. **`dispatching-parallel-agents`** (`.agents/skills/dispatching-parallel-agents/SKILL.md`): Handle 2+ independent tasks without shared state or sequential dependencies.
7. **`systematic-debugging`** (`.agents/skills/systematic-debugging/SKILL.md`): Investigate root causes systematically before proposing fixes for any bug, test failure, or unexpected behavior.
8. **`test-driven-development`** (`.agents/skills/test-driven-development/SKILL.md`): Write tests first before implementing features or bugfixes.
9. **`verification-before-completion`** (`.agents/skills/verification-before-completion/SKILL.md`): Run verification commands and confirm real output before claiming completion or fixes.
10. **`requesting-code-review`** (`.agents/skills/requesting-code-review/SKILL.md`): Verify completed work or major features against requirements prior to merging.
11. **`receiving-code-review`** (`.agents/skills/receiving-code-review/SKILL.md`): Apply technical rigor and verification when evaluating and implementing code review feedback.
12. **`using-git-worktrees`** (`.agents/skills/using-git-worktrees/SKILL.md`): Isolate feature work using git worktrees or workspace isolation before executing plans.
13. **`finishing-a-development-branch`** (`.agents/skills/finishing-a-development-branch/SKILL.md`): Integrate, merge, or wrap up completed development branches after all tests pass.
14. **`writing-skills`** (`.agents/skills/writing-skills/SKILL.md`): Author, edit, and verify agent skills prior to deployment.
15. **`diagnosing-superpowers`** (`.agents/skills/diagnosing-superpowers/SKILL.md`): Diagnose skill activation or session behavior issues.

---

# Installed Token Optimizer Skills (`https://github.com/alexgreensh/token-optimizer`)

Installed under `.agents/skills/` (PolyForm Noncommercial License 1.0.0) and wired into `.agent/rules/token-optimizer.md` and `~/.gemini/config/plugins/token-optimizer`:

1. **`token-optimizer`** (`.agents/skills/token-optimizer/SKILL.md`): Audits agent context-window waste, applies tiered memory/instruction cleanup, compresses command & test outputs (`bash_compress.py`, `go_cargo_test_compress.py`), outlines large files (`outline.py`, `structure_map.py`), and measures savings.
2. **`token-coach`** (`.agents/skills/token-coach/SKILL.md`): Analyzes 30-day session trends, routing efficiency, and behavioral token waste with concrete fixes.
3. **`token-dashboard`** (`.agents/skills/token-dashboard/SKILL.md`): Serves the local HTML token-efficiency and cost tracking dashboard.
4. **`resume-checkpoint`** (`.agents/skills/resume-checkpoint/SKILL.md`): Captures lean structured checkpoints before context compaction or cold session handoff.
5. **`fleet-auditor`** (`.agents/skills/fleet-auditor/SKILL.md`): Audits multi-workspace/fleet agent setups for redundant context tax and compliance.
