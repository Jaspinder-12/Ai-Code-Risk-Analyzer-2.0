# AI Code Risk Analyzer (`ai-code-risk-analyzer-api`)

Full-stack Rust SAST & AI risk workbench (`Axum 0.7`, `Askama 0.12`, `HTMX 2.0`, `Tree-sitter 0.25`, `Three.js`).

## Key Paths
- `src/`: Rust backend, AST/taint analyzers (`parsers/`, `detectors/`), secret redaction (`secrets/`), scoring/remediation, exporters (`exporter.rs`, `bundle.rs`), handlers, and regression tests.
- `templates/`: Askama SSR/HTMX views (`index.html`, `results.html`, `classic_results.html`, `editor_fragment.html`).
- `static/`: Tailwind `app.css`, `htmx.min.js`, PWA icons, 3D heatmap & trendline scripts, `firebase-client.js`.
- `.agents/skills/` & `.agent/rules/`: Installed agent skills (`token-optimizer`, `superpowers`, `MCC-Skills`) and Token Optimizer rules.
- `docs/`: Detailed architecture, security, Firebase migration (`firebase-migration.md`), and onboarding docs (Tier 3 reference).

## Build & Verification Commands
```bash
export RUSTUP_HOME=/opt/rust/rustup CARGO_HOME=/opt/rust/cargo PATH="/opt/rust/cargo/bin:$PATH"
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
Runtime server binds `0.0.0.0:3000` (`npm run dev`).

## Security & Hygiene Rules
- Never read, print, or commit `.env`, `firebase-applet-config.json`, `bin/`, or `target/`.
- Keep `AICODERISK_GEMINI_API_KEY` / `GEMINI_API_KEY` strictly server-side; redact scanned secrets via `secrets::redact_secrets_in_text`.
- Validate runtime Firebase config dynamically (`src/config.rs`); never embed config via `include_str!`.

## Token Optimizer Discipline (Tier 1 Summary)
- Follow `.agent/rules/token-optimizer.md` and `.agents/skills/token-optimizer/SKILL.md`.
- Prefer `outline.py`, `structure_map.py`, or `grep -n` before opening large files; read targeted ranges and avoid redundant re-reads.
- Compress noisy `cargo test` / CLI output using `go_cargo_test_compress.py` or `bash_compress.py` when auditing.
- Keep responses concise (2–3 sentences unless detail is explicitly requested).
