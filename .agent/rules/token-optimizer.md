# Token Optimizer Operational Rules (Agent Self-Implementation)

Enforce these `alexgreensh/token-optimizer` practices on every turn in this repository:

## 1. Targeted Reads & Outlining (Avoid Full-File Bloat)
- Before calling `view_file` on large files (`>200` lines, such as `templates/index.html`, `src/view_models.rs`, `src/config.rs`, or `src/regression_tests.rs`), run `grep -n` or:
  ```bash
  python3 .agents/skills/token-optimizer/scripts/outline.py <file>
  ```
- Read only the relevant line slice (`StartLine`/`EndLine`) unless performing a full-file rewrite.
- Never re-read an unchanged file already present in the current conversation context.

## 2. Command & Test Output Compression
- When running `cargo test` or verbose diagnostic commands, keep passing-test noise out of context by piping through Token Optimizer's compressor or summary flags when full per-test lines aren't needed:
  ```bash
  python3 -c 'import sys; sys.path.insert(0, ".agents/skills/token-optimizer/scripts"); import go_cargo_test_compress as c; txt = sys.stdin.read(); print(c.compress_cargo_test(txt) or txt)'
  ```
- Always preserve compiler errors, warnings, panic backtraces, and `test result:` lines verbatim.

## 3. File Exclusion Hygiene (Rule 4D)
- Never waste context tokens reading or grepping `target/`, `node_modules/`, `bin/`, `.git/`, `.env`, `firebase-applet-config.json`, or large binary/image assets.

## 4. Tiered Context & Prompt-Cache Stability (Rules 4A & 4G)
- **Tier 1 (`GEMINI.md`)**: Keep strictly under ~80 lines with stable facts, build/test commands, and key boundaries. Never append transient task notes or history to `GEMINI.md`.
- **Tier 2 (`.agents/skills/`)**: Load `SKILL.md` on demand only when relevant.
- **Tier 3 (`docs/`)**: Consult documentation only when specifically needed.

## 5. Deterministic Offload & Lean Output
- Offload structural mapping (`structure_map.py`), line-count/symbol checks (`outline.py`), and secret hygiene checks (`scripts/pre-commit-security.sh`) to Python/shell scripts instead of LLM reasoning.
- Keep final user replies concise (2–3 plain sentences), omitting redundant code snippets and log dumps unless requested.
- On context compaction or handoff, apply `.agents/skills/resume-checkpoint/SKILL.md` to preserve verified state without re-reading the codebase.
