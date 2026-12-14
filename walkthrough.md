# Security Summary

**Reviewed Files**: All Rust source modules (`src/`), Askama templates (`templates/`), static assets (`static/`, `public/`), helper/CI scripts (`scripts/`, `.github/`, `.githooks/`), and workspace configs
**Issues Resolved**: 5 (4 architectural/repo-hygiene safeguards + 1 leftover untracked `.env` directory cleaned up)

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Compile-Time Key Embedding | `src/main.rs` | 59 | Firebase client config (including the Google API key) was embedded directly into the compiled binary via `include_str!`. | High | Fixed | Removed compile-time embedding and switched `/firebase-applet-config.json` to load dynamically at runtime from `FIREBASE_*` environment variables or a gitignored runtime JSON file with `Cache-Control: no-store`. |
| Unignored Secrets & Binaries | `.gitignore` | 1 | `firebase-applet-config.json` and compiled Rust binaries under `bin/` were not excluded from version control, allowing both to be pushed publicly. | High | Fixed | Ignored `firebase-applet-config*.json` (keeping `firebase-applet-config.example.json`), `/bin/`, and `bin/` in `.gitignore`, and added `.github/workflows/secret-hygiene.yml` to block future leaks in CI. |
| Stale History Snapshots in ZIP Exports | `src/bundle.rs` | 72 | Offline project ZIP exports previously packaged `ai-code-risk-analyzer.bundle` and `.patch` snapshots that could carry older commits containing secrets. | Medium | Fixed | Removed Git bundle/patch snapshots from `INCLUDE_FILES`, added safe example templates and CI checks, and updated upload guides to use a clean fork and Pull Request flow. |
| Leftover Untracked Sandbox Env Artifact | `AI-Code-Risk-Analyzer/.env` | — | A leftover `.env` file remained inside the removed temporary v1 clone directory across container snapshots. | Low | Fixed | Deleted the leftover `AI-Code-Risk-Analyzer/` directory without printing `.env` contents; confirmed only `.env.example` and `firebase-applet-config.example.json` remain on disk. |
| Previously Exposed Key & Git History | External Console / GitHub | — | An earlier commit (`838c291`) pushed `firebase-applet-config.json` and `bin/ai_code_risk_analyzer` to the public repository history. | High | Needs Follow-Up | Rotate or delete the exposed browser key in Google Cloud Console (`AI Code Risk Analyzer` / `ai-code-risk-analyzer`), restrict the replacement key by HTTP referrer and Firebase APIs, push a clean orphan/fork history, and close the GitHub Secret Scanning alert. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Server-Side AI Keys | `src/analyzer.rs` | `GEMINI_API_KEY` is read strictly on the server from `std::env::var`, validated against placeholder defaults, and never passed into HTML templates or browser JSON. |
| Hardcoded Credentials & Passwords | `src/`, `templates/`, `static/`, `scripts/`, `.github/` | Full-workspace audit confirmed zero hardcoded live API keys, tokens, private keys, or passwords; only explicit placeholder templates and unit-test fixtures (`src/secrets/mod.rs`, `src/regression_tests.rs`, `src/presets.rs`, `src/diagnostics.rs`) exist. |
| Evidence & Export Redaction | `src/secrets/mod.rs`, `src/exporter.rs` | Scanned credential patterns are masked via `redact_secrets_in_text` before storage, outbound AI calls, CSV/JSON/HTML exports, and audit ZIP archives. |
| Safe HTML & Highlighting | `src/exporter.rs`, `templates/` | Askama auto-escapes rendered fields and `highlight_matches_html` HTML-escapes all untrusted text before inserting `<mark>` highlight tags. |
| Runtime Config & Debug Tests | `src/main.rs`, `firestore.rules` | Runtime config reading uses environment variables or a fixed gitignored filename with zero user path input; all 62 Rust debug tests (`cargo test --all-targets --locked`), strict Clippy checks, formatting checks, and Firestore security rules ESLint checks pass. |
| Package & Dependency Hygiene | `package.json`, `Cargo.lock` | Lockfile-pinned Rust build passes strict warnings; read-only Node dependency audit was skipped because `package-lock.json` is absent and the `bun` CLI is not installed in the sandbox. |

## PoC Verification

### 1. Compile-Time Binary Key Leakage

#### Summary
| Field | Value |
|---|---|
| Issue Type | Embedded API Key in Compiled Executable |
| Impact | High |
| Affected File | `src/main.rs:59` |
| Test Scenario | Compile release binary (`bin/ai_code_risk_analyzer`) and inspect binary strings for the Firebase `AIza...` browser key |

#### How It Was Fixed
Replaced compile-time `include_str!("../firebase-applet-config.json")` with runtime resolution (`resolve_firebase_config_json`) reading `FIREBASE_*` environment variables first and falling back to the fixed gitignored `firebase-applet-config.json` file on disk.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Compiler builds `src/main.rs` (`cargo build --release`) | `FIREBASE_RUNTIME_CONFIG_FILE` stores only the static filename `"firebase-applet-config.json"` |
| 2 | Browser requests `GET /firebase-applet-config.json` | `firebase_config_json_handler` calls `resolve_firebase_config_json()` |
| 3 | `resolve_firebase_config_json()` checks `FIREBASE_*` env vars, then reads disk config and validates non-placeholder values | **Handled Safely** — binary contains zero API keys; runtime response sets `Cache-Control: no-store` |

#### Conclusion
**Fix Verified** - The compiled executable no longer embeds Firebase keys or configuration JSON at build time.

---

### 2. Clean Fork Export & Repository Secret Guardrails

#### Summary
| Field | Value |
|---|---|
| Issue Type | Secret Configs, Binaries & Git Bundles Exposed in Repo / ZIP |
| Impact | High |
| Affected File | `.gitignore`, `src/bundle.rs`, `.github/workflows/secret-hygiene.yml` |
| Test Scenario | Generate offline project ZIP via `GET /api/download-project-zip` and run CI hygiene checks against tracked files |

#### How It Was Fixed
Excluded `firebase-applet-config.json` and `bin/` in `.gitignore`, removed `.bundle`/`.patch` snapshots from `src/bundle.rs::INCLUDE_FILES`, added `firebase-applet-config.example.json` and `FIREBASE_*` placeholders in `.env.example`, and added `.github/workflows/secret-hygiene.yml`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | User downloads `/api/download-project-zip` | `generate_project_zip_buffer()` iterates only `INCLUDE_FILES` |
| 2 | Exported archive omits `firebase-applet-config.json`, `.env`, `bin/`, `*.bundle`, and `*.patch`, while including `firebase-applet-config.example.json` | Clean source tree with fork-based `HOW_TO_UPLOAD.md` |
| 3 | Fork PR triggers `.github/workflows/secret-hygiene.yml` | **Handled Safely** — CI fails any PR that tracks `.env*`, `firebase-applet-config.json`, `bin/`, or raw key patterns |

#### Conclusion
**Fix Verified** - Future exports, forks, and pull requests cannot accidentally include live runtime configs, compiled binaries, or historical secret bundles.
