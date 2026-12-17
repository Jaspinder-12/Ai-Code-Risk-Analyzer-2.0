#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::io::Write;
#[cfg(test)]
use std::path::Path;

#[cfg(test)]
use zip::write::SimpleFileOptions;
#[cfg(test)]
use zip::{CompressionMethod, ZipWriter};

#[cfg(test)]
const INCLUDE_FILES: &[&str] = &[
    ".editorconfig",
    ".env.example",
    ".gitignore",
    ".gitleaks.toml",
    ".gitleaksignore",
    ".pre-commit-config.yaml",
    ".githooks/pre-commit",
    "Cargo.toml",
    "Cargo.lock",
    "CHANGELOG.md",
    "Dockerfile",
    "docker-compose.yml",
    "LICENSE",
    "PROJECT_STRUCTURE.md",
    "README.md",
    "agent_system_prompt.txt",
    "metadata.json",
    "package.json",
    "skills.md",
    "scripts/diagnose_server.sh",
    "scripts/install-hooks.sh",
    "scripts/pre-commit-security.sh",
    ".github/workflows/ci.yml",
    ".github/workflows/pr-risk-analysis.yml",
    ".github/workflows/rust-ci.yml",
    ".github/workflows/secret-hygiene.yml",
    ".github/workflows/security-scan.yml",
    "docs/architecture-decisions.md",
    "docs/development.md",
    "docs/security.md",
    "src/main.rs",
    "src/config.rs",
    "src/diagnostics.rs",
    "src/handlers.rs",
    "src/models.rs",
    "src/view_models.rs",
    "src/errors.rs",
    "src/cwe/mod.rs",
    "src/attack_mapping/mod.rs",
    "src/rules/mod.rs",
    "src/secrets/mod.rs",
    "src/parsers/mod.rs",
    "src/detectors/mod.rs",
    "src/detectors/ast_detectors.rs",
    "src/detectors/deserialization.rs",
    "src/detectors/startup_hooks.rs",
    "src/dependencies/mod.rs",
    "src/ai_security/mod.rs",
    "src/configuration_scanner/mod.rs",
    "src/scoring/mod.rs",
    "src/remediation/mod.rs",
    "src/presets.rs",
    "src/static_scanner.rs",
    "src/analyzer.rs",
    "src/exporter.rs",
    "src/bundle.rs",
    "src/regression_tests.rs",
    "src/frontend/risk_heatmap_3d.ts",
    "src/frontend/risk_trendline.ts",
    "templates/index.html",
    "templates/results.html",
    "templates/editor_fragment.html",
    "templates/classic_results.html",
    "static/htmx.min.js",
    "static/firebase-client.js",
    "static/risk-heatmap-3d.js",
    "static/risk-trendline.js",
    "static/logo.png",
    "static/favicon-32.png",
    "static/apple-touch-icon.png",
    "static/pwa-192x192.png",
    "static/pwa-512x512.png",
    "static/pwa-maskable-512x512.png",
    "favicon.ico",
    "public/favicon.ico",
    "static/app.css",
    "static/input.css",
    "firebase-applet-config.example.json",
    "firebase-blueprint.json",
    "firestore.rules",
    "eslint.config.mjs",
];

#[cfg(test)]
const HOW_TO_UPLOAD_MD: &str = r#"# AI Code Risk Analyzer (Full-Stack Rust) - Clean Fork & Upload Guide

This archive contains only clean, secret-free source code, templates, docs, and CI checks for **AI Code Risk Analyzer**. Compiled binaries (`bin/`), `.env`, and `firebase-applet-config.json` are excluded by `.gitignore` and never packaged in this ZIP.

## Quick Start (Local Rust)
```bash
cp .env.example .env
# Add your AICODERISK_GEMINI_API_KEY (or GEMINI_API_KEY) in .env (and optional AICODERISK_FIREBASE_* / FIREBASE_* vars, or copy firebase-applet-config.example.json -> firebase-applet-config.json)
cargo run --release
```
Open http://localhost:3000 in your browser.

## Recommended Method: Upload via Clean GitHub Fork & Pull Request
1. Fork `https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0` to your GitHub account.
2. Extract this `.zip` archive into a clean directory (do NOT copy `.env`, `firebase-applet-config.json`, or `bin/`).
3. Initialize a clean history with local secret hooks active and push to your fork:
```bash
cd Ai-Code-Risk-Analyzer-2.0
git init
git config core.hooksPath .githooks
git checkout -b chore/clean-fork-sync
git remote add fork https://github.com/<YOUR_GITHUB_USER>/Ai-Code-Risk-Analyzer-2.0.git
git status   # verify bin/, .env, and firebase-applet-config.json are NOT listed
git add .
git commit -m "chore: clean source release without binaries or secrets"
git push -u fork chore/clean-fork-sync
gh pr create --repo Jaspinder-12/Ai-Code-Risk-Analyzer-2.0 --head <YOUR_GITHUB_USER>:chore/clean-fork-sync --title "chore: clean source release" --fill
```

## Scrubbing an Existing Fork or Upstream History
If an earlier commit exposed an API key or compiled binary:
1. Inspect the key in your Google Cloud Console project, restrict or rotate/revoke it, and update only untracked runtime config.
2. Run a fresh-clone `git filter-repo` dry-run and rewrite removing `firebase-applet-config.json` and `bin/ai_code_risk_analyzer`, verify `--all --full-history`, force-push all branches/tags, and re-clone before closing the GitHub Secret Scanning alert.
"#;

#[cfg(test)]
#[allow(dead_code)]
pub fn generate_project_zip_buffer() -> Result<Vec<u8>, String> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    {
        let mut zip = ZipWriter::new(&mut cursor);

        for rel_path in INCLUDE_FILES {
            let path = Path::new(rel_path);
            if path.exists() {
                let bytes =
                    fs::read(path).map_err(|e| format!("Failed reading {}: {}", rel_path, e))?;
                let zip_path = format!("Ai-Code-Risk-Analyzer-2.0/{}", rel_path);
                zip.start_file(zip_path, options)
                    .map_err(|e| e.to_string())?;
                zip.write_all(&bytes).map_err(|e| e.to_string())?;
            }
        }

        zip.start_file("Ai-Code-Risk-Analyzer-2.0/HOW_TO_UPLOAD.md", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(HOW_TO_UPLOAD_MD.as_bytes())
            .map_err(|e| e.to_string())?;

        zip.finish().map_err(|e| e.to_string())?;
    }

    Ok(cursor.into_inner())
}

#[cfg(test)]
mod tests {
    use super::INCLUDE_FILES;

    #[test]
    fn bundle_excludes_secrets_binaries_and_git_snapshots() {
        assert!(!INCLUDE_FILES.contains(&"firebase-applet-config.json"));
        assert!(!INCLUDE_FILES.contains(&".env"));
        assert!(!INCLUDE_FILES.contains(&"ai-code-risk-analyzer.bundle"));
        assert!(!INCLUDE_FILES.contains(&"ai-code-risk-analyzer.patch"));
        assert!(!INCLUDE_FILES.iter().any(|p| p.starts_with("bin/")));

        assert!(INCLUDE_FILES.contains(&"firebase-applet-config.example.json"));
        assert!(INCLUDE_FILES.contains(&".env.example"));
        assert!(INCLUDE_FILES.contains(&".github/workflows/secret-hygiene.yml"));
        assert!(INCLUDE_FILES.contains(&".gitleaks.toml"));
        assert!(INCLUDE_FILES.contains(&".gitleaksignore"));
        assert!(INCLUDE_FILES.contains(&".pre-commit-config.yaml"));
        assert!(INCLUDE_FILES.contains(&".githooks/pre-commit"));
    }
}
