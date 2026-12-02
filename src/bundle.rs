use std::fs;
use std::io::Write;
use std::path::Path;

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const INCLUDE_FILES: &[&str] = &[
    ".editorconfig",
    ".env.example",
    ".gitignore",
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
    ".github/workflows/ci.yml",
    ".github/workflows/rust-ci.yml",
    "docs/architecture-decisions.md",
    "docs/development.md",
    "docs/security.md",
    "src/main.rs",
    "src/models.rs",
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
    "favicon.ico",
    "public/favicon.ico",
    "static/app.css",
    "static/input.css",
    "firebase-blueprint.json",
    "firestore.rules",
    "eslint.config.mjs",
    "ai-code-risk-analyzer.bundle",
    "ai-code-risk-analyzer.patch",
];

const HOW_TO_UPLOAD_MD: &str = r#"# AI Code Risk Analyzer (Full-Stack Rust) - Offline Bundle Instructions

This archive contains the complete full-stack Rust source code (Axum + Askama + HTMX), architecture documentation, Docker configuration, and Git assets for **AI Code Risk Analyzer (AICodeRisk)**.

## Quick Start (Local Rust)
```bash
cp .env.example .env
# Add your GEMINI_API_KEY in .env
cargo run --release
```
Open http://localhost:3000 in your browser.

## Method 1: Manual Upload to GitHub via Browser
1. Extract this `.zip` archive to your computer.
2. Open https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0
3. Click **Add file** -> **Upload files**.
4. Drag and drop all extracted files and folders and commit to `main`.

## Method 2: Push via Local Git Terminal
```bash
cd Ai-Code-Risk-Analyzer-2.0
git init
git remote add origin https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0.git
git checkout -b main
git add .
git commit -m "feat: full-stack Rust conversion with Axum and Askama/HTMX"
git push -u origin main --force
```
"#;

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
