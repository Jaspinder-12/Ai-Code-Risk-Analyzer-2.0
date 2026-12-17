use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;

use crate::analyzer::{analyze_code_with_context, generate_batch_patch, get_gemini_api_key};
use crate::attack_mapping::ATTACK_METADATA_VERSION;
use crate::config;
use crate::cwe::{self, CWE_CATALOG_VERSION};
use crate::exporter::{generate_audit_zip, generate_csv_content, generate_executive_html};
use crate::models::{AnalysisResponse, CachedAudit, CodeFileInput, ExportMetadata};
use crate::presets::{find_preset_by_id, PRESET_SNIPPETS};
use crate::rules::{all_language_capabilities, RULE_REGISTRY_VERSION};
use crate::scoring::{compute_risk_assessment, deduplicate_findings};
use crate::view_models::{
    build_results_template, filter_vulnerabilities, language_filename_for_slug,
    normalize_cwe_filter, sanitize_restored_response, ClassicResultsTemplate,
    EditorFragmentTemplate, IndexTemplate, ResultsRenderParams, ResultsTemplate,
};

const APP_CSS: &str = include_str!("../static/app.css");
const HTMX_JS: &str = include_str!("../static/htmx.min.js");
const FIREBASE_CLIENT_JS: &str = include_str!("../static/firebase-client.js");
const RISK_HEATMAP_3D_JS: &str = include_str!("../static/risk-heatmap-3d.js");
const RISK_TRENDLINE_JS: &str = include_str!("../static/risk-trendline.js");
const LOGO_PNG: &[u8] = include_bytes!("../static/logo.png");
const FAVICON_32_PNG: &[u8] = include_bytes!("../static/favicon-32.png");
const APPLE_TOUCH_ICON_PNG: &[u8] = include_bytes!("../static/apple-touch-icon.png");
const PWA_192_PNG: &[u8] = include_bytes!("../static/pwa-192x192.png");
const PWA_512_PNG: &[u8] = include_bytes!("../static/pwa-512x512.png");
const PWA_MASKABLE_512_PNG: &[u8] = include_bytes!("../static/pwa-maskable-512x512.png");
const FAVICON_ICO: &[u8] = include_bytes!("../favicon.ico");
const SOLAR_SHIELD_ICON_PNG: &[u8] =
    include_bytes!("../public/assets/aistudio/icon_old_efbc8d2f.png");

pub const MAX_CACHED_AUDITS: usize = 60;
const MAX_BUNDLE_FILES: usize = 30;
const MAX_RESTORE_CODE_BYTES: usize = 50 * 1024 * 1024;
const MAX_RESTORE_JSON_BYTES: usize = 50 * 1024 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub http_client: reqwest::Client,
    pub audits: Arc<RwLock<VecDeque<CachedAudit>>>,
    pub next_id: Arc<AtomicU64>,
}

impl AppState {
    pub fn new(http_client: reqwest::Client) -> Self {
        Self {
            http_client,
            audits: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_CACHED_AUDITS))),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub async fn store_audit(&self, code: String, result: AnalysisResponse) -> String {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let audit_id = format!("audit_{}", id);
        let mut guard = self.audits.write().await;
        if guard.len() >= MAX_CACHED_AUDITS {
            guard.pop_front();
        }
        guard.push_back(CachedAudit {
            audit_id: audit_id.clone(),
            code,
            result,
        });
        audit_id
    }

    pub async fn get_audit(&self, audit_id: &str) -> Option<CachedAudit> {
        let guard = self.audits.read().await;
        guard.iter().rev().find(|a| a.audit_id == audit_id).cloned()
    }
}

#[derive(Deserialize)]
pub struct IndexQuery {
    mode: Option<String>,
}

pub async fn index_handler(Query(params): Query<IndexQuery>) -> impl IntoResponse {
    let mode = match params.mode.as_deref() {
        Some("classic") => "classic".to_string(),
        _ => "modern".to_string(),
    };
    let initial_preset = &PRESET_SNIPPETS[0];
    let initial_code = initial_preset.code.to_string();
    let initial_lines: Vec<String> = initial_code.lines().map(|l| l.to_string()).collect();
    let initial_line_numbers: Vec<usize> = (1..=initial_lines.len()).collect();
    let initial_results_html = ResultsTemplate::empty().render().unwrap_or_default();

    let tpl = IndexTemplate {
        mode,
        presets: PRESET_SNIPPETS,
        initial_language: initial_preset.language.to_string(),
        initial_filename: language_filename_for_slug(initial_preset.language).to_string(),
        initial_code,
        initial_lines,
        initial_line_numbers,
        initial_results_html,
        canonical_url: config::resolve_app_url().unwrap_or_default(),
    };

    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "Failed to render index template");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to render application view.",
            )
                .into_response()
        }
    }
}

pub async fn static_app_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)
}

pub async fn static_htmx_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        HTMX_JS,
    )
}

pub async fn static_firebase_client_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        FIREBASE_CLIENT_JS,
    )
}

pub async fn static_risk_heatmap_3d_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        RISK_HEATMAP_3D_JS,
    )
}

pub async fn static_risk_trendline_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        RISK_TRENDLINE_JS,
    )
}

pub async fn firebase_config_json_handler() -> Response {
    match config::resolve_client_config_json() {
        Some(json_str) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            json_str,
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            r#"{"configured":false,"error":"Firebase client configuration is not configured."}"#
                .to_string(),
        )
            .into_response(),
    }
}

pub async fn favicon_ico_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_ICO,
    )
}

pub async fn static_logo_png_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        LOGO_PNG,
    )
}

pub async fn static_favicon_32_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_32_PNG,
    )
}

pub async fn static_apple_touch_icon_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        APPLE_TOUCH_ICON_PNG,
    )
}

pub async fn static_pwa_192_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        PWA_192_PNG,
    )
}

pub async fn static_pwa_512_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        PWA_512_PNG,
    )
}

pub async fn static_pwa_maskable_512_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        PWA_MASKABLE_512_PNG,
    )
}

pub async fn manifest_handler() -> impl IntoResponse {
    let manifest_json = json!({
        "id": "/",
        "name": config::resolve_app_name(),
        "short_name": "RiskAnalyzer",
        "description": config::resolve_app_description(),
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#020617",
        "theme_color": "#020617",
        "icons": [
            {
                "src": "/static/pwa-192x192.png",
                "sizes": "192x192",
                "type": "image/png",
                "purpose": "any"
            },
            {
                "src": "/static/pwa-512x512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any"
            },
            {
                "src": "/static/pwa-maskable-512x512.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "maskable"
            }
        ]
    });
    (
        [
            (
                header::CONTENT_TYPE,
                "application/manifest+json; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        manifest_json.to_string(),
    )
}

pub async fn fallback_handler(
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
) -> Response {
    let path = uri.path();
    let is_htmx = headers
        .get("hx-request")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let wants_json = path.starts_with("/api/")
        || path == "/firebase-applet-config.json"
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("application/json") && !a.contains("text/html"));

    if wants_json {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "status": "error",
                "code": 404,
                "app": config::resolve_app_name(),
                "service": config::resolve_service_name(),
                "error": "Requested endpoint or resource was not found.",
                "path": path,
            })),
        )
            .into_response();
    }

    if is_htmx {
        let html = ResultsTemplate::error(
            "Requested action or endpoint could not be found. Please refresh AI Code Risk Analyzer and retry.".to_string(),
        )
        .render()
        .unwrap_or_default();
        return (StatusCode::NOT_FOUND, Html(html)).into_response();
    }

    let safe_path = path
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>404 Not Found — {app_name}</title>
  <link rel="icon" type="image/png" sizes="32x32" href="/static/favicon-32.png" />
  <link rel="stylesheet" href="/static/app.css" />
</head>
<body class="min-h-screen bg-slate-950 text-slate-100 flex flex-col items-center justify-center p-6 font-sans antialiased">
  <main class="max-w-md w-full rounded-2xl bg-slate-900 border border-slate-800 p-7 text-center shadow-2xl">
    <div class="text-xs font-mono uppercase tracking-widest text-cyan-400 mb-2">{app_name}</div>
    <h1 class="text-2xl font-bold text-white mb-2">Page Not Found (404)</h1>
    <p class="text-xs text-slate-400 leading-relaxed mb-5">
      The requested path <code class="font-mono text-slate-200 bg-slate-950 px-1.5 py-0.5 rounded border border-slate-800">{safe_path}</code> does not exist on this server.
    </p>
    <div class="flex items-center justify-center gap-3 flex-wrap">
      <a href="/?mode=modern" class="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition">Open Workbench</a>
      <a href="/?mode=classic" class="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold transition">Classic View</a>
    </div>
  </main>
</body>
</html>"#,
        app_name = config::resolve_app_name(),
        safe_path = safe_path,
    );
    (StatusCode::NOT_FOUND, Html(html)).into_response()
}

pub async fn solar_shield_icon_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        SOLAR_SHIELD_ICON_PNG,
    )
}

pub async fn health_handler() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "app": config::resolve_app_name(),
        "slug": config::resolve_project_slug(),
        "service": config::resolve_service_name(),
        "database": config::resolve_database_name(),
        "ai_model": crate::analyzer::resolve_gemini_model(),
        "registry_version": RULE_REGISTRY_VERSION,
        "cwe_catalog": CWE_CATALOG_VERSION,
        "attack_metadata": ATTACK_METADATA_VERSION,
        "hasApiKey": get_gemini_api_key().is_some(),
    }))
}

pub async fn capabilities_handler() -> impl IntoResponse {
    Json(json!({
        "registry_version": RULE_REGISTRY_VERSION,
        "cwe_catalog_version": CWE_CATALOG_VERSION,
        "cwe_count": cwe::all_cwes().len(),
        "attack_version": ATTACK_METADATA_VERSION,
        "languages": all_language_capabilities(),
    }))
}

#[derive(Deserialize)]
pub struct AnalyzeJsonRequest {
    code: Option<String>,
    language: Option<String>,
    file_path: Option<String>,
}

pub async fn api_analyze_handler(
    State(state): State<AppState>,
    Json(payload): Json<AnalyzeJsonRequest>,
) -> Response {
    let Some(code) = payload.code.filter(|c| !c.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "No code provided" })),
        )
            .into_response();
    };

    let result = analyze_code_with_context(
        &state.http_client,
        &code,
        payload.language.as_deref(),
        payload.file_path.as_deref(),
    )
    .await;
    if result.status == "analysis_error" {
        return (StatusCode::BAD_REQUEST, Json(result)).into_response();
    }
    Json(result).into_response()
}

#[derive(Deserialize)]
pub struct AnalyzeBundleRequest {
    files: Vec<CodeFileInput>,
}

pub async fn api_analyze_bundle_handler(
    State(state): State<AppState>,
    Json(payload): Json<AnalyzeBundleRequest>,
) -> Response {
    if payload.files.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "No files provided in bundle" })),
        )
            .into_response();
    }
    if payload.files.len() > MAX_BUNDLE_FILES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Maximum {} files allowed per bundle", MAX_BUNDLE_FILES) })),
        )
            .into_response();
    }

    let mut aggregated_vulns = Vec::new();
    let mut aggregated_static = Vec::new();
    let mut warnings = Vec::new();
    let mut languages = Vec::new();
    let mut advisory_status = None;

    for file in &payload.files {
        if file.content.trim().is_empty() {
            continue;
        }
        let res = analyze_code_with_context(
            &state.http_client,
            &file.content,
            file.language.as_deref(),
            Some(&file.file_path),
        )
        .await;
        if let Some(lang) = res.language {
            if !languages.contains(&lang) {
                languages.push(lang);
            }
        }
        if let Some(mut vulns) = res.vulnerabilities {
            for v in &mut vulns {
                if v.file_path.is_none() {
                    v.file_path = Some(file.file_path.clone());
                }
            }
            aggregated_vulns.extend(vulns);
        }
        if let Some(sf) = res.static_findings {
            aggregated_static.extend(sf);
        }
        if let Some(pw) = res.parser_warnings {
            warnings.extend(pw);
        }
        if res.advisory_status.is_some() {
            advisory_status = res.advisory_status;
        }
    }

    let deduped = deduplicate_findings(aggregated_vulns);
    let assessment = compute_risk_assessment(&deduped);

    Json(AnalysisResponse {
        status: "success".to_string(),
        risk_level: Some(assessment.overall_risk_level.to_string()),
        vulnerabilities: Some(deduped),
        confidence_score: Some(assessment.overall_confidence),
        provider: Some("AI Code Risk Analyzer Multi-File Rust Security Engine".to_string()),
        static_findings_count: Some(aggregated_static.len()),
        static_findings: Some(aggregated_static),
        language: Some(if languages.is_empty() {
            "Multi-Language".to_string()
        } else {
            languages.join(", ")
        }),
        message: None,
        note: Some(format!(
            "Scanned {} file(s) in repository bundle.",
            payload.files.len()
        )),
        summary: Some(assessment.summary),
        risk_explanation: Some(assessment.explanation),
        capabilities: Some(capability_for_language_display(&languages)),
        advisory_status,
        registry_version: Some(RULE_REGISTRY_VERSION.to_string()),
        suppressed_count: Some(assessment.suppressed_count),
        parser_warnings: if warnings.is_empty() {
            None
        } else {
            Some(warnings)
        },
    })
    .into_response()
}

fn capability_for_language_display(langs: &[String]) -> crate::models::LanguageCapability {
    let first = langs
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if first.contains("python") {
        crate::rules::capability_for_language("python")
    } else if first.contains("typescript") {
        crate::rules::capability_for_language("typescript")
    } else {
        crate::rules::capability_for_language("python")
    }
}

#[derive(Deserialize)]
pub struct HtmxAnalyzeForm {
    code: String,
    language: Option<String>,
    file_path: Option<String>,
}

pub async fn htmx_analyze_handler(
    State(state): State<AppState>,
    Form(form): Form<HtmxAnalyzeForm>,
) -> impl IntoResponse {
    if form.code.trim().is_empty() {
        let html =
            ResultsTemplate::error("Please provide some source code to analyze.".to_string())
                .render()
                .unwrap_or_default();
        return Html(html).into_response();
    }

    let result = analyze_code_with_context(
        &state.http_client,
        &form.code,
        form.language.as_deref(),
        form.file_path.as_deref().filter(|s| !s.trim().is_empty()),
    )
    .await;
    if result.status == "analysis_error" {
        let msg = result
            .message
            .unwrap_or_else(|| "Failed to analyze code".to_string());
        let html = ResultsTemplate::error(msg).render().unwrap_or_default();
        return Html(html).into_response();
    }

    let audit_id = state.store_audit(form.code.clone(), result.clone()).await;
    let tpl = build_results_template(
        audit_id,
        &result,
        ResultsRenderParams {
            code: &form.code,
            selected_severity: "ALL",
            selected_cwe: "ALL",
            min_confidence: 0,
            search_query: "",
            active_tab: "cards",
            should_record_history: true,
        },
    );
    Html(tpl.render().unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
pub struct HtmxRestoreForm {
    code: String,
    result_json: String,
}

fn validate_and_parse_restore(form: &HtmxRestoreForm) -> Result<AnalysisResponse, String> {
    if form.code.trim().is_empty() {
        return Err("Saved scan contains empty source code.".to_string());
    }
    if form.code.len() > MAX_RESTORE_CODE_BYTES || form.result_json.len() > MAX_RESTORE_JSON_BYTES {
        return Err("Saved scan snapshot exceeds maximum size limit.".to_string());
    }
    let mut parsed: AnalysisResponse = serde_json::from_str(&form.result_json)
        .map_err(|_| "Could not restore saved scan report: malformed payload.".to_string())?;
    sanitize_restored_response(&mut parsed);
    Ok(parsed)
}

pub async fn htmx_restore_handler(
    State(state): State<AppState>,
    Form(form): Form<HtmxRestoreForm>,
) -> impl IntoResponse {
    let parsed_result = match validate_and_parse_restore(&form) {
        Ok(res) => res,
        Err(msg) => {
            let html = ResultsTemplate::error(msg).render().unwrap_or_default();
            return Html(html).into_response();
        }
    };

    let audit_id = state
        .store_audit(form.code.clone(), parsed_result.clone())
        .await;
    let tpl = build_results_template(
        audit_id,
        &parsed_result,
        ResultsRenderParams {
            code: &form.code,
            selected_severity: "ALL",
            selected_cwe: "ALL",
            min_confidence: 0,
            search_query: "",
            active_tab: "cards",
            should_record_history: false,
        },
    );
    Html(tpl.render().unwrap_or_default()).into_response()
}

pub async fn htmx_classic_analyze_handler(
    State(state): State<AppState>,
    Form(form): Form<HtmxAnalyzeForm>,
) -> impl IntoResponse {
    if form.code.trim().is_empty() {
        let html = ClassicResultsTemplate {
            r: ResultsTemplate::error("Please provide some source code to analyze.".to_string()),
        }
        .render()
        .unwrap_or_default();
        return Html(html).into_response();
    }

    let result = analyze_code_with_context(
        &state.http_client,
        &form.code,
        form.language.as_deref(),
        form.file_path.as_deref().filter(|s| !s.trim().is_empty()),
    )
    .await;
    if result.status == "analysis_error" {
        let msg = result
            .message
            .unwrap_or_else(|| "Failed to analyze code".to_string());
        let html = ClassicResultsTemplate {
            r: ResultsTemplate::error(msg),
        }
        .render()
        .unwrap_or_default();
        return Html(html).into_response();
    }

    let audit_id = state.store_audit(form.code.clone(), result.clone()).await;
    let r = build_results_template(
        audit_id,
        &result,
        ResultsRenderParams {
            code: &form.code,
            selected_severity: "ALL",
            selected_cwe: "ALL",
            min_confidence: 0,
            search_query: "",
            active_tab: "cards",
            should_record_history: true,
        },
    );
    let tpl = ClassicResultsTemplate { r };
    Html(tpl.render().unwrap_or_default()).into_response()
}

pub async fn htmx_classic_restore_handler(
    State(state): State<AppState>,
    Form(form): Form<HtmxRestoreForm>,
) -> impl IntoResponse {
    let parsed_result = match validate_and_parse_restore(&form) {
        Ok(res) => res,
        Err(msg) => {
            let html = ClassicResultsTemplate {
                r: ResultsTemplate::error(msg),
            }
            .render()
            .unwrap_or_default();
            return Html(html).into_response();
        }
    };

    let audit_id = state
        .store_audit(form.code.clone(), parsed_result.clone())
        .await;
    let r = build_results_template(
        audit_id,
        &parsed_result,
        ResultsRenderParams {
            code: &form.code,
            selected_severity: "ALL",
            selected_cwe: "ALL",
            min_confidence: 0,
            search_query: "",
            active_tab: "cards",
            should_record_history: false,
        },
    );
    let tpl = ClassicResultsTemplate { r };
    Html(tpl.render().unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
pub struct FilterQuery {
    audit_id: String,
    severity: Option<String>,
    cwe: Option<String>,
    min_confidence: Option<i64>,
    q: Option<String>,
    tab: Option<String>,
}

pub async fn htmx_classic_filter_handler(
    State(state): State<AppState>,
    Query(params): Query<FilterQuery>,
) -> impl IntoResponse {
    let Some(cached) = state.get_audit(&params.audit_id).await else {
        let html = ClassicResultsTemplate {
            r: ResultsTemplate::error(
                "Audit session expired. Please run the security audit again.".to_string(),
            ),
        }
        .render()
        .unwrap_or_default();
        return Html(html).into_response();
    };

    let severity = params.severity.as_deref().unwrap_or("ALL");
    let cwe = params.cwe.as_deref().unwrap_or("ALL");
    let min_conf = params.min_confidence.unwrap_or(0).clamp(0, 100);
    let q = params.q.as_deref().unwrap_or("");
    let tab = params.tab.as_deref().unwrap_or("cards");

    let r = build_results_template(
        cached.audit_id,
        &cached.result,
        ResultsRenderParams {
            code: &cached.code,
            selected_severity: severity,
            selected_cwe: cwe,
            min_confidence: min_conf,
            search_query: q,
            active_tab: tab,
            should_record_history: false,
        },
    );
    let tpl = ClassicResultsTemplate { r };
    Html(tpl.render().unwrap_or_default()).into_response()
}

pub async fn htmx_preset_handler(Path(id): Path<String>) -> impl IntoResponse {
    let preset = find_preset_by_id(&id).unwrap_or(&PRESET_SNIPPETS[0]);
    let editor_lang = if preset.language == "ai-security" {
        "python"
    } else {
        preset.language
    };
    let lines_count = preset.code.lines().count().max(1);
    let tpl = EditorFragmentTemplate {
        language: editor_lang.to_string(),
        filename: language_filename_for_slug(preset.language).to_string(),
        code: preset.code.to_string(),
        lines_count,
        line_numbers: (1..=lines_count).collect(),
        preset_name: preset.name.to_string(),
        preset_description: preset.description.to_string(),
    };
    Html(tpl.render().unwrap_or_default())
}

pub async fn api_preset_handler(Path(id): Path<String>) -> Response {
    let Some(preset) = find_preset_by_id(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Unknown preset snippet" })),
        )
            .into_response();
    };
    let editor_lang = if preset.language == "ai-security" {
        "python"
    } else {
        preset.language
    };
    Json(json!({
        "id": preset.id,
        "name": preset.name,
        "language": editor_lang,
        "file_path": language_filename_for_slug(preset.language),
        "description": preset.description,
        "code": preset.code,
    }))
    .into_response()
}

pub async fn htmx_filter_handler(
    State(state): State<AppState>,
    Query(params): Query<FilterQuery>,
) -> impl IntoResponse {
    let Some(cached) = state.get_audit(&params.audit_id).await else {
        return Html(
            ResultsTemplate::error(
                "Audit session expired. Please run the security audit again.".to_string(),
            )
            .render()
            .unwrap_or_default(),
        );
    };

    let severity = params.severity.as_deref().unwrap_or("ALL");
    let cwe = params.cwe.as_deref().unwrap_or("ALL");
    let min_conf = params.min_confidence.unwrap_or(0).clamp(0, 100);
    let q = params.q.as_deref().unwrap_or("");
    let tab = params.tab.as_deref().unwrap_or("cards");

    let tpl = build_results_template(
        cached.audit_id,
        &cached.result,
        ResultsRenderParams {
            code: &cached.code,
            selected_severity: severity,
            selected_cwe: cwe,
            min_confidence: min_conf,
            search_query: q,
            active_tab: tab,
            should_record_history: false,
        },
    );
    Html(tpl.render().unwrap_or_default())
}

#[derive(Deserialize)]
pub struct ExportQuery {
    audit_id: String,
    severity: Option<String>,
    cwe: Option<String>,
    min_confidence: Option<i64>,
    q: Option<String>,
    scope: Option<String>,
}

pub async fn export_handler(
    State(state): State<AppState>,
    Path(format): Path<String>,
    Query(params): Query<ExportQuery>,
) -> Response {
    let Some(cached) = state.get_audit(&params.audit_id).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "status": "error",
                "app": config::APP_NAME,
                "error": "Audit session expired or not found. Please run a security analysis first."
            })),
        )
            .into_response();
    };

    let all_vulns = cached.result.vulnerabilities.clone().unwrap_or_default();
    let severity = params.severity.as_deref().unwrap_or("ALL");
    let cwe = params.cwe.as_deref().unwrap_or("ALL");
    let min_conf = params.min_confidence.unwrap_or(0).clamp(0, 100);
    let q = params.q.as_deref().unwrap_or("");
    let scope = params.scope.as_deref().unwrap_or("filtered");

    let target_vulns = if scope == "all" {
        all_vulns
    } else {
        let (filtered, _) = filter_vulnerabilities(
            &all_vulns,
            cached.result.confidence_score,
            severity,
            cwe,
            min_conf,
            q,
        );
        filtered
    };

    let mut active_filters = Vec::new();
    if scope != "all" {
        if severity != "ALL" {
            active_filters.push(format!("{} Severity", severity));
        }
        let norm_cwe = normalize_cwe_filter(cwe);
        if norm_cwe != "ALL" {
            active_filters.push(format!("CWE: {}", norm_cwe));
        }
        if !q.trim().is_empty() {
            active_filters.push(format!("Keyword: \"{}\"", q.trim()));
        }
        if min_conf > 0 {
            active_filters.push(format!("Confidence >= {}%", min_conf));
        }
    }

    let metadata = ExportMetadata {
        language: cached.result.language.clone(),
        risk_level: cached.result.risk_level.clone(),
        confidence_score: cached.result.confidence_score,
        provider: cached.result.provider.clone(),
        total_findings: target_vulns.len(),
        timestamp: Utc::now().to_rfc3339(),
        filter_applied: if active_filters.is_empty() {
            None
        } else {
            Some(active_filters.join(" + "))
        },
        summary: cached.result.summary.clone(),
    };

    let ts = Utc::now().timestamp();
    match format.as_str() {
        "csv" => {
            let csv = generate_csv_content(&target_vulns, &metadata);
            (
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!(
                            "attachment; filename=\"ai-code-risk-analyzer-findings-{}.csv\"",
                            ts
                        ),
                    ),
                ],
                csv,
            )
                .into_response()
        }
        "json" => {
            let mut scoped_result = cached.result.clone();
            scoped_result.vulnerabilities = Some(target_vulns);
            let json_str =
                serde_json::to_string_pretty(&scoped_result).unwrap_or_else(|_| "{}".to_string());
            (
                [
                    (
                        header::CONTENT_TYPE,
                        "application/json; charset=utf-8".to_string(),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        format!(
                            "attachment; filename=\"ai-code-risk-analyzer-audit-{}.json\"",
                            ts
                        ),
                    ),
                ],
                json_str,
            )
                .into_response()
        }
        "pdf" => {
            let html = generate_executive_html(&target_vulns, &metadata, true);
            Html(html).into_response()
        }
        "zip" => match generate_audit_zip(&cached.result, &target_vulns, &metadata) {
            Ok(bytes) => (
                [
                    (header::CONTENT_TYPE, "application/zip".to_string()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!(
                            "attachment; filename=\"ai-code-risk-analyzer-audit-bundle-{}.zip\"",
                            ts
                        ),
                    ),
                ],
                bytes,
            )
                .into_response(),
            Err(e) => {
                tracing::error!(error = %e, "Failed to generate audit zip archive");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "status": "error",
                        "error": "Failed to generate audit export archive."
                    })),
                )
                    .into_response()
            }
        },
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "status": "error",
                "error": "Unsupported export format. Allowed formats: pdf, csv, zip, json."
            })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct BatchRemediateRequest {
    pub audit_id: String,
}

pub async fn api_batch_remediate_handler(
    State(state): State<AppState>,
    Json(payload): Json<BatchRemediateRequest>,
) -> Response {
    if payload.audit_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "error": "Missing audit_id parameter." })),
        )
            .into_response();
    }

    let Some(cached) = state.get_audit(payload.audit_id.trim()).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "success": false, "error": "Audit session not found. Please run an analysis first." })),
        )
            .into_response();
    };

    let Some(api_key) = get_gemini_api_key() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "success": false,
                "error": "Gemini API key is not configured. Set AICODERISK_GEMINI_API_KEY or GEMINI_API_KEY in Settings > Secrets or environment."
            })),
        )
            .into_response();
    };

    let all_vulns = cached.result.vulnerabilities.clone().unwrap_or_default();
    let language = cached.result.language.as_deref().unwrap_or("python");

    match generate_batch_patch(
        &state.http_client,
        &api_key,
        &cached.code,
        language,
        &all_vulns,
    )
    .await
    {
        Ok(patch) => Json(json!({ "success": true, "patch": patch })).into_response(),
        Err(err) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "success": false, "error": err })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{FindingDisposition, Vulnerability};

    #[tokio::test]
    async fn restore_rehydrates_audit_without_rescan() {
        let state = AppState::new(reqwest::Client::new());

        let sample = AnalysisResponse {
            status: "success".to_string(),
            risk_level: Some("High".to_string()),
            vulnerabilities: Some(vec![Vulnerability {
                vuln_type: "hardcoded sql expressions".to_string(),
                severity: "High".to_string(),
                line_number: 1,
                description: "SQL injection risk".to_string(),
                fix_suggestion: "Use bind parameters".to_string(),
                confidence_score: Some(0.95),
                rule_id: Some("ACR-INJ-001".to_string()),
                name: None,
                category: None,
                cwe_id: Some("CWE-89".to_string()),
                cwe_url: Some("https://cwe.mitre.org/data/definitions/89.html".to_string()),
                attack_mapping: None,
                disposition: Some(FindingDisposition::Confirmed),
                file_path: None,
                column_number: Some(1),
                end_line: Some(1),
                evidence: Some("cursor.execute('SELECT ' + x)".to_string()),
                source_to_sink: None,
                attack_scenario: None,
                impact: None,
                safe_code_example: None,
                references: None,
                limitations: None,
            }]),
            confidence_score: Some(0.95),
            provider: Some("Test Provider".to_string()),
            static_findings_count: Some(1),
            static_findings: None,
            language: Some("Python".to_string()),
            message: None,
            note: None,
            summary: None,
            risk_explanation: None,
            capabilities: None,
            advisory_status: None,
            registry_version: None,
            suppressed_count: None,
            parser_warnings: None,
        };

        let payload = serde_json::to_string(&sample).expect("serialize");
        let resp = htmx_restore_handler(
            State(state.clone()),
            Form(HtmxRestoreForm {
                code: "cursor.execute('SELECT ' + x)".to_string(),
                result_json: payload,
            }),
        )
        .await
        .into_response();

        assert_eq!(resp.status(), StatusCode::OK);
        let cached = state.get_audit("audit_1").await.expect("audit cached");
        assert_eq!(cached.result.risk_level.as_deref(), Some("High"));
        assert_eq!(cached.result.language.as_deref(), Some("Python"));

        let tpl = build_results_template(
            cached.audit_id,
            &cached.result,
            ResultsRenderParams {
                code: &cached.code,
                selected_severity: "ALL",
                selected_cwe: "ALL",
                min_confidence: 0,
                search_query: "",
                active_tab: "cards",
                should_record_history: false,
            },
        );
        assert!(!tpl.should_record_history);
        let html = tpl.render().expect("template renders");
        assert!(html.contains("data-record-history=\"0\""));
        assert!(html.contains("hardcoded sql expressions"));
    }

    #[tokio::test]
    async fn api_analyze_supports_multiple_languages() {
        let state = AppState::new(reqwest::Client::new());

        let resp = api_analyze_handler(
            State(state),
            Json(AnalyzeJsonRequest {
                code: Some("document.body.innerHTML = userInput;".to_string()),
                language: Some("javascript".to_string()),
                file_path: Some("app.js".to_string()),
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn api_analyze_bundle_aggregates_multi_file_findings() {
        let state = AppState::new(reqwest::Client::new());

        let resp = api_analyze_bundle_handler(
            State(state),
            Json(AnalyzeBundleRequest {
                files: vec![
                    CodeFileInput {
                        file_path: "app.py".to_string(),
                        content: "import pickle\npickle.loads(request.data)".to_string(),
                        language: Some("python".to_string()),
                    },
                    CodeFileInput {
                        file_path: ".github/workflows/ci.yml".to_string(),
                        content: "permissions: write-all\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4".to_string(),
                        language: None,
                    },
                ],
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn classic_view_supports_structured_findings_filtering_restore_and_presets() {
        let state = AppState::new(reqwest::Client::new());

        let sample_code = "import hashlib\ndef f(cursor, u, expr):\n    cursor.execute(\"SELECT * FROM users WHERE id=\" + u)\n    eval(expr)\n    return hashlib.md5(u.encode()).hexdigest()\n";
        let resp = htmx_classic_analyze_handler(
            State(state.clone()),
            Form(HtmxAnalyzeForm {
                code: sample_code.to_string(),
                language: Some("python".to_string()),
                file_path: Some("audit_app.py".to_string()),
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);

        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let html = String::from_utf8_lossy(&body_bytes);
        assert!(html.contains("id=\"results-root\""));
        assert!(html.contains("data-record-history=\"1\""));
        assert!(html.contains("id=\"classic-severity-filter\""));
        assert!(html.contains("id=\"classic-cwe-filter\""));
        assert!(html.contains("CWE Reference Legend"));
        assert!(html.contains("data-cwe-trigger"));
        assert!(html.contains("SQL Injection"));
        assert!(html.contains("Raw JSON"));

        let cached = state.get_audit("audit_1").await.expect("cached audit_1");
        let filter_resp = htmx_classic_filter_handler(
            State(state.clone()),
            Query(FilterQuery {
                audit_id: "audit_1".to_string(),
                severity: Some("CRITICAL_HIGH".to_string()),
                cwe: Some("CWE-89".to_string()),
                min_confidence: Some(0),
                q: None,
                tab: Some("cards".to_string()),
            }),
        )
        .await
        .into_response();
        assert_eq!(filter_resp.status(), StatusCode::OK);
        let filtered_bytes = axum::body::to_bytes(filter_resp.into_body(), usize::MAX)
            .await
            .expect("read filtered");
        let filtered_html = String::from_utf8_lossy(&filtered_bytes);
        assert!(filtered_html.contains("value=\"CWE-89\" selected"));
        assert!(filtered_html.contains("value=\"CRITICAL_HIGH\" selected"));

        let restore_payload = serde_json::to_string(&cached.result).expect("serialize");
        let restore_resp = htmx_classic_restore_handler(
            State(state),
            Form(HtmxRestoreForm {
                code: sample_code.to_string(),
                result_json: restore_payload,
            }),
        )
        .await
        .into_response();
        assert_eq!(restore_resp.status(), StatusCode::OK);
        let restore_bytes = axum::body::to_bytes(restore_resp.into_body(), usize::MAX)
            .await
            .expect("read restored");
        let restore_html = String::from_utf8_lossy(&restore_bytes);
        assert!(restore_html.contains("data-record-history=\"0\""));

        let preset_resp = api_preset_handler(Path("sql-injection".to_string())).await;
        assert_eq!(preset_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn htmx_restore_blocks_javascript_urls_and_redacts_secrets() {
        let state = AppState::new(reqwest::Client::new());
        let raw_token = format!("{}{}", "ghp_", "Zx98AbCdEfGhIjKlMnOpQrStUvWxYz123456");
        let payload = serde_json::json!({
            "status": "success",
            "risk_level": "High",
            "vulnerabilities": [{
                "type": "xss",
                "severity": "High",
                "line_number": 1,
                "description": format!("Token {} exposed", raw_token),
                "fix_suggestion": "Remove secret",
                "cwe_id": "CWE-79",
                "cwe_url": "javascript:alert(1)",
                "attack_mapping": [{
                    "technique_id": "T1059",
                    "technique_name": "Scripting",
                    "tactic": "Execution",
                    "description": "d",
                    "relevance_explanation": "r",
                    "mapping_confidence": 0.9,
                    "reference_url": "javascript:alert(2)"
                }]
            }]
        })
        .to_string();

        let resp = htmx_restore_handler(
            State(state.clone()),
            Form(HtmxRestoreForm {
                code: "print('hi')".to_string(),
                result_json: payload,
            }),
        )
        .await
        .into_response();

        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let html = String::from_utf8_lossy(&bytes);
        assert!(!html.contains("javascript:alert"));
        assert!(!html.contains(&raw_token));
        assert!(html.contains("https://cwe.mitre.org/data/definitions/79.html"));
    }
}
