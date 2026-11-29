mod ai_security;
mod analyzer;
mod attack_mapping;
mod bundle;
mod configuration_scanner;
mod cwe;
mod dependencies;
mod detectors;
mod errors;
mod exporter;
mod models;
mod parsers;
mod presets;
#[cfg(test)]
mod regression_tests;
mod remediation;
mod rules;
mod scoring;
mod secrets;
mod static_scanner;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use askama::Template;
use axum::extract::{DefaultBodyLimit, Form, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;
use tower_http::trace::TraceLayer;

use crate::analyzer::{analyze_code_with_context, get_gemini_api_key};
use crate::attack_mapping::ATTACK_METADATA_VERSION;
use crate::bundle::generate_project_zip_buffer;
use crate::cwe::CWE_CATALOG_VERSION;
use crate::exporter::{
    generate_audit_zip, generate_csv_content, generate_executive_html, highlight_matches_html,
};
use crate::models::{
    AnalysisResponse, BanditIssue, CachedAudit, CodeFileInput, ExportMetadata, FindingDisposition,
    PresetSnippet, Vulnerability,
};
use crate::presets::{find_preset_by_id, PRESET_SNIPPETS};
use crate::rules::{all_language_capabilities, RULE_REGISTRY_VERSION};
use crate::scoring::{compute_risk_assessment, deduplicate_findings};

const APP_CSS: &str = include_str!("../static/app.css");
const HTMX_JS: &str = include_str!("../static/htmx.min.js");
const MAX_CACHED_AUDITS: usize = 60;
const MAX_BUNDLE_FILES: usize = 30;

#[derive(Clone)]
struct AppState {
    http_client: reqwest::Client,
    audits: Arc<RwLock<VecDeque<CachedAudit>>>,
    next_id: Arc<AtomicU64>,
}

impl AppState {
    async fn store_audit(&self, code: String, result: AnalysisResponse) -> String {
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

    async fn get_audit(&self, audit_id: &str) -> Option<CachedAudit> {
        let guard = self.audits.read().await;
        guard.iter().rev().find(|a| a.audit_id == audit_id).cloned()
    }
}

#[derive(Clone)]
struct ChartBarView {
    label: String,
    toggle_target: String,
    count: usize,
    percentage: usize,
    weight_points: usize,
    color: &'static str,
    x: usize,
    y: usize,
    height: usize,
    label_x: usize,
    count_y: usize,
    opacity: &'static str,
    is_selected: bool,
    card_class: String,
}

#[derive(Clone)]
struct ConfidencePresetView {
    label: &'static str,
    val: i64,
    is_active: bool,
}

#[derive(Clone)]
struct VulnerabilityView {
    severity: String,
    severity_badge_class: &'static str,
    confidence_pct: Option<i64>,
    highlighted_type: String,
    highlighted_description: String,
    highlighted_fix: String,
    line_number: usize,
    cwe_id: Option<String>,
    cwe_url: Option<String>,
    rule_id: Option<String>,
    disposition_label: String,
    disposition_badge_class: &'static str,
    attack_label: Option<String>,
    attack_url: Option<String>,
    evidence: Option<String>,
    safe_code_example: Option<String>,
    flow_steps: Vec<String>,
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate {
    mode: String,
    presets: &'static [PresetSnippet],
    initial_language: String,
    initial_filename: String,
    initial_code: String,
    initial_lines: Vec<String>,
    initial_line_numbers: Vec<usize>,
    initial_results_html: String,
}

#[derive(Template)]
#[template(path = "editor_fragment.html")]
struct EditorFragmentTemplate {
    language: String,
    filename: String,
    code: String,
    lines_count: usize,
    line_numbers: Vec<usize>,
    preset_name: String,
    preset_description: String,
}

#[derive(Template)]
#[template(path = "classic_results.html")]
struct ClassicResultsTemplate {
    audit_id: String,
    raw_json_pretty: String,
}

#[derive(Template)]
#[template(path = "results.html")]
struct ResultsTemplate {
    error_message: Option<String>,
    has_result: bool,
    audit_id: String,
    should_record_history: bool,
    risk_level: String,
    risk_banner_class: String,
    risk_explanation: Option<String>,
    confidence_pct: i64,
    total_vuln_count: usize,
    filtered_vuln_count: usize,
    filtered_count_label: String,
    confidence_qualified_count: usize,
    total_risk_points: usize,
    max_chart_count: usize,
    provider: String,
    language_label: String,
    note: Option<String>,
    advisory_status: Option<String>,
    parser_warnings: Vec<String>,
    selected_severity: String,
    selected_severity_label: String,
    min_confidence: i64,
    search_query: String,
    search_query_encoded: String,
    active_tab: String,
    is_filtered: bool,
    static_findings_count: usize,
    static_findings: Vec<BanditIssue>,
    chart_bars: Vec<ChartBarView>,
    confidence_presets: Vec<ConfidencePresetView>,
    filtered_vulns: Vec<VulnerabilityView>,
    raw_json_pretty: String,
    raw_json_escaped: String,
    raw_json_compact: String,
}

impl ResultsTemplate {
    fn empty() -> Self {
        Self {
            error_message: None,
            has_result: false,
            audit_id: String::new(),
            should_record_history: false,
            risk_level: String::new(),
            risk_banner_class: String::new(),
            risk_explanation: None,
            confidence_pct: 0,
            total_vuln_count: 0,
            filtered_vuln_count: 0,
            filtered_count_label: "0".to_string(),
            confidence_qualified_count: 0,
            total_risk_points: 0,
            max_chart_count: 1,
            provider: String::new(),
            language_label: String::new(),
            note: None,
            advisory_status: None,
            parser_warnings: Vec::new(),
            selected_severity: "ALL".to_string(),
            selected_severity_label: "All Severities".to_string(),
            min_confidence: 0,
            search_query: String::new(),
            search_query_encoded: String::new(),
            active_tab: "cards".to_string(),
            is_filtered: false,
            static_findings_count: 0,
            static_findings: Vec::new(),
            chart_bars: Vec::new(),
            confidence_presets: Vec::new(),
            filtered_vulns: Vec::new(),
            raw_json_pretty: String::new(),
            raw_json_escaped: String::new(),
            raw_json_compact: String::new(),
        }
    }

    fn error(msg: String) -> Self {
        let mut tpl = Self::empty();
        tpl.error_message = Some(msg);
        tpl
    }
}

fn language_filename_for_slug(slug: &str) -> &'static str {
    match slug {
        "javascript" => "source.js",
        "typescript" => "source.ts",
        "rust" => "source.rs",
        "go" => "source.go",
        "java" => "Main.java",
        "php" => "source.php",
        "cpp" => "source.cpp",
        "csharp" => "Program.cs",
        "ruby" => "app.rb",
        "bash" => "deploy.sh",
        "sql" => "query.sql",
        "dependencies" => "requirements.txt",
        "cicd" => ".github/workflows/ci.yml",
        "ai-security" => "llm_agent.py",
        _ => "source.py",
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push_str("%20"),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn finding_confidence_pct(v: &Vulnerability, global_conf: Option<f64>) -> i64 {
    let score = v.confidence_score.or(global_conf).unwrap_or(1.0);
    (score * 100.0).round() as i64
}

fn normalize_severity_filter(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical_high" | "critical+high" | "critical,high" => "CRITICAL_HIGH",
        "critical" => "Critical",
        "high" => "High",
        "medium" => "Medium",
        "low" => "Low",
        _ => "ALL",
    }
}

fn severity_filter_label(normalized: &str) -> &'static str {
    match normalized {
        "CRITICAL_HIGH" => "Critical & High",
        "Critical" => "Critical",
        "High" => "High",
        "Medium" => "Medium",
        "Low" => "Low",
        _ => "All Severities",
    }
}

fn filter_vulnerabilities(
    vulns: &[Vulnerability],
    global_conf: Option<f64>,
    severity_filter: &str,
    min_confidence: i64,
    query: &str,
) -> (Vec<Vulnerability>, usize) {
    let q_lower = query.trim().to_ascii_lowercase();
    let sev_norm = normalize_severity_filter(severity_filter);

    let mut confidence_qualified = 0usize;
    let mut filtered = Vec::new();

    for v in vulns {
        let score_pct = finding_confidence_pct(v, global_conf);
        if score_pct < min_confidence {
            continue;
        }
        confidence_qualified += 1;

        let v_sev_lower = v.severity.to_ascii_lowercase();
        let sev_matches = match sev_norm {
            "ALL" => true,
            "CRITICAL_HIGH" => v_sev_lower == "critical" || v_sev_lower == "high",
            other => v_sev_lower == other.to_ascii_lowercase(),
        };
        if !sev_matches {
            continue;
        }

        if !q_lower.is_empty() {
            let matches_type = v.vuln_type.to_ascii_lowercase().contains(&q_lower);
            let matches_desc = v.description.to_ascii_lowercase().contains(&q_lower);
            let matches_fix = v.fix_suggestion.to_ascii_lowercase().contains(&q_lower);
            let matches_cwe = v
                .cwe_id
                .as_deref()
                .map(|c| c.to_ascii_lowercase().contains(&q_lower))
                .unwrap_or(false);
            let matches_rule = v
                .rule_id
                .as_deref()
                .map(|r| r.to_ascii_lowercase().contains(&q_lower))
                .unwrap_or(false);
            let matches_line = v.line_number.to_string().contains(&q_lower);
            if !(matches_type
                || matches_desc
                || matches_fix
                || matches_cwe
                || matches_rule
                || matches_line)
            {
                continue;
            }
        }

        filtered.push(v.clone());
    }

    (filtered, confidence_qualified)
}

fn build_results_template(
    audit_id: String,
    result: &AnalysisResponse,
    selected_severity: &str,
    min_confidence: i64,
    search_query: &str,
    active_tab: &str,
    should_record_history: bool,
) -> ResultsTemplate {
    let selected_severity = normalize_severity_filter(selected_severity);
    let selected_severity_label = severity_filter_label(selected_severity);
    let all_vulns = result.vulnerabilities.as_deref().unwrap_or(&[]);
    let total_vuln_count = all_vulns.len();
    let (filtered_raw, confidence_qualified_count) = filter_vulnerabilities(
        all_vulns,
        result.confidence_score,
        selected_severity,
        min_confidence,
        search_query,
    );

    let mut counts = [0usize; 4]; // Critical, High, Medium, Low
    for v in all_vulns {
        if finding_confidence_pct(v, result.confidence_score) < min_confidence {
            continue;
        }
        match v.severity.to_ascii_lowercase().as_str() {
            "critical" => counts[0] += 1,
            "high" => counts[1] += 1,
            "medium" => counts[2] += 1,
            "low" | "info" | "informational" => counts[3] += 1,
            _ => counts[2] += 1,
        }
    }

    let max_chart_count = counts.iter().copied().max().unwrap_or(1).max(1);
    let specs: [(&str, &str, usize, usize); 4] = [
        ("Critical", "#f43f5e", 4, 60),
        ("High", "#ef4444", 3, 156),
        ("Medium", "#f59e0b", 2, 252),
        ("Low", "#10b981", 1, 348),
    ];

    let mut total_risk_points = 0usize;
    let mut chart_bars = Vec::with_capacity(4);
    for (i, (label, color, weight, x)) in specs.iter().enumerate() {
        let count = counts[i];
        let weight_points = count * weight;
        total_risk_points += weight_points;
        let percentage = if confidence_qualified_count == 0 {
            0
        } else {
            ((count as f64 / confidence_qualified_count as f64) * 100.0).round() as usize
        };
        let height = if count == 0 {
            2
        } else {
            ((count as f64 / max_chart_count as f64) * 76.0)
                .round()
                .max(6.0) as usize
        };
        let y = 96usize.saturating_sub(height);
        let count_y = y.saturating_sub(5).max(12);
        let is_selected = match selected_severity {
            "CRITICAL_HIGH" => {
                label.eq_ignore_ascii_case("Critical") || label.eq_ignore_ascii_case("High")
            }
            other => other.eq_ignore_ascii_case(label),
        };
        let is_dimmed = selected_severity != "ALL" && !is_selected;
        let toggle_target = if is_selected && selected_severity != "CRITICAL_HIGH" {
            "ALL".to_string()
        } else {
            (*label).to_string()
        };

        let card_class = if is_selected {
            "border-cyan-400 ring-1 ring-cyan-400/30 bg-slate-800/90".to_string()
        } else {
            "border-slate-800 bg-slate-950/50 hover:border-slate-600".to_string()
        };

        chart_bars.push(ChartBarView {
            label: (*label).to_string(),
            toggle_target,
            count,
            percentage,
            weight_points,
            color,
            x: *x,
            y,
            height,
            label_x: x + 28,
            count_y,
            opacity: if is_dimmed { "0.35" } else { "1" },
            is_selected,
            card_class,
        });
    }

    let filtered_vulns: Vec<VulnerabilityView> = filtered_raw
        .iter()
        .map(|v| {
            let severity_badge_class = match v.severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => "bg-rose-500/15 text-rose-400 border-rose-500/30",
                "medium" => "bg-amber-500/15 text-amber-400 border-amber-500/30",
                "low" => "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
                _ => "bg-slate-500/15 text-slate-400 border-slate-500/30",
            };
            let disp = v.disposition.unwrap_or(FindingDisposition::Probable);
            let disposition_badge_class = match disp {
                FindingDisposition::Confirmed => "text-rose-300 border-rose-500/30 bg-rose-500/10",
                FindingDisposition::Probable => {
                    "text-amber-300 border-amber-500/30 bg-amber-500/10"
                }
                FindingDisposition::Informational => {
                    "text-cyan-300 border-cyan-500/30 bg-cyan-500/10"
                }
                FindingDisposition::Suppressed => "text-slate-400 border-slate-700 bg-slate-900",
            };
            let first_attack = v.attack_mapping.as_ref().and_then(|list| list.first());
            let attack_label = first_attack.map(|m| format!("{} · {}", m.technique_id, m.tactic));
            let attack_url = first_attack.map(|m| m.reference_url.clone());
            let flow_steps = v
                .source_to_sink
                .as_ref()
                .map(|s| s.flow_steps.clone())
                .unwrap_or_default();

            VulnerabilityView {
                severity: v.severity.clone(),
                severity_badge_class,
                confidence_pct: Some(finding_confidence_pct(v, result.confidence_score)),
                highlighted_type: highlight_matches_html(&v.vuln_type, search_query),
                highlighted_description: highlight_matches_html(&v.description, search_query),
                highlighted_fix: highlight_matches_html(&v.fix_suggestion, search_query),
                line_number: v.line_number,
                cwe_id: v.cwe_id.clone(),
                cwe_url: v.cwe_url.clone(),
                rule_id: v.rule_id.clone(),
                disposition_label: disp.as_label().to_string(),
                disposition_badge_class,
                attack_label,
                attack_url,
                evidence: v.evidence.clone(),
                safe_code_example: v.safe_code_example.clone(),
                flow_steps,
            }
        })
        .collect();

    let is_filtered =
        selected_severity != "ALL" || min_confidence > 0 || !search_query.trim().is_empty();
    let filtered_vuln_count = filtered_vulns.len();
    let filtered_count_label = if is_filtered {
        format!("{}/{}", filtered_vuln_count, total_vuln_count)
    } else {
        total_vuln_count.to_string()
    };

    let risk_level = result
        .risk_level
        .clone()
        .unwrap_or_else(|| "Unknown".to_string());
    let risk_banner_class = match risk_level.to_ascii_lowercase().as_str() {
        "high" | "critical" => "bg-rose-950/40 border-rose-500/40 text-rose-300",
        "medium" => "bg-amber-950/40 border-amber-500/40 text-amber-300",
        "low" => "bg-emerald-950/40 border-emerald-500/40 text-emerald-300",
        _ => "bg-slate-900 border-slate-700 text-slate-300",
    };

    let confidence_presets = vec![
        ConfidencePresetView {
            label: "All (0%)",
            val: 0,
            is_active: min_confidence == 0,
        },
        ConfidencePresetView {
            label: ">= 70%",
            val: 70,
            is_active: min_confidence == 70,
        },
        ConfidencePresetView {
            label: ">= 85%",
            val: 85,
            is_active: min_confidence == 85,
        },
        ConfidencePresetView {
            label: ">= 95% High",
            val: 95,
            is_active: min_confidence == 95,
        },
    ];

    let raw_json_pretty = serde_json::to_string_pretty(result).unwrap_or_else(|_| "{}".to_string());
    let raw_json_compact = serde_json::to_string(result).unwrap_or_else(|_| "{}".to_string());
    let static_findings = result.static_findings.clone().unwrap_or_default();

    ResultsTemplate {
        error_message: None,
        has_result: true,
        audit_id,
        should_record_history,
        risk_level,
        risk_banner_class: risk_banner_class.to_string(),
        risk_explanation: result.risk_explanation.clone(),
        confidence_pct: result
            .confidence_score
            .map(|c| (c * 100.0).round() as i64)
            .unwrap_or(0),
        total_vuln_count,
        filtered_vuln_count,
        filtered_count_label,
        confidence_qualified_count,
        total_risk_points,
        max_chart_count,
        provider: result
            .provider
            .clone()
            .unwrap_or_else(|| "AICodeRisk V2 Rust Engine".to_string()),
        language_label: result
            .language
            .clone()
            .unwrap_or_else(|| "Multi-Language".to_string()),
        note: result.note.clone(),
        advisory_status: result.advisory_status.clone(),
        parser_warnings: result.parser_warnings.clone().unwrap_or_default(),
        selected_severity: selected_severity.to_string(),
        selected_severity_label: selected_severity_label.to_string(),
        min_confidence,
        search_query: search_query.to_string(),
        search_query_encoded: percent_encode(search_query),
        active_tab: active_tab.to_string(),
        is_filtered,
        static_findings_count: static_findings.len(),
        static_findings,
        chart_bars,
        confidence_presets,
        filtered_vulns,
        raw_json_escaped: raw_json_pretty.clone(),
        raw_json_pretty,
        raw_json_compact,
    }
}

#[derive(Deserialize)]
struct IndexQuery {
    mode: Option<String>,
}

async fn index_handler(Query(params): Query<IndexQuery>) -> impl IntoResponse {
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
    };

    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Template render error: {}", err),
        )
            .into_response(),
    }
}

async fn static_app_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)
}

async fn static_htmx_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        HTMX_JS,
    )
}

async fn health_handler() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "AICodeRisk V2 Security Analyzer (Rust)",
        "registry_version": RULE_REGISTRY_VERSION,
        "cwe_catalog": CWE_CATALOG_VERSION,
        "attack_metadata": ATTACK_METADATA_VERSION,
        "hasApiKey": get_gemini_api_key().is_some(),
    }))
}

async fn capabilities_handler() -> impl IntoResponse {
    Json(json!({
        "registry_version": RULE_REGISTRY_VERSION,
        "cwe_catalog_version": CWE_CATALOG_VERSION,
        "cwe_count": cwe::all_cwes().len(),
        "attack_version": ATTACK_METADATA_VERSION,
        "languages": all_language_capabilities(),
    }))
}

#[derive(Deserialize)]
struct AnalyzeJsonRequest {
    code: Option<String>,
    language: Option<String>,
    file_path: Option<String>,
}

async fn api_analyze_handler(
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
struct AnalyzeBundleRequest {
    files: Vec<CodeFileInput>,
}

async fn api_analyze_bundle_handler(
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
        provider: Some("AICodeRisk V2 Multi-File Rust Security Engine".to_string()),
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
struct HtmxAnalyzeForm {
    code: String,
    language: Option<String>,
    file_path: Option<String>,
}

async fn htmx_analyze_handler(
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

    let audit_id = state.store_audit(form.code, result.clone()).await;
    let tpl = build_results_template(audit_id, &result, "ALL", 0, "", "cards", true);
    Html(tpl.render().unwrap_or_default()).into_response()
}

#[derive(Deserialize)]
struct HtmxRestoreForm {
    code: String,
    result_json: String,
}

async fn htmx_restore_handler(
    State(state): State<AppState>,
    Form(form): Form<HtmxRestoreForm>,
) -> impl IntoResponse {
    if form.code.trim().is_empty() {
        let html = ResultsTemplate::error("Saved scan contains empty source code.".to_string())
            .render()
            .unwrap_or_default();
        return Html(html).into_response();
    }

    let parsed_result: AnalysisResponse = match serde_json::from_str(&form.result_json) {
        Ok(res) => res,
        Err(_) => {
            let html = ResultsTemplate::error(
                "Could not restore saved scan report: malformed payload.".to_string(),
            )
            .render()
            .unwrap_or_default();
            return Html(html).into_response();
        }
    };

    let audit_id = state.store_audit(form.code, parsed_result.clone()).await;
    let tpl = build_results_template(audit_id, &parsed_result, "ALL", 0, "", "cards", false);
    Html(tpl.render().unwrap_or_default()).into_response()
}

async fn htmx_classic_analyze_handler(
    State(state): State<AppState>,
    Form(form): Form<HtmxAnalyzeForm>,
) -> impl IntoResponse {
    if form.code.trim().is_empty() {
        return Html(
            r#"<pre class="bg-rose-50 p-4 rounded-lg font-mono text-xs border border-rose-300 text-rose-700">Error: Please provide some source code to analyze.</pre>"#,
        )
        .into_response();
    }

    let result = analyze_code_with_context(
        &state.http_client,
        &form.code,
        form.language.as_deref(),
        form.file_path.as_deref().filter(|s| !s.trim().is_empty()),
    )
    .await;
    let raw_json_pretty =
        serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_string());
    let audit_id = state.store_audit(form.code, result).await;

    let tpl = ClassicResultsTemplate {
        audit_id,
        raw_json_pretty,
    };
    Html(tpl.render().unwrap_or_default()).into_response()
}

async fn htmx_preset_handler(Path(id): Path<String>) -> impl IntoResponse {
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

#[derive(Deserialize)]
struct FilterQuery {
    audit_id: String,
    severity: Option<String>,
    min_confidence: Option<i64>,
    q: Option<String>,
    tab: Option<String>,
}

async fn htmx_filter_handler(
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
    let min_conf = params.min_confidence.unwrap_or(0).clamp(0, 100);
    let q = params.q.as_deref().unwrap_or("");
    let tab = params.tab.as_deref().unwrap_or("cards");

    let tpl = build_results_template(
        cached.audit_id,
        &cached.result,
        severity,
        min_conf,
        q,
        tab,
        false,
    );
    Html(tpl.render().unwrap_or_default())
}

#[derive(Deserialize)]
struct ExportQuery {
    audit_id: String,
    severity: Option<String>,
    min_confidence: Option<i64>,
    q: Option<String>,
    scope: Option<String>,
}

async fn export_handler(
    State(state): State<AppState>,
    Path(format): Path<String>,
    Query(params): Query<ExportQuery>,
) -> Response {
    let Some(cached) = state.get_audit(&params.audit_id).await else {
        return (
            StatusCode::NOT_FOUND,
            "Audit session not found. Please run an analysis first.",
        )
            .into_response();
    };

    let all_vulns = cached.result.vulnerabilities.clone().unwrap_or_default();
    let severity = params.severity.as_deref().unwrap_or("ALL");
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
                        format!("attachment; filename=\"aicoderisk-findings-{}.csv\"", ts),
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
                        format!("attachment; filename=\"aicoderisk-audit-{}.json\"", ts),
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
                            "attachment; filename=\"aicoderisk-audit-bundle-{}.zip\"",
                            ts
                        ),
                    ),
                ],
                bytes,
            )
                .into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        },
        _ => (StatusCode::BAD_REQUEST, "Unsupported export format").into_response(),
    }
}

async fn download_project_zip_handler() -> Response {
    match generate_project_zip_buffer() {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/zip".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"ai-code-risk-analyzer.zip\"".to_string(),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    }
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ai_code_risk_analyzer=info,tower_http=info".into()),
        )
        .init();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);

    let state = AppState {
        http_client: reqwest::Client::new(),
        audits: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_CACHED_AUDITS))),
        next_id: Arc::new(AtomicU64::new(1)),
    };

    let app = Router::new()
        .route("/", get(index_handler))
        .route("/static/app.css", get(static_app_css))
        .route("/static/htmx.min.js", get(static_htmx_js))
        .route("/api/health", get(health_handler))
        .route("/api/capabilities", get(capabilities_handler))
        .route("/api/analyze", post(api_analyze_handler))
        .route("/api/analyze-bundle", post(api_analyze_bundle_handler))
        .route("/analyze", post(api_analyze_handler))
        .route("/htmx/analyze", post(htmx_analyze_handler))
        .route("/htmx/restore", post(htmx_restore_handler))
        .route("/htmx/classic-analyze", post(htmx_classic_analyze_handler))
        .route("/htmx/preset/:id", get(htmx_preset_handler))
        .route("/htmx/filter", get(htmx_filter_handler))
        .route("/api/export/:format", get(export_handler))
        .route(
            "/api/download-project-zip",
            get(download_project_zip_handler),
        )
        .route("/download/project.zip", get(download_project_zip_handler))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    tracing::info!(
        "AICodeRisk V2 Rust Security Server listening on http://{}",
        addr
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind port");
    axum::serve(listener, app)
        .await
        .expect("Axum server exited unexpectedly");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn restore_rehydrates_audit_without_rescan() {
        let state = AppState {
            http_client: reqwest::Client::new(),
            audits: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_CACHED_AUDITS))),
            next_id: Arc::new(AtomicU64::new(1)),
        };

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
            "ALL",
            0,
            "",
            "cards",
            false,
        );
        assert!(!tpl.should_record_history);
        let html = tpl.render().expect("template renders");
        assert!(html.contains("data-record-history=\"0\""));
        assert!(html.contains("hardcoded sql expressions"));
    }

    #[tokio::test]
    async fn api_analyze_supports_multiple_languages() {
        let state = AppState {
            http_client: reqwest::Client::new(),
            audits: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_CACHED_AUDITS))),
            next_id: Arc::new(AtomicU64::new(1)),
        };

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
        let state = AppState {
            http_client: reqwest::Client::new(),
            audits: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_CACHED_AUDITS))),
            next_id: Arc::new(AtomicU64::new(1)),
        };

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

    #[test]
    fn severity_dropdown_filters_critical_and_high_cleanly() {
        let make_vuln = |sev: &str, line: usize| Vulnerability {
            vuln_type: format!("{}_issue", sev.to_ascii_lowercase()),
            severity: sev.to_string(),
            line_number: line,
            description: format!("{} finding", sev),
            fix_suggestion: "Fix it".to_string(),
            confidence_score: Some(0.9),
            rule_id: None,
            name: None,
            category: None,
            cwe_id: Some("CWE-89".to_string()),
            cwe_url: None,
            attack_mapping: None,
            disposition: Some(FindingDisposition::Confirmed),
            file_path: None,
            column_number: None,
            end_line: None,
            evidence: None,
            source_to_sink: None,
            attack_scenario: None,
            impact: None,
            safe_code_example: None,
            references: None,
            limitations: None,
        };

        let sample = AnalysisResponse {
            status: "success".to_string(),
            risk_level: Some("High".to_string()),
            vulnerabilities: Some(vec![
                make_vuln("Critical", 1),
                make_vuln("High", 2),
                make_vuln("Medium", 3),
                make_vuln("Low", 4),
            ]),
            confidence_score: Some(0.9),
            provider: Some("Test Engine".to_string()),
            static_findings_count: Some(4),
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

        let (crit_high, qualified) = filter_vulnerabilities(
            sample.vulnerabilities.as_deref().unwrap(),
            sample.confidence_score,
            "CRITICAL_HIGH",
            0,
            "",
        );
        assert_eq!(qualified, 4);
        assert_eq!(crit_high.len(), 2);
        assert!(crit_high
            .iter()
            .all(|v| v.severity == "Critical" || v.severity == "High"));

        let (crit_only, _) = filter_vulnerabilities(
            sample.vulnerabilities.as_deref().unwrap(),
            sample.confidence_score,
            "Critical",
            0,
            "",
        );
        assert_eq!(crit_only.len(), 1);
        assert_eq!(crit_only[0].severity, "Critical");

        let tpl = build_results_template(
            "audit_99".to_string(),
            &sample,
            "CRITICAL_HIGH",
            0,
            "",
            "cards",
            false,
        );
        let html = tpl.render().expect("template renders");
        assert!(html.contains("id=\"severity-filter\""));
        assert!(html.contains("value=\"CRITICAL_HIGH\" selected"));
        assert!(html.contains("Critical &amp; High Severity"));
        assert!(html.contains("(2 of 4 shown)"));
    }
}
