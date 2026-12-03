mod ai_security;
mod analyzer;
mod attack_mapping;
mod bundle;
mod config;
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
const FIREBASE_CLIENT_JS: &str = include_str!("../static/firebase-client.js");
const RISK_HEATMAP_3D_JS: &str = include_str!("../static/risk-heatmap-3d.js");
const RISK_TRENDLINE_JS: &str = include_str!("../static/risk-trendline.js");
const FIREBASE_RUNTIME_CONFIG_FILE: &str = config::FIREBASE_RUNTIME_CONFIG_FILE;
const LOGO_PNG: &[u8] = include_bytes!("../static/logo.png");
const FAVICON_32_PNG: &[u8] = include_bytes!("../static/favicon-32.png");
const APPLE_TOUCH_ICON_PNG: &[u8] = include_bytes!("../static/apple-touch-icon.png");
const FAVICON_ICO: &[u8] = include_bytes!("../favicon.ico");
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
struct CweFilterOption {
    id: String,
    short_name: String,
    description: String,
    url: Option<String>,
    count: usize,
    is_selected: bool,
    toggle_target: String,
    chip_class: String,
    light_chip_class: String,
}

#[derive(Clone, serde::Serialize)]
struct HeatmapBucketView {
    index: usize,
    start_line: usize,
    end_line: usize,
    line_range_label: String,
    finding_count: usize,
    risk_score: usize,
    critical_count: usize,
    high_count: usize,
    medium_count: usize,
    low_count: usize,
    dominant_severity: String,
    focus_line: usize,
    heat_intensity: usize,
    bar_height_pct: usize,
    dark_cell_class: &'static str,
    light_cell_class: &'static str,
    tooltip_text: String,
    sample_types_label: String,
    sample_types: Vec<String>,
}

#[derive(Clone, serde::Serialize)]
struct HeatmapSummary {
    total_code_lines: usize,
    mid_line: usize,
    affected_lines_count: usize,
    hotspot_line: Option<usize>,
    hotspot_score: usize,
    hotspot_range_label: String,
    file_level_count: usize,
    density_pct: usize,
    max_bucket_score: usize,
    buckets: Vec<HeatmapBucketView>,
}

impl HeatmapSummary {
    fn empty() -> Self {
        Self {
            total_code_lines: 1,
            mid_line: 1,
            affected_lines_count: 0,
            hotspot_line: None,
            hotspot_score: 0,
            hotspot_range_label: String::new(),
            file_level_count: 0,
            density_pct: 0,
            max_bucket_score: 0,
            buckets: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct VulnerabilityView {
    severity: String,
    severity_badge_class: &'static str,
    light_severity_badge_class: &'static str,
    confidence_pct: Option<i64>,
    highlighted_type: String,
    highlighted_description: String,
    highlighted_fix: String,
    line_number: usize,
    cwe_id: Option<String>,
    cwe_name: Option<String>,
    cwe_description: Option<String>,
    cwe_url: Option<String>,
    rule_id: Option<String>,
    disposition_label: String,
    disposition_badge_class: &'static str,
    light_disposition_badge_class: &'static str,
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
    r: ResultsTemplate,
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
    light_risk_banner_class: String,
    risk_explanation: Option<String>,
    confidence_pct: i64,
    total_vuln_count: usize,
    filtered_vuln_count: usize,
    filtered_count_label: String,
    confidence_qualified_count: usize,
    total_risk_points: usize,
    session_risk_points: usize,
    current_risk_score: usize,
    max_chart_count: usize,
    provider: String,
    language_label: String,
    note: Option<String>,
    advisory_status: Option<String>,
    parser_warnings: Vec<String>,
    selected_severity: String,
    selected_severity_label: String,
    selected_cwe: String,
    selected_cwe_label: String,
    selected_cwe_encoded: String,
    min_confidence: i64,
    search_query: String,
    search_query_encoded: String,
    active_tab: String,
    is_filtered: bool,
    cwe_options: Vec<CweFilterOption>,
    static_findings_count: usize,
    static_findings: Vec<BanditIssue>,
    chart_bars: Vec<ChartBarView>,
    heatmap: HeatmapSummary,
    heatmap_json: String,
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
            light_risk_banner_class: String::new(),
            risk_explanation: None,
            confidence_pct: 0,
            total_vuln_count: 0,
            filtered_vuln_count: 0,
            filtered_count_label: "0".to_string(),
            confidence_qualified_count: 0,
            total_risk_points: 0,
            session_risk_points: 0,
            current_risk_score: 0,
            max_chart_count: 1,
            provider: String::new(),
            language_label: String::new(),
            note: None,
            advisory_status: None,
            parser_warnings: Vec::new(),
            selected_severity: "ALL".to_string(),
            selected_severity_label: "All Severities".to_string(),
            selected_cwe: "ALL".to_string(),
            selected_cwe_label: "All CWEs".to_string(),
            selected_cwe_encoded: "ALL".to_string(),
            min_confidence: 0,
            search_query: String::new(),
            search_query_encoded: String::new(),
            active_tab: "cards".to_string(),
            is_filtered: false,
            cwe_options: Vec::new(),
            static_findings_count: 0,
            static_findings: Vec::new(),
            chart_bars: Vec::new(),
            heatmap: HeatmapSummary::empty(),
            heatmap_json: "{}".to_string(),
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

fn normalize_cwe_filter(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.is_empty() || trimmed == "ALL" {
        "ALL".to_string()
    } else if trimmed == "UNSPECIFIED" {
        "UNSPECIFIED".to_string()
    } else {
        trimmed
    }
}

fn cwe_numeric_sort_key(cwe_id: &str) -> (u8, u32, String) {
    if let Some(rest) = cwe_id.strip_prefix("CWE-") {
        if let Ok(num) = rest.parse::<u32>() {
            return (0, num, cwe_id.to_string());
        }
    }
    if cwe_id == "UNSPECIFIED" {
        return (2, u32::MAX, cwe_id.to_string());
    }
    (1, u32::MAX, cwe_id.to_string())
}

fn filter_vulnerabilities(
    vulns: &[Vulnerability],
    global_conf: Option<f64>,
    severity_filter: &str,
    cwe_filter: &str,
    min_confidence: i64,
    query: &str,
) -> (Vec<Vulnerability>, usize) {
    let q_lower = query.trim().to_ascii_lowercase();
    let sev_norm = normalize_severity_filter(severity_filter);
    let cwe_norm = normalize_cwe_filter(cwe_filter);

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

        if cwe_norm != "ALL" {
            let v_cwe = v
                .cwe_id
                .as_deref()
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| "UNSPECIFIED".to_string());
            if v_cwe != cwe_norm {
                continue;
            }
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

fn severity_risk_weight(severity: &str) -> usize {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" | "info" | "informational" => 1,
        _ => 2,
    }
}

fn compute_session_risk_score(vulns: &[Vulnerability]) -> (usize, usize) {
    let mut risk_points = 0usize;
    for v in vulns {
        if v.disposition == Some(FindingDisposition::Suppressed) {
            continue;
        }
        risk_points += severity_risk_weight(&v.severity);
    }
    let risk_score = if risk_points == 0 {
        0
    } else {
        (100.0 * (1.0 - (-(risk_points as f64) / 16.0).exp()))
            .round()
            .clamp(4.0, 100.0) as usize
    };
    (risk_points, risk_score)
}

fn build_line_heatmap(code: &str, vulns: &[Vulnerability]) -> (HeatmapSummary, String) {
    let code_lines = code.lines().count();
    let max_vuln_line = vulns
        .iter()
        .map(|v| v.end_line.unwrap_or(v.line_number).max(v.line_number))
        .max()
        .unwrap_or(0);
    let total_code_lines = code_lines.max(max_vuln_line).max(1);
    let mid_line = (total_code_lines / 2).max(1);

    let bucket_count = total_code_lines.min(48);

    #[derive(Default)]
    struct RawBucket {
        start_line: usize,
        end_line: usize,
        finding_count: usize,
        risk_score: usize,
        critical_count: usize,
        high_count: usize,
        medium_count: usize,
        low_count: usize,
        best_focus_line: usize,
        best_focus_weight: usize,
        sample_types: Vec<String>,
    }

    let mut raw_buckets: Vec<RawBucket> = (0..bucket_count)
        .map(|i| {
            let start_line = ((i * total_code_lines) / bucket_count) + 1;
            let end_line = (((i + 1) * total_code_lines) / bucket_count)
                .max(start_line)
                .min(total_code_lines);
            RawBucket {
                start_line,
                end_line,
                best_focus_line: start_line,
                ..Default::default()
            }
        })
        .collect();

    let mut affected_lines = std::collections::BTreeSet::new();
    let mut per_line_scores: std::collections::BTreeMap<usize, usize> =
        std::collections::BTreeMap::new();
    let mut file_level_count = 0usize;

    for v in vulns {
        if v.line_number == 0 {
            file_level_count += 1;
            continue;
        }
        let clamped_line = v.line_number.clamp(1, total_code_lines);
        let weight = severity_risk_weight(&v.severity);
        affected_lines.insert(clamped_line);
        *per_line_scores.entry(clamped_line).or_insert(0) += weight;

        let bucket_idx = raw_buckets
            .iter()
            .position(|b| clamped_line >= b.start_line && clamped_line <= b.end_line)
            .unwrap_or_else(|| raw_buckets.len().saturating_sub(1));

        let b = &mut raw_buckets[bucket_idx];
        b.finding_count += 1;
        b.risk_score += weight;
        match v.severity.trim().to_ascii_lowercase().as_str() {
            "critical" => b.critical_count += 1,
            "high" => b.high_count += 1,
            "medium" => b.medium_count += 1,
            _ => b.low_count += 1,
        }
        if weight > b.best_focus_weight
            || (weight == b.best_focus_weight && clamped_line < b.best_focus_line)
        {
            b.best_focus_weight = weight;
            b.best_focus_line = clamped_line;
        }
        if b.sample_types.len() < 3 && !b.sample_types.iter().any(|t| t == &v.vuln_type) {
            b.sample_types.push(v.vuln_type.clone());
        }
    }

    let max_bucket_score = raw_buckets.iter().map(|b| b.risk_score).max().unwrap_or(0);
    let mut hotspot_line = None;
    let mut hotspot_score = 0usize;
    for (line, score) in &per_line_scores {
        if *score > hotspot_score {
            hotspot_score = *score;
            hotspot_line = Some(*line);
        }
    }

    let hotspot_range_label = if let Some(hl) = hotspot_line {
        format!("Line {}", hl)
    } else {
        "None".to_string()
    };

    let buckets: Vec<HeatmapBucketView> = raw_buckets
        .into_iter()
        .enumerate()
        .map(|(index, b)| {
            let line_range_label = if b.start_line == b.end_line {
                format!("L{}", b.start_line)
            } else {
                format!("L{}–{}", b.start_line, b.end_line)
            };
            let full_range_label = if b.start_line == b.end_line {
                format!("Line {}", b.start_line)
            } else {
                format!("Lines {}–{}", b.start_line, b.end_line)
            };

            let (
                heat_intensity,
                bar_height_pct,
                dominant_severity,
                dark_cell_class,
                light_cell_class,
            ) = if b.finding_count == 0 {
                (
                    0,
                    14,
                    "Clean".to_string(),
                    "bg-slate-800/75 border-slate-700/50 hover:border-slate-500",
                    "bg-slate-100 border-slate-200 hover:border-slate-400",
                )
            } else {
                let intensity = ((b.risk_score as f64 / max_bucket_score.max(1) as f64) * 100.0)
                    .round()
                    .clamp(15.0, 100.0) as usize;
                let height_pct = 28 + ((intensity * 72) / 100);
                let dom = if b.critical_count > 0 {
                    "Critical"
                } else if b.high_count > 0 {
                    "High"
                } else if b.medium_count > 0 {
                    "Medium"
                } else {
                    "Low"
                };

                let (dark_cls, light_cls) =
                    if b.critical_count > 0 || (intensity >= 80 && b.high_count > 0) {
                        (
                            "bg-rose-500 border-rose-300 hover:border-white",
                            "bg-rose-500 border-rose-700 hover:border-rose-900",
                        )
                    } else if b.high_count > 0 || intensity >= 56 {
                        (
                            "bg-orange-500/80 border-orange-400/90 hover:border-orange-200",
                            "bg-orange-400 border-orange-500 hover:border-orange-700",
                        )
                    } else if b.medium_count > 0 || intensity >= 26 {
                        (
                            "bg-amber-500/65 border-amber-400/80 hover:border-amber-300",
                            "bg-amber-300 border-amber-500 hover:border-amber-700",
                        )
                    } else {
                        (
                            "bg-emerald-500/45 border-emerald-400/60 hover:border-emerald-300",
                            "bg-emerald-200 border-emerald-400 hover:border-emerald-600",
                        )
                    };

                (intensity, height_pct, dom.to_string(), dark_cls, light_cls)
            };

            let sample_types_label = if b.sample_types.is_empty() {
                "No findings in this range".to_string()
            } else {
                b.sample_types.join(", ")
            };

            let tooltip_text = if b.finding_count == 0 {
                format!(
                    "{} · Clean · Click to inspect Line {}",
                    full_range_label, b.start_line
                )
            } else {
                format!(
                    "{} · {} {} ({}) · Risk Score {} · Click to jump to Line {}",
                    full_range_label,
                    b.finding_count,
                    if b.finding_count == 1 {
                        "finding"
                    } else {
                        "findings"
                    },
                    dominant_severity,
                    b.risk_score,
                    b.best_focus_line
                )
            };

            HeatmapBucketView {
                index,
                start_line: b.start_line,
                end_line: b.end_line,
                line_range_label,
                finding_count: b.finding_count,
                risk_score: b.risk_score,
                critical_count: b.critical_count,
                high_count: b.high_count,
                medium_count: b.medium_count,
                low_count: b.low_count,
                dominant_severity,
                focus_line: b.best_focus_line,
                heat_intensity,
                bar_height_pct,
                dark_cell_class,
                light_cell_class,
                tooltip_text,
                sample_types_label,
                sample_types: b.sample_types,
            }
        })
        .collect();

    let affected_lines_count = affected_lines.len();
    let density_pct =
        ((affected_lines_count as f64 / total_code_lines as f64) * 100.0).round() as usize;

    let summary = HeatmapSummary {
        total_code_lines,
        mid_line,
        affected_lines_count,
        hotspot_line,
        hotspot_score,
        hotspot_range_label,
        file_level_count,
        density_pct,
        max_bucket_score,
        buckets,
    };
    let json_payload = serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string());
    (summary, json_payload)
}

struct ResultsRenderParams<'a> {
    code: &'a str,
    selected_severity: &'a str,
    selected_cwe: &'a str,
    min_confidence: i64,
    search_query: &'a str,
    active_tab: &'a str,
    should_record_history: bool,
}

fn build_results_template(
    audit_id: String,
    result: &AnalysisResponse,
    params: ResultsRenderParams<'_>,
) -> ResultsTemplate {
    let selected_severity = normalize_severity_filter(params.selected_severity);
    let selected_severity_label = severity_filter_label(selected_severity);
    let selected_cwe = normalize_cwe_filter(params.selected_cwe);
    let min_confidence = params.min_confidence;
    let search_query = params.search_query;
    let active_tab = params.active_tab;
    let should_record_history = params.should_record_history;
    let all_vulns = result.vulnerabilities.as_deref().unwrap_or(&[]);
    let total_vuln_count = all_vulns.len();
    let (filtered_raw, confidence_qualified_count) = filter_vulnerabilities(
        all_vulns,
        result.confidence_score,
        selected_severity,
        &selected_cwe,
        min_confidence,
        search_query,
    );
    let (heatmap, heatmap_json) = build_line_heatmap(params.code, &filtered_raw);

    let mut cwe_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for v in all_vulns {
        if finding_confidence_pct(v, result.confidence_score) < min_confidence {
            continue;
        }
        let cid = v
            .cwe_id
            .as_deref()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| "UNSPECIFIED".to_string());
        *cwe_counts.entry(cid).or_insert(0) += 1;
    }

    let mut cwe_entries: Vec<(String, usize)> = cwe_counts.into_iter().collect();
    cwe_entries.sort_by_key(|(cid, _)| cwe_numeric_sort_key(cid));
    let cwe_options: Vec<CweFilterOption> = cwe_entries
        .into_iter()
        .map(|(cid, count)| {
            let cwe_def = if cid == "UNSPECIFIED" {
                None
            } else {
                cwe::lookup_cwe(&cid)
            };
            let short_name = if cid == "UNSPECIFIED" {
                "Uncategorized".to_string()
            } else {
                cwe_def
                    .map(|c| c.name.to_string())
                    .unwrap_or_else(|| cid.clone())
            };
            let description = if cid == "UNSPECIFIED" {
                "Findings without an explicit CWE identifier assigned by the rule or analyzer."
                    .to_string()
            } else if let Some(def) = cwe_def {
                def.description.to_string()
            } else {
                format!(
                    "Common Weakness Enumeration entry {} classification in the MITRE CWE catalog.",
                    cid
                )
            };
            let url = if cid == "UNSPECIFIED" {
                None
            } else if let Some(def) = cwe_def {
                Some(def.url.to_string())
            } else {
                cid.strip_prefix("CWE-")
                    .filter(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()))
                    .map(|digits| format!("https://cwe.mitre.org/data/definitions/{}.html", digits))
            };
            let is_selected = selected_cwe == cid;
            let toggle_target = if is_selected {
                "ALL".to_string()
            } else {
                cid.clone()
            };
            let chip_class = if is_selected {
                "bg-cyan-500/20 text-cyan-300 border-cyan-500/40 font-bold".to_string()
            } else {
                "bg-slate-900 text-slate-400 hover:text-slate-200 border-slate-800 hover:border-slate-700".to_string()
            };
            let light_chip_class = if is_selected {
                "bg-cyan-50 text-cyan-800 border-cyan-300 font-bold".to_string()
            } else {
                "bg-white text-slate-600 hover:text-slate-900 border-slate-200 hover:border-slate-300".to_string()
            };
            CweFilterOption {
                id: cid,
                short_name,
                description,
                url,
                count,
                is_selected,
                toggle_target,
                chip_class,
                light_chip_class,
            }
        })
        .collect();

    let selected_cwe_label = if selected_cwe == "ALL" {
        "All CWEs".to_string()
    } else if selected_cwe == "UNSPECIFIED" {
        "Uncategorized".to_string()
    } else if let Some(def) = cwe::lookup_cwe(&selected_cwe) {
        format!("{} ({})", selected_cwe, def.name)
    } else {
        selected_cwe.clone()
    };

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
            let light_severity_badge_class = match v.severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => "bg-rose-50 text-rose-800 border-rose-200",
                "medium" => "bg-amber-50 text-amber-800 border-amber-200",
                "low" => "bg-emerald-50 text-emerald-800 border-emerald-200",
                _ => "bg-slate-100 text-slate-700 border-slate-300",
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
            let light_disposition_badge_class = match disp {
                FindingDisposition::Confirmed => "text-rose-800 border-rose-200 bg-rose-50",
                FindingDisposition::Probable => "text-amber-800 border-amber-200 bg-amber-50",
                FindingDisposition::Informational => "text-cyan-800 border-cyan-200 bg-cyan-50",
                FindingDisposition::Suppressed => "text-slate-600 border-slate-300 bg-slate-100",
            };
            let first_attack = v.attack_mapping.as_ref().and_then(|list| list.first());
            let attack_label = first_attack.map(|m| format!("{} · {}", m.technique_id, m.tactic));
            let attack_url = first_attack.map(|m| m.reference_url.clone());
            let flow_steps = v
                .source_to_sink
                .as_ref()
                .map(|s| s.flow_steps.clone())
                .unwrap_or_default();

            let resolved_cwe = v
                .cwe_id
                .as_deref()
                .map(|c| c.trim())
                .filter(|c| !c.is_empty())
                .and_then(cwe::lookup_cwe);
            let cwe_name = resolved_cwe.map(|d| d.name.to_string()).or_else(|| {
                v.cwe_id
                    .as_deref()
                    .map(|c| format!("MITRE Weakness {}", c.trim()))
            });
            let cwe_description = resolved_cwe
                .map(|d| d.description.to_string())
                .or_else(|| {
                    v.cwe_id.as_deref().map(|c| {
                        format!(
                            "Common Weakness Enumeration {} classification. Refer to the MITRE CWE entry for canonical examples and remediation patterns.",
                            c.trim()
                        )
                    })
                });
            let cwe_url = v
                .cwe_url
                .clone()
                .or_else(|| resolved_cwe.map(|d| d.url.to_string()))
                .or_else(|| {
                    v.cwe_id
                        .as_deref()
                        .and_then(|c| c.trim().strip_prefix("CWE-"))
                        .filter(|digits| !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit()))
                        .map(|digits| format!("https://cwe.mitre.org/data/definitions/{}.html", digits))
                });

            VulnerabilityView {
                severity: v.severity.clone(),
                severity_badge_class,
                light_severity_badge_class,
                confidence_pct: Some(finding_confidence_pct(v, result.confidence_score)),
                highlighted_type: highlight_matches_html(&v.vuln_type, search_query),
                highlighted_description: highlight_matches_html(&v.description, search_query),
                highlighted_fix: highlight_matches_html(&v.fix_suggestion, search_query),
                line_number: v.line_number,
                cwe_id: v.cwe_id.clone(),
                cwe_name,
                cwe_description,
                cwe_url,
                rule_id: v.rule_id.clone(),
                disposition_label: disp.as_label().to_string(),
                disposition_badge_class,
                light_disposition_badge_class,
                attack_label,
                attack_url,
                evidence: v.evidence.clone(),
                safe_code_example: v.safe_code_example.clone(),
                flow_steps,
            }
        })
        .collect();

    let is_filtered = selected_severity != "ALL"
        || selected_cwe != "ALL"
        || min_confidence > 0
        || !search_query.trim().is_empty();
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
    let light_risk_banner_class = match risk_level.to_ascii_lowercase().as_str() {
        "high" | "critical" => "bg-rose-50 border-rose-200 text-rose-900",
        "medium" => "bg-amber-50 border-amber-200 text-amber-900",
        "low" => "bg-emerald-50 border-emerald-200 text-emerald-900",
        _ => "bg-slate-50 border-slate-200 text-slate-800",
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
    let (session_risk_points, current_risk_score) = compute_session_risk_score(all_vulns);

    ResultsTemplate {
        error_message: None,
        has_result: true,
        audit_id,
        should_record_history,
        risk_level,
        risk_banner_class: risk_banner_class.to_string(),
        light_risk_banner_class: light_risk_banner_class.to_string(),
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
        session_risk_points,
        current_risk_score,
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
        selected_cwe: selected_cwe.clone(),
        selected_cwe_label,
        selected_cwe_encoded: percent_encode(&selected_cwe),
        min_confidence,
        search_query: search_query.to_string(),
        search_query_encoded: percent_encode(search_query),
        active_tab: active_tab.to_string(),
        is_filtered,
        cwe_options,
        static_findings_count: static_findings.len(),
        static_findings,
        chart_bars,
        heatmap,
        heatmap_json,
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

async fn static_firebase_client_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        FIREBASE_CLIENT_JS,
    )
}

async fn static_risk_heatmap_3d_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        RISK_HEATMAP_3D_JS,
    )
}

async fn static_risk_trendline_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        RISK_TRENDLINE_JS,
    )
}

fn clean_env_value(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn clean_env_var(key: &str) -> Option<String> {
    std::env::var(key).ok().and_then(|v| clean_env_value(&v))
}

fn resolve_firebase_config_json() -> Option<String> {
    config::resolve_client_config_json()
}

async fn firebase_config_json_handler() -> Response {
    match resolve_firebase_config_json() {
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

async fn favicon_ico_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_ICO,
    )
}

async fn static_logo_png_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        LOGO_PNG,
    )
}

async fn static_favicon_32_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_32_PNG,
    )
}

async fn static_apple_touch_icon_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        APPLE_TOUCH_ICON_PNG,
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

async fn htmx_classic_analyze_handler(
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

async fn htmx_classic_restore_handler(
    State(state): State<AppState>,
    Form(form): Form<HtmxRestoreForm>,
) -> impl IntoResponse {
    if form.code.trim().is_empty() {
        let html = ClassicResultsTemplate {
            r: ResultsTemplate::error("Saved scan contains empty source code.".to_string()),
        }
        .render()
        .unwrap_or_default();
        return Html(html).into_response();
    }

    let parsed_result: AnalysisResponse = match serde_json::from_str(&form.result_json) {
        Ok(res) => res,
        Err(_) => {
            let html = ClassicResultsTemplate {
                r: ResultsTemplate::error(
                    "Could not restore saved scan report: malformed payload.".to_string(),
                ),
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

async fn htmx_classic_filter_handler(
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

async fn api_preset_handler(Path(id): Path<String>) -> Response {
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

#[derive(Deserialize)]
struct FilterQuery {
    audit_id: String,
    severity: Option<String>,
    cwe: Option<String>,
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
struct ExportQuery {
    audit_id: String,
    severity: Option<String>,
    cwe: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortResolution {
    port: u16,
    source: &'static str,
    raw_invalid: Option<String>,
}

fn resolve_port_from_str(raw: Option<&str>) -> PortResolution {
    match raw.and_then(clean_env_value) {
        Some(val) => match val.parse::<u16>() {
            Ok(p) if p > 0 => PortResolution {
                port: p,
                source: "PORT env",
                raw_invalid: None,
            },
            _ => PortResolution {
                port: 3000,
                source: "default 3000 (invalid PORT fallback)",
                raw_invalid: Some(val),
            },
        },
        None => PortResolution {
            port: 3000,
            source: "default 3000 (PORT unset)",
            raw_invalid: None,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvVarStatus {
    Present { len: usize },
    Placeholder,
    MissingOrEmpty,
}

impl EnvVarStatus {
    fn label(self) -> &'static str {
        match self {
            EnvVarStatus::Present { .. } => "loaded",
            EnvVarStatus::Placeholder => "placeholder",
            EnvVarStatus::MissingOrEmpty => "missing",
        }
    }

    fn is_loaded(self) -> bool {
        matches!(self, EnvVarStatus::Present { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RuntimeEnvAudit {
    gemini_api_key: EnvVarStatus,
    firebase_project_id: EnvVarStatus,
    firebase_api_key: EnvVarStatus,
    firebase_app_id: EnvVarStatus,
    firebase_firestore_database_id: EnvVarStatus,
    firebase_messaging_sender_id: EnvVarStatus,
    firebase_oauth_client_id: EnvVarStatus,
    firebase_json_file_exists: bool,
}

impl RuntimeEnvAudit {
    fn firebase_env_ready(&self) -> bool {
        self.firebase_project_id.is_loaded() && self.firebase_api_key.is_loaded()
    }

    fn summary_line(&self) -> String {
        format!(
            "GEMINI_API_KEY={} FIREBASE_PROJECT_ID={} FIREBASE_API_KEY={} FIREBASE_APP_ID={} FIREBASE_FIRESTORE_DATABASE_ID={} FIREBASE_MESSAGING_SENDER_ID={} FIREBASE_OAUTH_CLIENT_ID={} firebase_json_fallback={}",
            self.gemini_api_key.label(),
            self.firebase_project_id.label(),
            self.firebase_api_key.label(),
            self.firebase_app_id.label(),
            self.firebase_firestore_database_id.label(),
            self.firebase_messaging_sender_id.label(),
            self.firebase_oauth_client_id.label(),
            self.firebase_json_file_exists,
        )
    }
}

fn classify_env_status(val: Option<String>, placeholders: &[&str]) -> EnvVarStatus {
    match val {
        None => EnvVarStatus::MissingOrEmpty,
        Some(v) => {
            let trimmed = v.trim();
            if trimmed.is_empty()
                || placeholders.iter().any(|p| trimmed.eq_ignore_ascii_case(p))
                || trimmed.starts_with("YOUR_")
            {
                EnvVarStatus::Placeholder
            } else {
                EnvVarStatus::Present { len: trimmed.len() }
            }
        }
    }
}

fn evaluate_runtime_env_audit_with<F>(
    mut lookup: F,
    firebase_json_file_exists: bool,
) -> RuntimeEnvAudit
where
    F: FnMut(&str) -> Option<String>,
{
    let gemini = lookup("GEMINI_API_KEY").or_else(|| lookup("GOOGLE_API_KEY"));
    RuntimeEnvAudit {
        gemini_api_key: classify_env_status(
            gemini,
            &["MY_GEMINI_API_KEY", "YOUR_GEMINI_API_KEY", "PLACEHOLDER"],
        ),
        firebase_project_id: classify_env_status(
            lookup("FIREBASE_PROJECT_ID"),
            &["YOUR_FIREBASE_PROJECT_ID", "remixed-project-id"],
        ),
        firebase_api_key: classify_env_status(
            lookup("FIREBASE_API_KEY"),
            &["YOUR_FIREBASE_API_KEY", "MY_FIREBASE_API_KEY"],
        ),
        firebase_app_id: classify_env_status(lookup("FIREBASE_APP_ID"), &["YOUR_FIREBASE_APP_ID"]),
        firebase_firestore_database_id: classify_env_status(
            lookup("FIREBASE_FIRESTORE_DATABASE_ID"),
            &["YOUR_FIREBASE_FIRESTORE_DATABASE_ID"],
        ),
        firebase_messaging_sender_id: classify_env_status(
            lookup("FIREBASE_MESSAGING_SENDER_ID"),
            &["YOUR_FIREBASE_MESSAGING_SENDER_ID"],
        ),
        firebase_oauth_client_id: classify_env_status(
            lookup("FIREBASE_OAUTH_CLIENT_ID"),
            &["YOUR_FIREBASE_OAUTH_CLIENT_ID"],
        ),
        firebase_json_file_exists,
    }
}

fn evaluate_runtime_env_audit() -> RuntimeEnvAudit {
    let json_exists = std::path::Path::new(FIREBASE_RUNTIME_CONFIG_FILE).exists();
    evaluate_runtime_env_audit_with(clean_env_var, json_exists)
}

fn log_startup_diagnostics(
    dotenv_status: &str,
    port_res: &PortResolution,
    env_audit: &RuntimeEnvAudit,
) {
    tracing::info!(
        dotenv = %dotenv_status,
        port = port_res.port,
        port_source = %port_res.source,
        runtime_env = %env_audit.summary_line(),
        "Startup runtime & environment diagnostics"
    );

    if let Some(ref invalid_port) = port_res.raw_invalid {
        tracing::warn!(
            raw_port = %invalid_port,
            fallback_port = port_res.port,
            "Invalid PORT environment variable value; falling back to default port"
        );
    }

    if !env_audit.gemini_api_key.is_loaded() {
        tracing::warn!(
            status = %env_audit.gemini_api_key.label(),
            "GEMINI_API_KEY / GOOGLE_API_KEY is not configured; running in deterministic Rust static analysis mode"
        );
    }

    if !env_audit.firebase_messaging_sender_id.is_loaded() {
        tracing::warn!(
            status = %env_audit.firebase_messaging_sender_id.label(),
            "FIREBASE_MESSAGING_SENDER_ID is not present at runtime; Firebase config will omit messagingSenderId"
        );
    } else {
        tracing::info!("FIREBASE_MESSAGING_SENDER_ID verified at runtime");
    }

    if !env_audit.firebase_oauth_client_id.is_loaded() {
        tracing::warn!(
            status = %env_audit.firebase_oauth_client_id.label(),
            "FIREBASE_OAUTH_CLIENT_ID is not present at runtime; Firebase config will omit oAuthClientId"
        );
    } else {
        tracing::info!("FIREBASE_OAUTH_CLIENT_ID verified at runtime");
    }

    if !env_audit.firebase_env_ready() && !env_audit.firebase_json_file_exists {
        tracing::warn!(
            "Firebase runtime config unavailable (missing FIREBASE_PROJECT_ID / FIREBASE_API_KEY and no {} fallback); /firebase-applet-config.json will return 404",
            FIREBASE_RUNTIME_CONFIG_FILE
        );
    }
}

#[tokio::main]
async fn main() {
    let dotenv_status = match dotenvy::dotenv() {
        Ok(path) => format!("loaded ({})", path.display()),
        Err(dotenvy::Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            "not found (using process environment)".to_string()
        }
        Err(err) => format!("failed to parse ({})", err),
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ai_code_risk_analyzer=info,tower_http=info".into()),
        )
        .init();

    let port_res = resolve_port_from_str(std::env::var("PORT").ok().as_deref());
    let env_audit = evaluate_runtime_env_audit();
    log_startup_diagnostics(&dotenv_status, &port_res, &env_audit);

    let state = AppState {
        http_client: reqwest::Client::new(),
        audits: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_CACHED_AUDITS))),
        next_id: Arc::new(AtomicU64::new(1)),
    };

    let app = Router::new()
        .route("/", get(index_handler))
        .route("/favicon.ico", get(favicon_ico_handler))
        .route("/static/app.css", get(static_app_css))
        .route("/static/htmx.min.js", get(static_htmx_js))
        .route("/static/firebase-client.js", get(static_firebase_client_js))
        .route("/static/risk-heatmap-3d.js", get(static_risk_heatmap_3d_js))
        .route("/static/risk-trendline.js", get(static_risk_trendline_js))
        .route("/static/logo.png", get(static_logo_png_handler))
        .route("/static/favicon-32.png", get(static_favicon_32_handler))
        .route(
            "/static/apple-touch-icon.png",
            get(static_apple_touch_icon_handler),
        )
        .route(
            "/firebase-applet-config.json",
            get(firebase_config_json_handler),
        )
        .route("/api/health", get(health_handler))
        .route("/api/capabilities", get(capabilities_handler))
        .route("/api/analyze", post(api_analyze_handler))
        .route("/api/analyze-bundle", post(api_analyze_bundle_handler))
        .route("/analyze", post(api_analyze_handler))
        .route("/htmx/analyze", post(htmx_analyze_handler))
        .route("/htmx/restore", post(htmx_restore_handler))
        .route("/htmx/classic-analyze", post(htmx_classic_analyze_handler))
        .route("/htmx/classic-filter", get(htmx_classic_filter_handler))
        .route("/htmx/classic-restore", post(htmx_classic_restore_handler))
        .route("/htmx/preset/:id", get(htmx_preset_handler))
        .route("/api/preset/:id", get(api_preset_handler))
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

    match config::validate_firebase_config() {
        Ok(validated_firebase) => {
            tracing::info!(
                source = %validated_firebase.source.label(),
                project_id = %validated_firebase.project_id,
                firestore_database_id = %validated_firebase.firestore_database_id,
                "Firebase boot configuration validated successfully"
            );
            for warn in &validated_firebase.warnings {
                tracing::warn!("{}", warn);
            }
        }
        Err(err) => {
            tracing::error!("Firebase boot configuration validation failed:\n{}", err);
            eprintln!("\n[CONFIG ERROR] Cannot start Axum server.\n{}\n", err);
            std::process::exit(1);
        }
    }

    let addr = SocketAddr::from(([0, 0, 0, 0], port_res.port));
    tracing::info!(bind_addr = %addr, "Attempting to bind Axum TCP listener");

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            let hint = match err.kind() {
                std::io::ErrorKind::AddrInUse => format!(
                    "Port {} is already in use by another process (for example, PORT=8080 occupied by nginx/proxy or an existing server). Retry with PORT=3000 or run ./scripts/diagnose_server.sh.",
                    port_res.port
                ),
                std::io::ErrorKind::PermissionDenied => format!(
                    "Permission denied binding to port {} (ports < 1024 or sandboxed network restrictions). Use PORT=3000 or another unprivileged port.",
                    port_res.port
                ),
                std::io::ErrorKind::AddrNotAvailable => {
                    "Local bind address 0.0.0.0 is unavailable in this network namespace.".to_string()
                }
                _ => "Unexpected OS socket bind failure.".to_string(),
            };
            tracing::error!(
                bind_addr = %addr,
                error = %err,
                error_kind = ?err.kind(),
                os_code = ?err.raw_os_error(),
                hint = %hint,
                "Axum server failed to bind TCP listener"
            );
            std::process::exit(1);
        }
    };

    let bound_addr = listener.local_addr().unwrap_or(addr);
    tracing::info!(
        "AICodeRisk V2 Rust Security Server listening on http://{}",
        bound_addr
    );

    if let Err(err) = axum::serve(listener, app).await {
        tracing::error!(error = %err, "Axum server exited unexpectedly");
        std::process::exit(1);
    }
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
            "ALL",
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
            "ALL",
            0,
            "",
        );
        assert_eq!(crit_only.len(), 1);
        assert_eq!(crit_only[0].severity, "Critical");

        let tpl = build_results_template(
            "audit_99".to_string(),
            &sample,
            ResultsRenderParams {
                code: "line1\nline2\nline3\nline4\n",
                selected_severity: "CRITICAL_HIGH",
                selected_cwe: "ALL",
                min_confidence: 0,
                search_query: "",
                active_tab: "cards",
                should_record_history: false,
            },
        );
        let html = tpl.render().expect("template renders");
        assert!(html.contains("id=\"severity-filter\""));
        assert!(html.contains("value=\"CRITICAL_HIGH\" selected"));
        assert!(html.contains("Critical &amp; High Severity"));
        assert!(html.contains("(2 of 4 shown)"));
    }

    #[test]
    fn cwe_filter_groups_and_filters_findings_cleanly() {
        let make_cwe_vuln = |sev: &str, cwe: &str, line: usize| Vulnerability {
            vuln_type: format!("{}_finding", cwe.to_ascii_lowercase()),
            severity: sev.to_string(),
            line_number: line,
            description: format!("{} risk", cwe),
            fix_suggestion: "Remediate".to_string(),
            confidence_score: Some(0.92),
            rule_id: None,
            name: None,
            category: None,
            cwe_id: Some(cwe.to_string()),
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
                make_cwe_vuln("Critical", "CWE-89", 10),
                make_cwe_vuln("High", "CWE-89", 15),
                make_cwe_vuln("High", "CWE-78", 22),
                make_cwe_vuln("Medium", "CWE-327", 30),
            ]),
            confidence_score: Some(0.92),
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

        let (sqli_only, qualified) = filter_vulnerabilities(
            sample.vulnerabilities.as_deref().unwrap(),
            sample.confidence_score,
            "ALL",
            "cwe-89",
            0,
            "",
        );
        assert_eq!(qualified, 4);
        assert_eq!(sqli_only.len(), 2);
        assert!(sqli_only
            .iter()
            .all(|v| v.cwe_id.as_deref() == Some("CWE-89")));

        let (crit_sqli, _) = filter_vulnerabilities(
            sample.vulnerabilities.as_deref().unwrap(),
            sample.confidence_score,
            "Critical",
            "CWE-89",
            0,
            "",
        );
        assert_eq!(crit_sqli.len(), 1);
        assert_eq!(crit_sqli[0].line_number, 10);

        let tpl = build_results_template(
            "audit_cwe".to_string(),
            &sample,
            ResultsRenderParams {
                code: &(1..=35)
                    .map(|n| format!("line_{}", n))
                    .collect::<Vec<_>>()
                    .join("\n"),
                selected_severity: "ALL",
                selected_cwe: "CWE-89",
                min_confidence: 0,
                search_query: "",
                active_tab: "cards",
                should_record_history: false,
            },
        );
        assert_eq!(tpl.cwe_options.len(), 3);
        assert_eq!(tpl.cwe_options[0].id, "CWE-78");
        assert_eq!(tpl.cwe_options[1].id, "CWE-89");
        assert_eq!(tpl.cwe_options[1].count, 2);
        assert_eq!(tpl.heatmap.total_code_lines, 35);
        assert_eq!(tpl.heatmap.hotspot_line, Some(10));

        let html = tpl.render().expect("template renders");
        assert!(html.contains("id=\"cwe-filter\""));
        assert!(html.contains("value=\"CWE-89\" selected"));
        assert!(html.contains("(2 of 4 shown)"));
        assert!(html.contains("Code Line Risk Heatmap"));
    }

    #[tokio::test]
    async fn classic_view_supports_structured_findings_filtering_restore_and_presets() {
        let state = AppState {
            http_client: reqwest::Client::new(),
            audits: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_CACHED_AUDITS))),
            next_id: Arc::new(AtomicU64::new(1)),
        };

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

    #[test]
    fn line_heatmap_aggregates_adaptive_buckets_hotspots_and_file_level_findings() {
        let make_vuln = |sev: &str, vtype: &str, line: usize| Vulnerability {
            vuln_type: vtype.to_string(),
            severity: sev.to_string(),
            line_number: line,
            description: "desc".to_string(),
            fix_suggestion: "fix".to_string(),
            confidence_score: Some(0.9),
            rule_id: None,
            name: None,
            category: None,
            cwe_id: None,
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

        let large_code = (1..=120)
            .map(|i| format!("let line_{} = {};", i, i))
            .collect::<Vec<_>>()
            .join("\n");

        let vulns = vec![
            make_vuln("Critical", "SQL Injection", 85),
            make_vuln("High", "Command Injection", 85),
            make_vuln("Medium", "Weak Hash", 12),
            make_vuln("Low", "Missing Security Header", 0),
        ];

        let (summary, payload_json) = build_line_heatmap(&large_code, &vulns);
        assert_eq!(summary.total_code_lines, 120);
        assert_eq!(summary.mid_line, 60);
        assert_eq!(summary.buckets.len(), 48);
        assert_eq!(summary.affected_lines_count, 2);
        assert_eq!(summary.file_level_count, 1);
        assert_eq!(summary.hotspot_line, Some(85));
        assert_eq!(summary.hotspot_score, 7);
        assert_eq!(summary.hotspot_range_label, "Line 85");
        assert!(payload_json.contains("\"hotspot_line\":85"));

        let hotspot_bucket = summary
            .buckets
            .iter()
            .find(|b| 85 >= b.start_line && 85 <= b.end_line)
            .expect("bucket covering line 85");
        assert_eq!(hotspot_bucket.critical_count, 1);
        assert_eq!(hotspot_bucket.high_count, 1);
        assert_eq!(hotspot_bucket.dominant_severity, "Critical");
        assert_eq!(hotspot_bucket.heat_intensity, 100);

        let (clean_summary, _) = build_line_heatmap("a\nb\nc", &[]);
        assert_eq!(clean_summary.total_code_lines, 3);
        assert_eq!(clean_summary.buckets.len(), 3);
        assert_eq!(clean_summary.affected_lines_count, 0);
        assert_eq!(clean_summary.hotspot_line, None);
        assert_eq!(clean_summary.hotspot_range_label, "None");
    }

    #[test]
    fn session_risk_score_scales_monotonically_and_excludes_suppressed() {
        let make_v = |sev: &str, disp: FindingDisposition| Vulnerability {
            vuln_type: "Test".to_string(),
            severity: sev.to_string(),
            line_number: 1,
            description: "d".to_string(),
            fix_suggestion: "f".to_string(),
            confidence_score: Some(0.9),
            rule_id: None,
            name: None,
            category: None,
            cwe_id: None,
            cwe_url: None,
            attack_mapping: None,
            disposition: Some(disp),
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

        assert_eq!(compute_session_risk_score(&[]), (0, 0));

        let suppressed_only = vec![make_v("Critical", FindingDisposition::Suppressed)];
        assert_eq!(compute_session_risk_score(&suppressed_only), (0, 0));

        let one_med = vec![make_v("Medium", FindingDisposition::Confirmed)];
        let (pts_med, score_med) = compute_session_risk_score(&one_med);
        assert_eq!(pts_med, 2);
        assert!(score_med > 0 && score_med < 25);

        let high_and_crit = vec![
            make_v("Critical", FindingDisposition::Confirmed),
            make_v("High", FindingDisposition::Confirmed),
            make_v("Critical", FindingDisposition::Suppressed),
        ];
        let (pts_hc, score_hc) = compute_session_risk_score(&high_and_crit);
        assert_eq!(pts_hc, 7);
        assert!(score_hc > score_med && score_hc <= 100);
    }

    #[test]
    fn runtime_firebase_config_rejects_placeholders_and_accepts_valid_json() {
        let fallback_path = std::path::Path::new(FIREBASE_RUNTIME_CONFIG_FILE);
        let placeholder =
            r#"{"projectId":"YOUR_FIREBASE_PROJECT_ID","apiKey":"YOUR_FIREBASE_API_KEY"}"#;
        assert!(config::validate_firebase_config_json_str(placeholder, fallback_path).is_err());

        let remixed = r#"{"projectId":"remixed-project-id","apiKey":"example-key"}"#;
        assert!(config::validate_firebase_config_json_str(remixed, fallback_path).is_err());

        let synthetic_key = format!("{}{}", "AIza", "SyDemoValidFormatKey000000000000000");
        let valid = format!(
            r#"{{"projectId":"demo-project","apiKey":"{}","appId":"1:522896267186:web:abcdef1234567890","firestoreDatabaseId":"(default)","messagingSenderId":"522896267186"}}"#,
            synthetic_key
        );
        assert!(config::validate_firebase_config_json_str(&valid, fallback_path).is_ok());
    }

    #[test]
    fn firebase_boot_validator_rejects_stray_quotes_and_reports_exact_keys() {
        let mut vars = std::collections::HashMap::new();
        let quoted_key = format!("\"{}{}\"", "AIza", "SyDemoValidFormatKey000000000000000");
        vars.insert("FIREBASE_PROJECT_ID", "demo-proj\"".to_string());
        vars.insert("FIREBASE_API_KEY", quoted_key);
        vars.insert(
            "FIREBASE_APP_ID",
            "1:522896267186:web:abcdef1234567890".to_string(),
        );
        vars.insert("FIREBASE_FIRESTORE_DATABASE_ID", "db-123\"".to_string());
        vars.insert("FIREBASE_MESSAGING_SENDER_ID", "522896267186".to_string());

        let err = config::validate_firebase_config_with(
            |k| vars.get(k).cloned(),
            None,
            std::path::Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect_err("stray quotes must fail strict boot validation");

        let rendered = err.to_string();
        assert!(rendered.contains("FIREBASE_PROJECT_ID"));
        assert!(rendered.contains("FIREBASE_API_KEY"));
        assert!(rendered.contains("FIREBASE_FIRESTORE_DATABASE_ID"));
        assert!(rendered.contains("STRAY_QUOTES"));
    }

    #[test]
    fn resolve_port_diagnostics_handles_valid_missing_and_invalid() {
        let missing = resolve_port_from_str(None);
        assert_eq!(missing.port, 3000);
        assert_eq!(missing.raw_invalid, None);

        let valid = resolve_port_from_str(Some("8081"));
        assert_eq!(valid.port, 8081);
        assert_eq!(valid.source, "PORT env");

        let zero = resolve_port_from_str(Some("0"));
        assert_eq!(zero.port, 3000);
        assert_eq!(zero.raw_invalid.as_deref(), Some("0"));

        let bad = resolve_port_from_str(Some("not-a-port"));
        assert_eq!(bad.port, 3000);
        assert_eq!(bad.raw_invalid.as_deref(), Some("not-a-port"));
    }

    #[test]
    fn runtime_env_audit_reports_firebase_messaging_and_oauth_without_leaking_secrets() {
        let mut vars = std::collections::HashMap::new();
        vars.insert("GEMINI_API_KEY", "secret-gemini-value-999");
        vars.insert("FIREBASE_PROJECT_ID", "demo-project");
        vars.insert("FIREBASE_API_KEY", "secret-firebase-key-888");
        vars.insert("FIREBASE_MESSAGING_SENDER_ID", "522896267186");

        let audit =
            evaluate_runtime_env_audit_with(|key| vars.get(key).map(|v| (*v).to_string()), false);

        assert!(audit.gemini_api_key.is_loaded());
        assert!(audit.firebase_env_ready());
        assert!(audit.firebase_messaging_sender_id.is_loaded());
        assert_eq!(audit.firebase_oauth_client_id, EnvVarStatus::MissingOrEmpty);

        let summary = audit.summary_line();
        assert!(summary.contains("FIREBASE_MESSAGING_SENDER_ID=loaded"));
        assert!(summary.contains("FIREBASE_OAUTH_CLIENT_ID=missing"));
        assert!(!summary.contains("secret-gemini-value-999"));
        assert!(!summary.contains("secret-firebase-key-888"));
        assert!(!summary.contains("522896267186"));
    }

    #[test]
    fn header_and_results_replace_source_zip_with_github_repo_link() {
        let tpl = IndexTemplate {
            mode: "modern".to_string(),
            presets: PRESET_SNIPPETS,
            initial_language: "Python".to_string(),
            initial_filename: "sample.py".to_string(),
            initial_code: "print('ok')".to_string(),
            initial_lines: vec!["print('ok')".to_string()],
            initial_line_numbers: vec![1],
            initial_results_html: String::new(),
        };
        let html = tpl.render().expect("index template renders");
        assert!(!html.contains("/api/download-project-zip"));
        assert!(!html.contains("Download Offline ZIP"));
        assert_eq!(
            html.matches("https://github.com/Jaspinder-12/Ai-Code-Risk-Analyzer-2.0")
                .count(),
            4
        );
        assert!(html.contains(">GitHub Repo</a>"));
    }
}
