use askama::Template;

use crate::cwe;
use crate::exporter::{highlight_matches_html, highlight_matches_light_html};
use crate::models::{
    AnalysisResponse, BanditIssue, FindingDisposition, PresetSnippet, SeverityLevel, Vulnerability,
};
use crate::secrets::redact_secrets_in_text;

const MAX_RESTORED_FINDINGS: usize = 500;

/// Strict URL validator allowing only absolute `http://` or `https://` URLs with a valid host.
/// Blocks `javascript:`, `data:`, `vbscript:`, protocol-relative `//`, and whitespace/control chars.
pub fn sanitize_external_http_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(after_https) = lower.strip_prefix("https://") {
        after_https
    } else {
        lower.strip_prefix("http://")?
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.starts_with('/')
        || authority.starts_with('\\')
        || authority.starts_with('.')
        || authority.contains('@')
    {
        return None;
    }

    Some(trimmed.to_string())
}

/// Sanitizes untrusted client-supplied scan snapshots before caching or rendering HTML partials.
pub fn sanitize_restored_response(resp: &mut AnalysisResponse) {
    resp.status = if resp.status.trim().is_empty() {
        "success".to_string()
    } else {
        resp.status.trim().to_string()
    };

    if let Some(ref mut risk) = resp.risk_level {
        let normalized = match risk.trim().to_ascii_lowercase().as_str() {
            "critical" => "Critical",
            "high" => "High",
            "medium" => "Medium",
            "low" => "Low",
            "info" | "informational" => "Info",
            _ => "Unknown",
        };
        *risk = normalized.to_string();
    }

    resp.confidence_score = resp
        .confidence_score
        .filter(|s| s.is_finite())
        .map(|s| s.clamp(0.0, 1.0));
    resp.note = resp.note.take().map(|n| redact_secrets_in_text(&n));
    resp.risk_explanation = resp
        .risk_explanation
        .take()
        .map(|r| redact_secrets_in_text(&r));
    resp.message = resp.message.take().map(|m| redact_secrets_in_text(&m));
    resp.advisory_status = resp
        .advisory_status
        .take()
        .map(|s| redact_secrets_in_text(&s));

    if let Some(ref mut vulns) = resp.vulnerabilities {
        if vulns.len() > MAX_RESTORED_FINDINGS {
            vulns.truncate(MAX_RESTORED_FINDINGS);
        }
        for v in vulns.iter_mut() {
            v.vuln_type = redact_secrets_in_text(&v.vuln_type);
            v.severity = SeverityLevel::from_str_lossy(&v.severity)
                .as_str()
                .to_string();
            v.description = redact_secrets_in_text(&v.description);
            v.fix_suggestion = redact_secrets_in_text(&v.fix_suggestion);
            v.confidence_score = v
                .confidence_score
                .filter(|s| s.is_finite())
                .map(|s| s.clamp(0.0, 1.0));
            v.cwe_url = v
                .cwe_url
                .take()
                .and_then(|u| sanitize_external_http_url(&u));
            v.evidence = v.evidence.take().map(|e| redact_secrets_in_text(&e));
            v.safe_code_example = v
                .safe_code_example
                .take()
                .map(|e| redact_secrets_in_text(&e));
            v.attack_scenario = v.attack_scenario.take().map(|e| redact_secrets_in_text(&e));
            v.impact = v.impact.take().map(|e| redact_secrets_in_text(&e));
            v.limitations = v.limitations.take().map(|e| redact_secrets_in_text(&e));
            v.references = v.references.take().map(|refs| {
                refs.into_iter()
                    .filter_map(|u| sanitize_external_http_url(&u))
                    .collect()
            });
            if let Some(ref mut trace) = v.source_to_sink {
                trace.source_expression = redact_secrets_in_text(&trace.source_expression);
                trace.sink_expression = redact_secrets_in_text(&trace.sink_expression);
                for step in &mut trace.flow_steps {
                    *step = redact_secrets_in_text(step);
                }
            }
            if let Some(ref mut mappings) = v.attack_mapping {
                for m in mappings.iter_mut() {
                    m.description = redact_secrets_in_text(&m.description);
                    m.relevance_explanation = redact_secrets_in_text(&m.relevance_explanation);
                    m.reference_url =
                        sanitize_external_http_url(&m.reference_url).unwrap_or_default();
                }
            }
        }
    }

    if let Some(ref mut static_list) = resp.static_findings {
        if static_list.len() > MAX_RESTORED_FINDINGS {
            static_list.truncate(MAX_RESTORED_FINDINGS);
        }
        for issue in static_list.iter_mut() {
            issue.issue_text = redact_secrets_in_text(&issue.issue_text);
            issue.code_snippet = issue
                .code_snippet
                .take()
                .map(|s| redact_secrets_in_text(&s));
            issue.more_info = issue
                .more_info
                .take()
                .and_then(|u| sanitize_external_http_url(&u));
        }
    }
}

#[derive(Clone)]
pub struct ChartBarView {
    pub label: String,
    pub toggle_target: String,
    pub count: usize,
    pub percentage: usize,
    pub weight_points: usize,
    pub color: &'static str,
    pub x: usize,
    pub y: usize,
    pub height: usize,
    pub label_x: usize,
    pub count_y: usize,
    pub opacity: &'static str,
    pub is_selected: bool,
    pub card_class: String,
}

#[derive(Clone)]
pub struct ConfidencePresetView {
    pub label: &'static str,
    pub val: i64,
    pub is_active: bool,
}

#[derive(Clone)]
pub struct CweFilterOption {
    pub id: String,
    pub short_name: String,
    pub description: String,
    pub url: Option<String>,
    pub count: usize,
    pub is_selected: bool,
    pub toggle_target: String,
    pub chip_class: String,
    pub light_chip_class: String,
}

#[derive(Clone, serde::Serialize)]
pub struct HeatmapBucketView {
    pub index: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub line_range_label: String,
    pub finding_count: usize,
    pub risk_score: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub dominant_severity: String,
    pub focus_line: usize,
    pub heat_intensity: usize,
    pub bar_height_pct: usize,
    pub dark_cell_class: &'static str,
    pub light_cell_class: &'static str,
    pub tooltip_text: String,
    pub sample_types_label: String,
    pub sample_types: Vec<String>,
}

#[derive(Clone, serde::Serialize)]
pub struct HeatmapSummary {
    pub total_code_lines: usize,
    pub mid_line: usize,
    pub affected_lines_count: usize,
    pub hotspot_line: Option<usize>,
    pub hotspot_score: usize,
    pub hotspot_range_label: String,
    pub file_level_count: usize,
    pub density_pct: usize,
    pub max_bucket_score: usize,
    pub buckets: Vec<HeatmapBucketView>,
}

impl HeatmapSummary {
    pub fn empty() -> Self {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffRowView {
    pub left_line_label: String,
    pub left_prefix: &'static str,
    pub left_code: String,
    pub left_kind: &'static str,
    pub right_line_label: String,
    pub right_prefix: &'static str,
    pub right_code: String,
    pub right_kind: &'static str,
}

#[derive(Clone)]
pub struct VulnerabilityView {
    pub severity: String,
    pub severity_badge_class: &'static str,
    pub light_severity_badge_class: &'static str,
    pub confidence_pct: Option<i64>,
    pub highlighted_type: String,
    pub highlighted_description: String,
    pub highlighted_fix: String,
    pub light_highlighted_type: String,
    pub light_highlighted_description: String,
    pub light_highlighted_fix: String,
    pub line_number: usize,
    pub cwe_id: Option<String>,
    pub cwe_name: Option<String>,
    pub cwe_description: Option<String>,
    pub cwe_url: Option<String>,
    pub rule_id: Option<String>,
    pub disposition_label: String,
    pub disposition_badge_class: &'static str,
    pub light_disposition_badge_class: &'static str,
    pub attack_label: Option<String>,
    pub attack_url: Option<String>,
    pub evidence: Option<String>,
    pub safe_code_example: Option<String>,
    pub flow_steps: Vec<String>,
    pub diff_rows: Vec<DiffRowView>,
    pub has_side_by_side_diff: bool,
    pub diff_removed_count: usize,
    pub diff_added_count: usize,
}

#[derive(Template)]
#[template(path = "index.html")]
pub struct IndexTemplate {
    pub mode: String,
    pub canonical_url: String,
    pub presets: &'static [PresetSnippet],
    pub initial_language: String,
    pub initial_filename: String,
    pub initial_code: String,
    pub initial_lines: Vec<String>,
    pub initial_line_numbers: Vec<usize>,
    pub initial_results_html: String,
}

#[derive(Template)]
#[template(path = "editor_fragment.html")]
pub struct EditorFragmentTemplate {
    pub language: String,
    pub filename: String,
    pub code: String,
    pub lines_count: usize,
    pub line_numbers: Vec<usize>,
    pub preset_name: String,
    pub preset_description: String,
}

#[derive(Template)]
#[template(path = "classic_results.html")]
pub struct ClassicResultsTemplate {
    pub r: ResultsTemplate,
}

#[derive(Template)]
#[template(path = "results.html")]
pub struct ResultsTemplate {
    pub error_message: Option<String>,
    pub has_result: bool,
    pub audit_id: String,
    pub should_record_history: bool,
    pub risk_level: String,
    pub risk_banner_class: String,
    pub light_risk_banner_class: String,
    pub risk_explanation: Option<String>,
    pub confidence_pct: i64,
    pub total_vuln_count: usize,
    pub filtered_vuln_count: usize,
    pub filtered_count_label: String,
    pub confidence_qualified_count: usize,
    pub total_risk_points: usize,
    pub session_risk_points: usize,
    pub current_risk_score: usize,
    pub max_chart_count: usize,
    pub provider: String,
    pub language_label: String,
    pub note: Option<String>,
    pub advisory_status: Option<String>,
    pub parser_warnings: Vec<String>,
    pub selected_severity: String,
    pub selected_severity_label: String,
    pub selected_cwe: String,
    pub selected_cwe_label: String,
    pub selected_cwe_encoded: String,
    pub min_confidence: i64,
    pub search_query: String,
    pub search_query_encoded: String,
    pub active_tab: String,
    pub is_filtered: bool,
    pub cwe_options: Vec<CweFilterOption>,
    pub static_findings_count: usize,
    pub static_findings: Vec<BanditIssue>,
    pub chart_bars: Vec<ChartBarView>,
    pub heatmap: HeatmapSummary,
    pub heatmap_json: String,
    pub confidence_presets: Vec<ConfidencePresetView>,
    pub filtered_vulns: Vec<VulnerabilityView>,
    pub raw_json_pretty: String,
    pub raw_json_escaped: String,
    pub raw_json_compact: String,
}

impl ResultsTemplate {
    pub fn empty() -> Self {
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

    pub fn error(msg: String) -> Self {
        let mut tpl = Self::empty();
        tpl.error_message = Some(msg);
        tpl
    }
}

pub fn language_filename_for_slug(slug: &str) -> &'static str {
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

pub fn normalize_cwe_filter(raw: &str) -> String {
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

pub fn filter_vulnerabilities(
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

pub fn compute_session_risk_score(vulns: &[Vulnerability]) -> (usize, usize) {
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

pub fn build_line_heatmap(code: &str, vulns: &[Vulnerability]) -> (HeatmapSummary, String) {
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

pub struct ResultsRenderParams<'a> {
    pub code: &'a str,
    pub selected_severity: &'a str,
    pub selected_cwe: &'a str,
    pub min_confidence: i64,
    pub search_query: &'a str,
    pub active_tab: &'a str,
    pub should_record_history: bool,
}

pub fn build_results_template(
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
                sanitize_external_http_url(def.url)
            } else {
                cid.strip_prefix("CWE-")
                    .filter(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()))
                    .and_then(|digits| {
                        sanitize_external_http_url(&format!(
                            "https://cwe.mitre.org/data/definitions/{}.html",
                            digits
                        ))
                    })
            };
            let is_selected = selected_cwe == cid;
            let toggle_target = if is_selected {
                "ALL".to_string()
            } else {
                cid.clone()
            };
            let chip_class = if is_selected {
                "bg-cyan-500/20 text-cyan-200 border-cyan-400 font-bold".to_string()
            } else {
                "bg-slate-900 text-slate-400 hover:text-slate-200 border-slate-700 hover:border-slate-600".to_string()
            };
            let light_chip_class = if is_selected {
                "bg-orange-50 text-orange-800 border-orange-300 font-bold".to_string()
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
            "border-cyan-400 ring-1 ring-cyan-400/30 bg-slate-800".to_string()
        } else {
            "border-slate-800 bg-slate-950/60 hover:border-slate-700".to_string()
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
                "critical" | "high" => "bg-rose-500/15 text-rose-300 border-rose-500/30",
                "medium" => "bg-amber-500/15 text-amber-300 border-amber-500/30",
                "low" => "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
                _ => "bg-slate-500/15 text-slate-300 border-slate-500/30",
            };
            let light_severity_badge_class = match v.severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => "bg-rose-50 text-rose-800 border-rose-200",
                "medium" => "bg-amber-50 text-amber-800 border-amber-200",
                "low" => "bg-emerald-50 text-emerald-800 border-emerald-200",
                _ => "bg-slate-100 text-slate-700 border-slate-300",
            };
            let disp = v.disposition.unwrap_or(FindingDisposition::Probable);
            let disposition_badge_class = match disp {
                FindingDisposition::Confirmed => "text-rose-300 border-rose-500/40 bg-rose-950/40",
                FindingDisposition::Probable => "text-amber-300 border-amber-500/40 bg-amber-950/40",
                FindingDisposition::Informational => "text-cyan-300 border-cyan-500/40 bg-cyan-950/30",
                FindingDisposition::Suppressed => "text-slate-400 border-slate-700 bg-slate-900",
            };
            let light_disposition_badge_class = match disp {
                FindingDisposition::Confirmed => "text-rose-800 border-rose-200 bg-rose-50",
                FindingDisposition::Probable => "text-amber-800 border-amber-200 bg-amber-50",
                FindingDisposition::Informational => "text-orange-800 border-orange-200 bg-orange-50",
                FindingDisposition::Suppressed => "text-slate-600 border-slate-300 bg-slate-100",
            };
            let first_attack = v.attack_mapping.as_ref().and_then(|list| list.first());
            let attack_label = first_attack.map(|m| format!("{} · {}", m.technique_id, m.tactic));
            let attack_url = first_attack.and_then(|m| sanitize_external_http_url(&m.reference_url));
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
                .as_deref()
                .and_then(sanitize_external_http_url)
                .or_else(|| resolved_cwe.and_then(|d| sanitize_external_http_url(d.url)))
                .or_else(|| {
                    v.cwe_id
                        .as_deref()
                        .and_then(|c| c.trim().strip_prefix("CWE-"))
                        .filter(|digits| !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit()))
                        .and_then(|digits| {
                            sanitize_external_http_url(&format!(
                                "https://cwe.mitre.org/data/definitions/{}.html",
                                digits
                            ))
                        })
                });

            let (diff_rows, diff_removed_count, diff_added_count) = build_side_by_side_diff(
                v.evidence.as_deref(),
                v.safe_code_example.as_deref(),
                v.line_number,
            );
            let has_side_by_side_diff = !diff_rows.is_empty();

            VulnerabilityView {
                severity: v.severity.clone(),
                severity_badge_class,
                light_severity_badge_class,
                confidence_pct: Some(finding_confidence_pct(v, result.confidence_score)),
                highlighted_type: highlight_matches_html(&v.vuln_type, search_query),
                highlighted_description: highlight_matches_html(&v.description, search_query),
                highlighted_fix: highlight_matches_html(&v.fix_suggestion, search_query),
                light_highlighted_type: highlight_matches_light_html(&v.vuln_type, search_query),
                light_highlighted_description: highlight_matches_light_html(
                    &v.description,
                    search_query,
                ),
                light_highlighted_fix: highlight_matches_light_html(
                    &v.fix_suggestion,
                    search_query,
                ),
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
                diff_rows,
                has_side_by_side_diff,
                diff_removed_count,
                diff_added_count,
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
        "high" | "critical" => "bg-rose-950/40 border-rose-500/40 text-rose-200",
        "medium" => "bg-amber-950/40 border-amber-500/40 text-amber-200",
        "low" => "bg-emerald-950/40 border-emerald-500/40 text-emerald-200",
        _ => "bg-slate-900 border-slate-800 text-slate-200",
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
            .unwrap_or_else(|| "AI Code Risk Analyzer (Rust Engine)".to_string()),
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

const MAX_DIFF_LINES: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

fn normalize_diff_lines(raw: &str) -> Vec<String> {
    let redacted = redact_secrets_in_text(raw);
    let mut lines: Vec<String> = redacted
        .lines()
        .take(MAX_DIFF_LINES)
        .map(|l| l.to_string())
        .collect();
    while lines.first().is_some_and(|l| l.trim().is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    lines
}

/// Computes a line-aligned side-by-side diff between an original vulnerable snippet
/// and a patched replacement snippet, pairing contiguous removals and additions.
pub fn build_side_by_side_diff(
    evidence: Option<&str>,
    safe_code: Option<&str>,
    anchor_line: usize,
) -> (Vec<DiffRowView>, usize, usize) {
    let Some(orig_raw) = evidence else {
        return (Vec::new(), 0, 0);
    };
    let Some(patch_raw) = safe_code else {
        return (Vec::new(), 0, 0);
    };

    let left = normalize_diff_lines(orig_raw);
    let right = normalize_diff_lines(patch_raw);
    if left.is_empty() || right.is_empty() {
        return (Vec::new(), 0, 0);
    }

    let n = left.len();
    let m = right.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if left[i] == right[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut ops = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if left[i] == right[j] {
            ops.push(DiffOp::Equal(i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(DiffOp::Delete(i));
            i += 1;
        } else {
            ops.push(DiffOp::Insert(j));
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Delete(i));
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Insert(j));
        j += 1;
    }

    let base_line = anchor_line.max(1);
    let mut rows = Vec::new();
    let mut removed_count = 0usize;
    let mut added_count = 0usize;
    let mut idx = 0usize;

    while idx < ops.len() {
        match ops[idx] {
            DiffOp::Equal(li, rj) => {
                rows.push(DiffRowView {
                    left_line_label: (base_line + li).to_string(),
                    left_prefix: " ",
                    left_code: left[li].clone(),
                    left_kind: "context",
                    right_line_label: (base_line + rj).to_string(),
                    right_prefix: " ",
                    right_code: right[rj].clone(),
                    right_kind: "context",
                });
                idx += 1;
            }
            DiffOp::Delete(_) | DiffOp::Insert(_) => {
                let mut dels = Vec::new();
                let mut ins = Vec::new();
                while idx < ops.len() {
                    match ops[idx] {
                        DiffOp::Delete(li) => {
                            dels.push(li);
                            idx += 1;
                        }
                        DiffOp::Insert(rj) => {
                            ins.push(rj);
                            idx += 1;
                        }
                        DiffOp::Equal(_, _) => break,
                    }
                }
                removed_count += dels.len();
                added_count += ins.len();
                let paired = dels.len().max(ins.len());
                for k in 0..paired {
                    let (left_line_label, left_prefix, left_code, left_kind) =
                        if let Some(&li) = dels.get(k) {
                            (
                                (base_line + li).to_string(),
                                "-",
                                left[li].clone(),
                                "removed",
                            )
                        } else {
                            (String::new(), "", String::new(), "empty")
                        };
                    let (right_line_label, right_prefix, right_code, right_kind) =
                        if let Some(&rj) = ins.get(k) {
                            (
                                (base_line + rj).to_string(),
                                "+",
                                right[rj].clone(),
                                "added",
                            )
                        } else {
                            (String::new(), "", String::new(), "empty")
                        };
                    rows.push(DiffRowView {
                        left_line_label,
                        left_prefix,
                        left_code,
                        left_kind,
                        right_line_label,
                        right_prefix,
                        right_code,
                        right_kind,
                    });
                }
            }
        }
    }

    (rows, removed_count, added_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AttackMapping;
    use crate::presets::PRESET_SNIPPETS;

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
    fn header_and_results_replace_source_zip_with_github_repo_link() {
        let tpl = IndexTemplate {
            mode: "modern".to_string(),
            canonical_url: String::new(),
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
            5
        );
        assert!(html.contains(">GitHub Repo</a>"));
    }

    #[test]
    fn header_zone2_omits_live_ci_badge_across_all_modes() {
        for mode in ["modern", "classic"] {
            let tpl = IndexTemplate {
                mode: mode.to_string(),
                canonical_url: String::new(),
                presets: PRESET_SNIPPETS,
                initial_language: "Python".to_string(),
                initial_filename: "sample.py".to_string(),
                initial_code: "print('ok')".to_string(),
                initial_lines: vec!["print('ok')".to_string()],
                initial_line_numbers: vec![1],
                initial_results_html: String::new(),
            };
            let html = tpl.render().expect("index template renders");
            assert!(!html.contains("actions/workflows/ci.yml"));
            assert!(!html.contains("badge.svg"));
            assert!(!html.contains(">Rust CI</span>"));
        }
    }

    #[test]
    fn global_keyboard_shortcut_manager_renders_across_all_modes() {
        for mode in ["modern", "classic"] {
            let tpl = IndexTemplate {
                mode: mode.to_string(),
                canonical_url: String::new(),
                presets: PRESET_SNIPPETS,
                initial_language: "python".to_string(),
                initial_filename: "sample.py".to_string(),
                initial_code: "print('ok')".to_string(),
                initial_lines: vec!["print('ok')".to_string()],
                initial_line_numbers: vec![1],
                initial_results_html: String::new(),
            };
            let html = tpl.render().expect("index template renders");
            assert!(html.contains("KeyboardShortcutManager"));
            assert!(html.contains("run-security-scan"));
            assert!(html.contains("triggerActiveScan"));
            assert!(!html.contains("onkeydown="));
        }

        let frag = EditorFragmentTemplate {
            language: "python".to_string(),
            filename: "sample.py".to_string(),
            code: "print('ok')".to_string(),
            lines_count: 1,
            line_numbers: vec![1],
            preset_name: "Sample".to_string(),
            preset_description: "Desc".to_string(),
        };
        let frag_html = frag.render().expect("editor fragment renders");
        assert!(!frag_html.contains("onkeydown="));
        assert!(frag_html.contains("id=\"editor-size-warning-banner\""));
    }

    #[test]
    fn editor_size_precheck_banner_renders_across_modes_and_fragment() {
        for mode in ["modern", "classic"] {
            let tpl = IndexTemplate {
                mode: mode.to_string(),
                canonical_url: String::new(),
                presets: PRESET_SNIPPETS,
                initial_language: "python".to_string(),
                initial_filename: "sample.py".to_string(),
                initial_code: "print('ok')".to_string(),
                initial_lines: vec!["print('ok')".to_string()],
                initial_line_numbers: vec![1],
                initial_results_html: String::new(),
            };
            let html = tpl.render().expect("index template renders");
            assert!(html.contains("id=\"editor-size-warning-banner\""));
            assert!(html.contains("const MAX_INPUT_BYTES = 50 * 1024 * 1024;"));
            assert!(html.contains("function updateEditorSizePrecheck"));
            assert!(html.contains("measureUtf8Bytes(textarea.value) > MAX_INPUT_BYTES"));
        }
    }

    #[test]
    fn dual_mode_and_hamburger_navigation_contract() {
        for mode in ["modern", "classic"] {
            let tpl = IndexTemplate {
                mode: mode.to_string(),
                canonical_url: String::new(),
                presets: PRESET_SNIPPETS,
                initial_language: "python".to_string(),
                initial_filename: "sample.py".to_string(),
                initial_code: "print('ok')".to_string(),
                initial_lines: vec!["print('ok')".to_string()],
                initial_line_numbers: vec![1],
                initial_results_html: String::new(),
            };
            let html = tpl.render().expect("template renders");
            assert!(html.contains("id=\"mobile-nav-toggle\""));
            assert!(html.contains("id=\"mobile-nav-drawer\""));
            assert!(html.contains("id=\"mobile-nav-backdrop\""));
            assert!(html.contains("id=\"theme-toggle-btn\""));
            assert!(html.contains("toggleAppTheme"));
            assert!(html.contains("id=\"drawer-section-presets\""));
            assert!(html.contains("id=\"drawer-section-settings\""));
            assert!(html.contains("id=\"drawer-section-export\""));
            assert!(html.contains("id=\"drawer-section-account\""));
            assert!(html.contains("switchDrawerTab"));
            assert!(html.contains("triggerDrawerExport"));
            assert!(html.contains("openNavDrawer"));
            assert!(html.contains("closeNavDrawer"));
            assert!(html.contains("toggleNavDrawer"));
            assert!(html.contains("loadDrawerPreset"));
            assert!(!html.contains("mobile-device-frame"));
            assert!(!html.contains("editor-section-mobile"));
            assert!(!html.contains("href=\"/?mode=mobile\""));
            assert!(!html.contains("toggleMobileDeviceFrame"));
            assert!(html.contains("document.getElementById('upload-guide-modal')"));
            assert!(html.contains("drawer.classList.contains('is-open')"));
            assert_eq!(html.matches("function escapeHtml(").count(), 1);
            assert!(!html.contains("alert("));
        }
    }

    #[test]
    fn url_sanitizer_rejects_javascript_data_and_protocol_relative_uris() {
        assert_eq!(
            sanitize_external_http_url("https://cwe.mitre.org/data/definitions/89.html").as_deref(),
            Some("https://cwe.mitre.org/data/definitions/89.html")
        );
        assert_eq!(
            sanitize_external_http_url("http://example.com/path").as_deref(),
            Some("http://example.com/path")
        );
        assert_eq!(sanitize_external_http_url("javascript:alert(1)"), None);
        assert_eq!(sanitize_external_http_url("  JaVaScRiPt:alert(1)"), None);
        assert_eq!(
            sanitize_external_http_url("data:text/html,<script>alert(1)</script>"),
            None
        );
        assert_eq!(sanitize_external_http_url("vbscript:msgbox(1)"), None);
        assert_eq!(sanitize_external_http_url("//evil.example/xss"), None);
        assert_eq!(
            sanitize_external_http_url("https://user:pass@evil.example/x"),
            None
        );
    }

    #[test]
    fn restored_snapshot_sanitizer_strips_malicious_urls_and_redacts_secrets() {
        let test_gh_token = format!("{}{}", "ghp_", "Zx98AbCdEfGhIjKlMnOpQrStUvWxYz123456");
        let test_aws_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");

        let mut malicious = AnalysisResponse {
            status: "success".to_string(),
            risk_level: Some("Critical".to_string()),
            vulnerabilities: Some(vec![Vulnerability {
                vuln_type: "sql_injection".to_string(),
                severity: "High".to_string(),
                line_number: 1,
                description: format!("Leaked {} in SQLi", test_gh_token),
                fix_suggestion: format!("Remove {}", test_aws_key),
                confidence_score: Some(1.4),
                rule_id: None,
                name: None,
                category: None,
                cwe_id: None,
                cwe_url: Some("javascript:alert(document.domain)".to_string()),
                attack_mapping: Some(vec![AttackMapping {
                    technique_id: "T1190".to_string(),
                    technique_name: "Exploit".to_string(),
                    tactic: "Initial Access".to_string(),
                    description: "d".to_string(),
                    relevance_explanation: "r".to_string(),
                    adversary_behaviour: None,
                    classification_status: None,
                    mapping_confidence: 0.9,
                    reference_url: "data:text/html,<script>alert(1)</script>".to_string(),
                    attack_version: None,
                }]),
                disposition: Some(FindingDisposition::Confirmed),
                file_path: None,
                column_number: None,
                end_line: None,
                evidence: Some(format!("TOKEN = \"{}\"", test_gh_token)),
                source_to_sink: None,
                attack_scenario: None,
                impact: None,
                safe_code_example: None,
                references: Some(vec![
                    "javascript:alert(2)".to_string(),
                    "https://attack.mitre.org/techniques/T1190/".to_string(),
                ]),
                limitations: None,
            }]),
            confidence_score: Some(0.9),
            provider: None,
            static_findings_count: None,
            static_findings: None,
            language: Some("Python".to_string()),
            message: None,
            note: Some(format!("Note {}", test_gh_token)),
            summary: None,
            risk_explanation: None,
            capabilities: None,
            advisory_status: None,
            registry_version: None,
            suppressed_count: None,
            parser_warnings: None,
        };

        sanitize_restored_response(&mut malicious);
        let v = &malicious.vulnerabilities.as_ref().unwrap()[0];
        assert_eq!(v.cwe_url, None);
        assert_eq!(v.attack_mapping.as_ref().unwrap()[0].reference_url, "");
        assert_eq!(
            v.references.as_ref().unwrap(),
            &vec!["https://attack.mitre.org/techniques/T1190/".to_string()]
        );
        assert_eq!(v.confidence_score, Some(1.0));
        assert!(!v.description.contains(&test_gh_token));
        assert!(!v.fix_suggestion.contains(&test_aws_key));
        assert!(!v.evidence.as_deref().unwrap().contains(&test_gh_token));
        assert!(!malicious.note.as_deref().unwrap().contains(&test_gh_token));

        let tpl = build_results_template(
            "audit_xss".to_string(),
            &malicious,
            ResultsRenderParams {
                code: "x = 1",
                selected_severity: "ALL",
                selected_cwe: "ALL",
                min_confidence: 0,
                search_query: "",
                active_tab: "cards",
                should_record_history: false,
            },
        );
        let html = tpl.render().expect("template renders");
        assert!(!html.contains("javascript:alert"));
        assert!(!html.contains("data:text/html"));
    }

    #[test]
    fn side_by_side_diff_aligns_context_and_paired_changes_without_raw_secrets() {
        let test_secret = concat!("ghp_", "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8");
        let original = format!("token = \"{}\"\ncursor.execute('SELECT ' + x)", test_secret);
        let patched =
            "token = os.environ[\"API_TOKEN\"]\ncursor.execute('SELECT ' + x)\nconn.commit()";

        let (rows, removed, added) = build_side_by_side_diff(Some(&original), Some(patched), 10);

        assert_eq!(removed, 1);
        assert_eq!(added, 2);
        assert_eq!(rows.len(), 3);

        // Line 10: secret-redacted removed line paired with safe env lookup addition
        assert_eq!(rows[0].left_line_label, "10");
        assert_eq!(rows[0].left_prefix, "-");
        assert_eq!(rows[0].left_kind, "removed");
        assert!(!rows[0].left_code.contains(test_secret));
        assert_eq!(rows[0].right_line_label, "10");
        assert_eq!(rows[0].right_prefix, "+");
        assert_eq!(rows[0].right_kind, "added");

        // Line 11: unchanged shared context line
        assert_eq!(rows[1].left_kind, "context");
        assert_eq!(rows[1].right_kind, "context");
        assert_eq!(rows[1].left_code, "cursor.execute('SELECT ' + x)");

        // Line 12: extra added line padded cleanly on the left
        assert_eq!(rows[2].left_kind, "empty");
        assert_eq!(rows[2].right_kind, "added");
        assert_eq!(rows[2].right_line_label, "12");
    }

    #[test]
    fn side_by_side_diff_renders_in_workbench_and_classic_templates_with_xss_escaping() {
        let paired_vuln = Vulnerability {
            vuln_type: "SQL Injection".to_string(),
            severity: "High".to_string(),
            line_number: 42,
            description: "Unsanitized SQL query interpolation".to_string(),
            fix_suggestion: "Use parameterized placeholders".to_string(),
            confidence_score: Some(0.95),
            rule_id: Some("ACR-PY-SQLI".to_string()),
            name: None,
            category: None,
            cwe_id: Some("CWE-89".to_string()),
            cwe_url: None,
            attack_mapping: None,
            disposition: Some(FindingDisposition::Confirmed),
            file_path: None,
            column_number: None,
            end_line: None,
            evidence: Some(
                "query = f\"SELECT * FROM users WHERE id={user_id}\"\n# <script>alert('xss')</script>"
                    .to_string(),
            ),
            source_to_sink: None,
            attack_scenario: None,
            impact: None,
            safe_code_example: Some(
                "cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))"
                    .to_string(),
            ),
            references: None,
            limitations: None,
        };

        let unpaired_vuln = Vulnerability {
            vuln_type: "Missing Security Header".to_string(),
            severity: "Low".to_string(),
            line_number: 5,
            description: "Missing CSP header".to_string(),
            fix_suggestion: "Add Content-Security-Policy header".to_string(),
            confidence_score: Some(0.8),
            rule_id: None,
            name: None,
            category: None,
            cwe_id: None,
            cwe_url: None,
            attack_mapping: None,
            disposition: Some(FindingDisposition::Informational),
            file_path: None,
            column_number: None,
            end_line: None,
            evidence: None,
            source_to_sink: None,
            attack_scenario: None,
            impact: None,
            safe_code_example: Some(
                "headers.insert(\"Content-Security-Policy\", \"default-src 'self'\")".to_string(),
            ),
            references: None,
            limitations: None,
        };

        let sample = AnalysisResponse {
            status: "success".to_string(),
            risk_level: Some("High".to_string()),
            vulnerabilities: Some(vec![paired_vuln, unpaired_vuln]),
            confidence_score: Some(0.95),
            provider: Some("Test Engine".to_string()),
            static_findings_count: Some(2),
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

        for tab in ["cards", "mitigation"] {
            let dark_tpl = build_results_template(
                "audit_diff".to_string(),
                &sample,
                ResultsRenderParams {
                    code: "query = ''\n",
                    selected_severity: "ALL",
                    selected_cwe: "ALL",
                    min_confidence: 0,
                    search_query: "",
                    active_tab: tab,
                    should_record_history: false,
                },
            );
            let dark_html = dark_tpl.render().expect("dark template renders");
            assert_eq!(dark_html.matches("data-side-by-side-diff").count(), 1);
            assert!(dark_html.contains("Original (Vulnerable)"));
            assert!(dark_html.contains("Patched (Safe Replacement)"));
            assert!(dark_html.contains("diff-kind-removed"));
            assert!(dark_html.contains("diff-kind-added"));
            assert!(dark_html.contains("copyDiffSnippet(this)"));
            assert!(!dark_html.contains("<script>alert('xss')</script>"));
            assert!(
                dark_html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;")
                    || dark_html.contains("&lt;script&gt;alert('xss')&lt;/script&gt;")
            );

            let classic_tpl = ClassicResultsTemplate { r: dark_tpl };
            let classic_html = classic_tpl.render().expect("classic template renders");
            assert_eq!(classic_html.matches("data-side-by-side-diff").count(), 1);
            assert!(classic_html.contains("diff-viewer diff-light"));
            assert!(classic_html.contains("Original (Vulnerable)"));
            assert!(classic_html.contains("Patched (Safe Replacement)"));
            assert!(classic_html.contains("copyDiffSnippet(this)"));
            assert!(!classic_html.contains("<script>alert('xss')</script>"));
        }
    }

    #[test]
    fn vulnerability_cards_render_entrance_animation_across_modes_and_css() {
        let make_vuln = |kind: &str, line: usize| Vulnerability {
            vuln_type: kind.to_string(),
            severity: "High".to_string(),
            line_number: line,
            description: "Test finding".to_string(),
            fix_suggestion: "Fix finding".to_string(),
            confidence_score: Some(0.92),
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
                make_vuln("SQL Injection", 4),
                make_vuln("Command Injection", 9),
            ]),
            confidence_score: Some(0.92),
            provider: Some("Test Engine".to_string()),
            static_findings_count: Some(2),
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

        let dark_tpl = build_results_template(
            "audit_anim".to_string(),
            &sample,
            ResultsRenderParams {
                code: "x = 1\n",
                selected_severity: "ALL",
                selected_cwe: "ALL",
                min_confidence: 0,
                search_query: "",
                active_tab: "cards",
                should_record_history: false,
            },
        );
        let dark_html = dark_tpl.render().expect("dark template renders");
        assert_eq!(dark_html.matches("data-vuln-card-list").count(), 1);
        assert_eq!(dark_html.matches("vuln-card-enter").count(), 2);

        let classic_tpl = ClassicResultsTemplate { r: dark_tpl };
        let classic_html = classic_tpl.render().expect("classic template renders");
        assert_eq!(classic_html.matches("data-vuln-card-list").count(), 1);
        assert_eq!(classic_html.matches("vuln-card-enter").count(), 2);

        for css in [
            include_str!("../static/input.css"),
            include_str!("../static/app.css"),
        ] {
            assert!(css.contains("@keyframes vulnCardEnter"));
            assert!(css.contains(".vuln-card-enter"));
            assert!(css.contains(":nth-child(n+9)"));
            assert!(css.contains("prefers-reduced-motion: reduce"));
        }
    }

    #[test]
    fn scan_loading_indicator_renders_progress_bar_and_steps_across_modes_and_css() {
        let index_html = include_str!("../templates/index.html");
        let editor_fragment_html = include_str!("../templates/editor_fragment.html");

        assert!(index_html.contains("id=\"scan-indicator\""));
        assert!(index_html.contains("id=\"classic-spinner\""));
        assert!(index_html.contains("hx-indicator=\"#scan-indicator\""));
        assert!(index_html.contains("hx-indicator=\"#classic-spinner\""));
        assert!(editor_fragment_html.contains("hx-indicator=\"#scan-indicator\""));

        assert_eq!(index_html.matches("data-scan-progress-panel=").count(), 2);
        assert_eq!(index_html.matches("role=\"progressbar\"").count(), 2);
        assert_eq!(index_html.matches("scan-progress-shimmer").count(), 2);
        for step_idx in ["0", "1", "2", "3"] {
            let pattern = format!("data-scan-step=\"{}\"", step_idx);
            assert_eq!(index_html.matches(&pattern).count(), 2);
        }
        assert!(index_html.contains("ScanProgressController"));
        assert!(index_html.contains("htmx:beforeRequest"));
        assert!(index_html.contains("htmx:afterRequest"));

        for css in [
            include_str!("../static/input.css"),
            include_str!("../static/app.css"),
        ] {
            assert!(css.contains(".scan-progress-track"));
            assert!(css.contains(".scan-progress-fill"));
            assert!(css.contains("@keyframes scanProgressShimmer"));
            assert!(css.contains("[data-step-state=\"active\"]"));
            assert!(css.contains("[data-step-state=\"done\"]"));
            assert!(css.contains(".scan-progress-shimmer"));
        }
    }
}
