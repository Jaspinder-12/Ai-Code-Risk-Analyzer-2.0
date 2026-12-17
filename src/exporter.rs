use std::io::Write;

use chrono::Utc;
use regex::RegexBuilder;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::models::{AnalysisResponse, ExportMetadata, Vulnerability};
use crate::secrets::redact_secrets_in_text;

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Safely HTML-escapes text and wraps case-insensitive keyword matches in <mark>.
pub fn highlight_matches_html(text: &str, query: &str) -> String {
    highlight_matches_html_with_class(
        text,
        query,
        "bg-cyan-500/20 text-cyan-200 px-0.5 rounded font-semibold",
    )
}

/// Safely HTML-escapes text and wraps keyword matches in Solar Frost light <mark>.
pub fn highlight_matches_light_html(text: &str, query: &str) -> String {
    highlight_matches_html_with_class(
        text,
        query,
        "bg-orange-100 text-orange-900 px-0.5 rounded font-semibold",
    )
}

fn highlight_matches_html_with_class(text: &str, query: &str, mark_class: &str) -> String {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return html_escape(text);
    }

    let escaped_pattern = regex::escape(trimmed);
    let Ok(re) = RegexBuilder::new(&escaped_pattern)
        .case_insensitive(true)
        .build()
    else {
        return html_escape(text);
    };

    let mut out = String::with_capacity(text.len() + 32);
    let mut last_idx = 0;
    for mat in re.find_iter(text) {
        if mat.start() > last_idx {
            out.push_str(&html_escape(&text[last_idx..mat.start()]));
        }
        out.push_str(r#"<mark class=""#);
        out.push_str(mark_class);
        out.push_str(r#"">"#);
        out.push_str(&html_escape(&text[mat.start()..mat.end()]));
        out.push_str("</mark>");
        last_idx = mat.end();
    }
    if last_idx < text.len() {
        out.push_str(&html_escape(&text[last_idx..]));
    }
    out
}

fn escape_csv(val: &str) -> String {
    let trimmed_start = val.trim_start();
    let needs_formula_guard = val.starts_with(['=', '+', '-', '@', '\t', '\r'])
        || trimmed_start.starts_with(['=', '+', '-', '@']);
    let safe_val = if needs_formula_guard {
        format!("'{}", val)
    } else {
        val.to_string()
    };
    format!("\"{}\"", safe_val.replace('"', "\"\""))
}

pub fn generate_csv_content(
    vulnerabilities: &[Vulnerability],
    metadata: &ExportMetadata,
) -> String {
    let headers = [
        "Finding #",
        "Rule ID",
        "CWE",
        "ATT&CK",
        "Disposition",
        "File",
        "Language",
        "Severity",
        "Type",
        "Line Number",
        "Confidence Score",
        "Description",
        "Remediation Suggestion",
        "Overall Risk Level",
        "Analysis Engine",
        "Audit Timestamp",
    ]
    .join(",");

    let mut lines = Vec::with_capacity(vulnerabilities.len() + 1);
    lines.push(headers);
    let language_label = metadata.language.as_deref().unwrap_or("Unknown");

    for (idx, v) in vulnerabilities.iter().enumerate() {
        let score_str = if let Some(s) = v.confidence_score {
            format!("{}%", (s * 100.0).round() as i64)
        } else if let Some(s) = metadata.confidence_score {
            format!("{}%", (s * 100.0).round() as i64)
        } else {
            "N/A".to_string()
        };

        let line_str = if v.line_number > 0 {
            v.line_number.to_string()
        } else {
            "N/A".to_string()
        };

        let attack_str = v
            .attack_mapping
            .as_ref()
            .and_then(|list| list.first())
            .map(|m| format!("{} ({})", m.technique_id, m.tactic))
            .unwrap_or_else(|| "None".to_string());

        let disp_str = v.disposition.map(|d| d.as_label()).unwrap_or("Probable");

        let row = [
            escape_csv(&format!("VULN-{:03}", idx + 1)),
            escape_csv(v.rule_id.as_deref().unwrap_or("N/A")),
            escape_csv(v.cwe_id.as_deref().unwrap_or("N/A")),
            escape_csv(&attack_str),
            escape_csv(disp_str),
            escape_csv(v.file_path.as_deref().unwrap_or("inline")),
            escape_csv(language_label),
            escape_csv(&v.severity),
            escape_csv(&v.vuln_type),
            escape_csv(&line_str),
            escape_csv(&score_str),
            escape_csv(&redact_secrets_in_text(&v.description)),
            escape_csv(&redact_secrets_in_text(&v.fix_suggestion)),
            escape_csv(metadata.risk_level.as_deref().unwrap_or("Unknown")),
            escape_csv(
                metadata
                    .provider
                    .as_deref()
                    .unwrap_or("AI Code Risk Analyzer Rust Security Engine"),
            ),
            escape_csv(&metadata.timestamp),
        ]
        .join(",");
        lines.push(row);
    }

    lines.join("\r\n")
}

pub fn generate_executive_html(
    vulnerabilities: &[Vulnerability],
    metadata: &ExportMetadata,
    auto_print: bool,
) -> String {
    let total = vulnerabilities.len();
    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;

    for v in vulnerabilities {
        match v.severity.to_ascii_lowercase().as_str() {
            "critical" => critical += 1,
            "high" => high += 1,
            "medium" => medium += 1,
            "low" | "info" | "informational" => low += 1,
            _ => medium += 1,
        }
    }

    let pct = |count: usize| -> usize {
        if total == 0 {
            0
        } else {
            ((count as f64 / total as f64) * 100.0).round() as usize
        }
    };

    let risk_label = metadata.risk_level.as_deref().unwrap_or("Unknown");
    let risk_color = match risk_label.to_ascii_lowercase().as_str() {
        "high" | "critical" => "#dc2626",
        "medium" => "#d97706",
        _ => "#16a34a",
    };

    let overall_conf = metadata
        .confidence_score
        .map(|s| format!("{}%", (s * 100.0).round() as i64))
        .unwrap_or_else(|| "N/A".to_string());

    let language_label = metadata.language.as_deref().unwrap_or("Multi-Language");

    let engine = metadata
        .provider
        .as_deref()
        .unwrap_or("Rust AST Engine + Gemini")
        .split('(')
        .next()
        .unwrap_or("Rust AST Engine + Gemini")
        .trim();

    let findings_html = if vulnerabilities.is_empty() {
        r#"<div style="padding: 24px; text-align: center; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;">No vulnerabilities detected. Source code meets security baseline requirements.</div>"#.to_string()
    } else {
        vulnerabilities
            .iter()
            .enumerate()
            .map(|(i, vuln)| {
                let pill_class = match vuln.severity.to_ascii_lowercase().as_str() {
                    "critical" => "severity-pill-critical",
                    "high" => "severity-pill-high",
                    "medium" => "severity-pill-medium",
                    _ => "severity-pill-low",
                };
                let conf_badge = vuln
                    .confidence_score
                    .or(metadata.confidence_score)
                    .map(|s| format!("{}% Confidence", (s * 100.0).round() as i64))
                    .unwrap_or_else(|| "Audited".to_string());
                let line_label = if vuln.line_number > 0 {
                    format!("Line {}", vuln.line_number)
                } else {
                    "Global".to_string()
                };
                let meta_tags = [
                    vuln.cwe_id.clone(),
                    vuln.rule_id.clone(),
                    vuln.disposition.map(|d| d.as_label().to_string()),
                    vuln.attack_mapping
                        .as_ref()
                        .and_then(|a| a.first())
                        .map(|m| format!("ATT&CK {}", m.technique_id)),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");

                let evidence_html = vuln
                    .evidence
                    .as_deref()
                    .filter(|e| !e.is_empty())
                    .map(|ev| {
                        format!(
                            r#"<pre style="background:#f8fafc;border:1px solid #e2e8f0;padding:8px;border-radius:6px;font-size:11px;overflow-x:auto;margin:6px 0;">{}</pre>"#,
                            html_escape(&redact_secrets_in_text(ev))
                        )
                    })
                    .unwrap_or_default();

                format!(
                    r#"<div class="finding-card">
  <div class="finding-header">
    <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
      <span class="{pill_class}">{severity}</span>
      <span class="finding-title">#{num} - {vtype}</span>
    </div>
    <div style="display: flex; align-items: center; gap: 8px; font-family: monospace; font-size: 12px; color: #64748b; font-weight: 600;">
      <span>{line_label}</span>
      <span style="color: #cbd5e1;">&bull;</span>
      <span style="color: #0369a1; background: #e0f2fe; padding: 1px 6px; border-radius: 4px;">{conf_badge}</span>
    </div>
  </div>
  <div style="font-size: 11px; font-family: monospace; color: #475569; margin-bottom: 6px;">{meta_tags}</div>
  <div class="finding-desc">{desc}</div>
  {evidence_html}
  <div class="fix-box">
    <div class="fix-title">Improvement &amp; Mitigation Guidance</div>
    <div class="fix-text">{fix}</div>
  </div>
</div>"#,
                    pill_class = pill_class,
                    severity = html_escape(&vuln.severity),
                    num = i + 1,
                    vtype = html_escape(&vuln.vuln_type),
                    line_label = line_label,
                    conf_badge = html_escape(&conf_badge),
                    meta_tags = html_escape(&meta_tags),
                    desc = html_escape(&redact_secrets_in_text(&vuln.description)),
                    evidence_html = evidence_html,
                    fix = html_escape(&redact_secrets_in_text(&vuln.fix_suggestion)),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let auto_print_script = if auto_print {
        "<script>window.addEventListener('DOMContentLoaded', () => setTimeout(() => window.print(), 350));</script>"
    } else {
        ""
    };

    let filter_banner = metadata
        .filter_applied
        .as_ref()
        .map(|f| {
            format!(
                r#"<div style="margin-bottom: 16px; padding: 8px 12px; border-radius: 6px; background: #f0f9ff; border: 1px solid #bae6fd; font-size: 12px; color: #0369a1;"><strong>Scope Filter Applied:</strong> {}</div>"#,
                html_escape(f)
            )
        })
        .unwrap_or_default();

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>AI Code Risk Analyzer - Security Audit Report</title>
  <style>
    @media print {{
      body {{ margin: 0; padding: 20px; font-size: 12pt; }}
      .no-print {{ display: none !important; }}
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      line-height: 1.5; color: #0f172a; background: #ffffff;
      max-width: 900px; margin: 40px auto; padding: 0 24px;
    }}
    .header-bar {{
      border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px;
      display: flex; justify-content: space-between; align-items: flex-end;
    }}
    .title {{ font-size: 24px; font-weight: 800; color: #0f172a; margin: 0; }}
    .subtitle {{ font-size: 13px; color: #64748b; margin-top: 4px; }}
    .meta-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
    .meta-box {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }}
    .meta-label {{ font-size: 11px; font-weight: 600; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; }}
    .meta-value {{ font-size: 18px; font-weight: 700; color: #0f172a; margin-top: 2px; }}
    .severity-pill-critical {{ color: #e11d48; background: #ffe4e6; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 12px; }}
    .severity-pill-high {{ color: #dc2626; background: #fee2e2; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 12px; }}
    .severity-pill-medium {{ color: #d97706; background: #fef3c7; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 12px; }}
    .severity-pill-low {{ color: #16a34a; background: #dcfce7; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 12px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 8px; margin-bottom: 28px; }}
    th {{ background: #f1f5f9; text-align: left; font-size: 11px; text-transform: uppercase; padding: 8px 12px; border-bottom: 1px solid #cbd5e1; color: #475569; }}
    td {{ padding: 10px 12px; border-bottom: 1px solid #e2e8f0; font-size: 13px; }}
    .finding-card {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 16px; background: #ffffff; }}
    .finding-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
    .finding-title {{ font-size: 15px; font-weight: 700; color: #0f172a; margin: 0; }}
    .finding-desc {{ font-size: 13px; color: #334155; margin: 8px 0; line-height: 1.6; }}
    .fix-box {{ background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 6px; padding: 10px 12px; margin-top: 10px; }}
    .fix-title {{ font-size: 11px; font-weight: 700; color: #166534; text-transform: uppercase; margin-bottom: 4px; }}
    .fix-text {{ font-size: 13px; color: #14532d; line-height: 1.5; }}
    .print-actions {{ position: sticky; top: 0; background: #ffffff; padding: 12px 0; border-bottom: 1px solid #e2e8f0; margin-bottom: 20px; display: flex; gap: 12px; }}
    .btn {{ background: #0284c7; color: #ffffff; padding: 8px 16px; border: none; border-radius: 6px; font-size: 13px; font-weight: 600; cursor: pointer; }}
    .btn-outline {{ background: #ffffff; color: #334155; border: 1px solid #cbd5e1; }}
  </style>
</head>
<body>
  <div class="print-actions no-print">
    <button class="btn" onclick="window.print()">Print / Save as PDF</button>
    <button class="btn btn-outline" onclick="window.close()">Close</button>
  </div>
  <div class="header-bar">
    <div>
      <h1 class="title">AI Code Risk Analyzer Security Audit Report</h1>
      <div class="subtitle">Evidence-Based SAST, Supply-Chain &amp; Threat Intelligence ({language_label})</div>
    </div>
    <div style="text-align: right;">
      <div style="font-size: 12px; color: #64748b;">Report Generated:</div>
      <div style="font-size: 13px; font-weight: 600; color: #0f172a;">{ts}</div>
    </div>
  </div>
  {filter_banner}
  <div class="meta-grid">
    <div class="meta-box">
      <div class="meta-label">Overall Risk Level</div>
      <div class="meta-value" style="color: {risk_color};">{risk_label} Risk</div>
    </div>
    <div class="meta-box">
      <div class="meta-label">Total Findings</div>
      <div class="meta-value">{total}</div>
    </div>
    <div class="meta-box">
      <div class="meta-label">Confidence Score</div>
      <div class="meta-value">{overall_conf}</div>
    </div>
    <div class="meta-box">
      <div class="meta-label">Analysis Engine</div>
      <div class="meta-value" style="font-size: 13px; margin-top: 4px;">{engine}</div>
    </div>
  </div>
  <h3 style="font-size: 14px; text-transform: uppercase; margin-bottom: 8px; color: #334155;">Severity Distribution Summary</h3>
  <table>
    <thead>
      <tr><th>Severity Tier</th><th>Findings Count</th><th>Percentage</th><th>Risk Weight</th></tr>
    </thead>
    <tbody>
      <tr><td><span class="severity-pill-critical">Critical</span></td><td><strong>{critical}</strong></td><td>{p_crit}%</td><td>4x</td></tr>
      <tr><td><span class="severity-pill-high">High</span></td><td><strong>{high}</strong></td><td>{p_high}%</td><td>3x</td></tr>
      <tr><td><span class="severity-pill-medium">Medium</span></td><td><strong>{medium}</strong></td><td>{p_med}%</td><td>2x</td></tr>
      <tr><td><span class="severity-pill-low">Low / Info</span></td><td><strong>{low}</strong></td><td>{p_low}%</td><td>1x</td></tr>
    </tbody>
  </table>

  <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 24px;">
    <h3 style="font-size: 14px; text-transform: uppercase; margin-top: 0; margin-bottom: 8px; color: #0f172a;">Risk Mitigation &amp; Architecture Security Roadmap</h3>
    <p style="font-size: 13px; color: #334155; margin-bottom: 12px; line-height: 1.5;">
      This security assessment combines static AST pattern matching, data taint-flow analysis, and Gemini AI threat intelligence across OWASP Top 10, MITRE CWE, and MITRE ATT&amp;CK frameworks.
    </p>
    <ul style="margin: 0; padding-left: 20px; font-size: 13px; color: #334155; line-height: 1.6;">
      <li><strong>Immediate Priority (Critical &amp; High):</strong> Remediate any identified injection sinks (SQLi, Command Execution), insecure deserialization, or hardcoded secrets immediately before deployment.</li>
      <li><strong>Defense in Depth (Medium):</strong> Implement strict input type validation, parameterized database queries, and context-aware output encoding across all input/output boundaries.</li>
      <li><strong>Supply Chain &amp; Governance (Low/Info):</strong> Pin dependency version manifests and enforce automated SAST checks in CI/CD pipelines.</li>
    </ul>
  </div>

  <h3 style="font-size: 14px; text-transform: uppercase; margin-bottom: 12px; color: #334155;">Detailed Findings &amp; Actionable Remediation ({total})</h3>
  {findings_html}
  <div style="margin-top: 40px; border-top: 1px solid #e2e8f0; padding-top: 12px; font-size: 11px; color: #94a3b8; text-align: center;">
    AI Code Risk Analyzer Security Audit &bull; Generated by Rust Tree-sitter SAST Engine &amp; Gemini AI.
  </div>
  {auto_print_script}
</body>
</html>"#,
        ts = html_escape(&metadata.timestamp),
        language_label = html_escape(language_label),
        filter_banner = filter_banner,
        risk_color = risk_color,
        risk_label = html_escape(risk_label),
        total = total,
        overall_conf = overall_conf,
        engine = html_escape(engine),
        critical = critical,
        p_crit = pct(critical),
        high = high,
        p_high = pct(high),
        medium = medium,
        p_med = pct(medium),
        low = low,
        p_low = pct(low),
        findings_html = findings_html,
        auto_print_script = auto_print_script,
    )
}

pub fn generate_audit_zip(
    result: &AnalysisResponse,
    vulnerabilities: &[Vulnerability],
    metadata: &ExportMetadata,
) -> Result<Vec<u8>, String> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    {
        let mut zip = ZipWriter::new(&mut cursor);

        zip.start_file("findings.csv", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(generate_csv_content(vulnerabilities, metadata).as_bytes())
            .map_err(|e| e.to_string())?;

        let mut scoped_result = result.clone();
        scoped_result.vulnerabilities = Some(vulnerabilities.to_vec());
        let json_str = serde_json::to_string_pretty(&scoped_result).map_err(|e| e.to_string())?;
        zip.start_file("report.json", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(json_str.as_bytes())
            .map_err(|e| e.to_string())?;

        let html_report = generate_executive_html(vulnerabilities, metadata, false);
        zip.start_file("executive-summary.html", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(html_report.as_bytes())
            .map_err(|e| e.to_string())?;

        let manifest = format!(
            "AI Code Risk Analyzer Security Audit Bundle (Rust Server)\n\
             ============================================================\n\
             Generated on: {}\n\
             Target Language: {}\n\
             Total Findings Included: {}\n\
             Overall Risk Level: {}\n\
             Confidence Score: {}\n\
             Engine: {}\n\n\
             Bundle Contents:\n\
             - findings.csv: CWE/ATT&CK/Rule-enriched spreadsheet\n\
             - report.json: Full structured V2 JSON analysis\n\
             - executive-summary.html: Printable executive report with redacted evidence\n",
            Utc::now().to_rfc3339(),
            metadata.language.as_deref().unwrap_or("Multi-Language"),
            vulnerabilities.len(),
            metadata.risk_level.as_deref().unwrap_or("Unknown"),
            metadata
                .confidence_score
                .map(|s| format!("{}%", (s * 100.0).round() as i64))
                .unwrap_or_else(|| "N/A".to_string()),
            metadata
                .provider
                .as_deref()
                .unwrap_or("AI Code Risk Analyzer (Rust AST + Gemini)"),
        );
        zip.start_file("README-AUDIT.txt", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(manifest.as_bytes())
            .map_err(|e| e.to_string())?;

        zip.finish().map_err(|e| e.to_string())?;
    }

    Ok(cursor.into_inner())
}
