use crate::ai_security::scan_ai_security;
use crate::configuration_scanner::scan_configuration;
use crate::dependencies::scan_dependencies_with_osv;
use crate::detectors::ast_detectors::run_ast_detectors;
use crate::detectors::deserialization::scan_unsafe_deserialization;
use crate::detectors::run_secondary_language_detectors;
use crate::detectors::startup_hooks::scan_python_startup_hooks;
use crate::models::{BanditIssue, BanditScanResult, ScanErrorItem, Vulnerability};
use crate::parsers::{parse_source_program, resolve_target_language};
use crate::remediation::enrich_vulnerability;
use crate::scoring::deduplicate_findings;
use crate::secrets::{redact_secrets_in_text, scan_secrets};

pub use crate::parsers::{language_code_fence, language_display_name};

pub struct StaticPipelineOutput {
    pub language_slug: &'static str,
    pub vulnerabilities: Vec<Vulnerability>,
    pub legacy_scan: BanditScanResult,
    pub parser_warnings: Vec<String>,
    pub advisory_status: Option<String>,
}

fn to_bandit_issue(v: &Vulnerability) -> BanditIssue {
    let test_name = if let Some(ref rid) = v.rule_id {
        format!("{}:{}", rid, v.vuln_type)
    } else {
        v.vuln_type.clone()
    };
    BanditIssue {
        test_name,
        issue_text: redact_secrets_in_text(&v.description),
        issue_severity: v.severity.clone(),
        line_number: v.line_number,
        code_snippet: v.evidence.clone().map(|e| redact_secrets_in_text(&e)),
        more_info: v.cwe_url.clone(),
    }
}

/// Runs the full deterministic V2 static pipeline (sync modules + optional async OSV dependency lookup).
pub async fn run_full_static_pipeline_async(
    client: &reqwest::Client,
    code: &str,
    requested_language: Option<&str>,
    file_path: Option<&str>,
    enable_network_osv: bool,
) -> StaticPipelineOutput {
    let lang = resolve_target_language(code, requested_language, file_path);
    let mut all_findings: Vec<Vulnerability> = Vec::new();
    let mut parser_warnings = Vec::new();
    let mut scan_errors = Vec::new();
    let mut advisory_status = None;

    // 1. AST & Intra-procedural taint analysis for Priority 1 languages
    let parsed = parse_source_program(code, lang, file_path);
    if !parsed.parser_warnings.is_empty() {
        for warn in &parsed.parser_warnings {
            parser_warnings.push(warn.clone());
            scan_errors.push(ScanErrorItem {
                reason: warn.clone(),
                output: None,
            });
        }
    }
    if parsed.ast_parsed {
        all_findings.extend(run_ast_detectors(code, lang, &parsed, file_path));
    } else {
        all_findings.extend(run_secondary_language_detectors(code, lang, file_path));
    }

    // 2. Cross-language Unsafe Deserialization & Prototype Pollution
    all_findings.extend(scan_unsafe_deserialization(code, lang, file_path));

    // 3. Python Startup Hooks (.pth, sitecustomize.py, usercustomize.py, PYTHONPATH)
    if lang == "python"
        || file_path
            .map(|p| {
                let l = p.to_ascii_lowercase();
                l.ends_with(".pth") || l.contains("sitecustomize") || l.contains("usercustomize")
            })
            .unwrap_or(false)
    {
        all_findings.extend(scan_python_startup_hooks(code, file_path));
    }

    // 4. Context-aware Hardcoded Secrets Detection (always redacts evidence)
    all_findings.extend(scan_secrets(code, file_path, lang));

    // 5. AI / LLM Security Analysis (OWASP LLM01 / LLM02 / LLM05 / LLM06)
    if matches!(
        lang,
        "python" | "javascript" | "typescript" | "go" | "rust" | "java" | "cicd"
    ) {
        all_findings.extend(scan_ai_security(code, file_path));
    }

    // 6. CI/CD, Container, Kubernetes, Terraform, .env, Agent Config Scanner
    if lang == "cicd" {
        all_findings.extend(scan_configuration(code, file_path));
    }

    // 7. Dependency & Software Supply-Chain Analysis (+ optional OSV.dev lookup)
    if lang == "dependencies" {
        let (dep_findings, status) =
            scan_dependencies_with_osv(client, code, file_path, enable_network_osv).await;
        all_findings.extend(dep_findings);
        advisory_status = Some(status);
    }

    // 8. Enrich every finding & deduplicate
    for v in &mut all_findings {
        enrich_vulnerability(v, code, file_path);
    }
    let deduped = deduplicate_findings(all_findings);
    let legacy_issues: Vec<BanditIssue> = deduped.iter().map(to_bandit_issue).collect();

    StaticPipelineOutput {
        language_slug: lang,
        vulnerabilities: deduped,
        legacy_scan: BanditScanResult {
            results: legacy_issues,
            errors: scan_errors,
        },
        parser_warnings,
        advisory_status,
    }
}

/// Deterministic synchronous static scanner (preserves backward-compatible V1 signature).
pub fn run_static_scan_for_language(
    code: &str,
    requested_language: Option<&str>,
) -> (BanditScanResult, &'static str) {
    let lang = resolve_target_language(code, requested_language, None);
    let mut all_findings: Vec<Vulnerability> = Vec::new();
    let parsed = parse_source_program(code, lang, None);
    if parsed.ast_parsed {
        all_findings.extend(run_ast_detectors(code, lang, &parsed, None));
    } else {
        all_findings.extend(run_secondary_language_detectors(code, lang, None));
    }
    all_findings.extend(scan_unsafe_deserialization(code, lang, None));
    if lang == "python" {
        all_findings.extend(scan_python_startup_hooks(code, None));
    }
    all_findings.extend(scan_secrets(code, None, lang));
    all_findings.extend(scan_ai_security(code, None));
    if lang == "cicd" {
        all_findings.extend(scan_configuration(code, None));
    }

    for v in &mut all_findings {
        enrich_vulnerability(v, code, None);
    }
    let deduped = deduplicate_findings(all_findings);
    let legacy_issues = deduped.iter().map(to_bandit_issue).collect();
    let errors = parsed
        .parser_warnings
        .into_iter()
        .map(|reason| ScanErrorItem {
            reason,
            output: None,
        })
        .collect();

    (
        BanditScanResult {
            results: legacy_issues,
            errors,
        },
        lang,
    )
}

#[allow(dead_code)]
pub fn run_static_scan(code: &str) -> BanditScanResult {
    run_static_scan_for_language(code, None).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sql_injection_and_command_exec_with_ast() {
        let code = "def fetch(uid):\n    cursor.execute(\"SELECT * FROM users WHERE id = \" + uid)\n    subprocess.run(uid, shell=True)\n    return eval(uid)\n";
        let scan = run_static_scan(code);
        assert!(scan
            .results
            .iter()
            .any(|r| r.test_name.contains("sql_injection")));
        assert!(scan
            .results
            .iter()
            .any(|r| r.test_name.contains("command_injection")));
        assert!(scan
            .results
            .iter()
            .any(|r| r.test_name.contains("unsafe_code_execution")));
    }

    #[test]
    fn clean_code_returns_zero_findings() {
        let code = "import hashlib\nprint(hashlib.sha256(b'hello').hexdigest())\n";
        let scan = run_static_scan(code);
        assert!(scan.results.is_empty());
    }
}
