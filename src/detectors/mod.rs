pub mod ast_detectors;
pub mod deserialization;
pub mod startup_hooks;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::attack_mapping::build_attack_mapping;
use crate::cwe::lookup_cwe;
use crate::models::{FindingDisposition, Vulnerability};
use crate::rules::lookup_rule;
use crate::secrets::redact_secrets_in_text;

static SQL_KW: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|DROP\s+TABLE|UNION\s+SELECT)\b")
        .unwrap()
});
static PHP_SQL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(mysqli_query|mysql_query|pg_query)\s*\(|->query\s*\(").unwrap());
static PHP_CMD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(exec|shell_exec|system|passthru|proc_open)\s*\(").unwrap());
static PHP_LFI: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(include|include_once|require|require_once|file_get_contents)\b.*\$_(GET|POST|REQUEST|COOKIE)")
        .unwrap()
});
static PHP_HASH: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(md5|sha1)\s*\(").unwrap());

static CPP_BUF: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(strcpy|strcat|sprintf|vsprintf|gets|scanf)\s*\(").unwrap());
static CPP_CMD: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(system|popen)\s*\(").unwrap());
static CPP_FMT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(printf|fprintf|syslog)\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)").unwrap()
});

static CSHARP_SQL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(?:SqlCommand|ExecuteReader|ExecuteNonQuery|FromSqlRaw)\s*\([^)]*(\+|\$["'])"#,
    )
    .unwrap()
});
static CSHARP_CMD: Lazy<Regex> = Lazy::new(|| Regex::new(r"Process\.Start\s*\(").unwrap());

static RUBY_CMD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:system|exec)\s*\([^)]*#\{|`[^`]*#\{").unwrap());
static RUBY_EVAL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:eval|instance_eval|class_eval)\s*\(").unwrap());
static RUBY_SQL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\.(?:where|find_by_sql|execute)\s*\([^)]*#\{").unwrap());

static BASH_INJ: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:\beval\s+\$|\bcurl\s+[^|\n]+\|\s*(?:sh|bash)\b|\$\(\s*cat\b)").unwrap()
});
static SQL_DYNAMIC_EXEC: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b(EXECUTE\s+IMMEDIATE|EXEC\s*\(\s*@|sp_executesql)\b").unwrap());

#[allow(clippy::too_many_arguments)]
fn make_rule_finding(
    rule_id: &str,
    vuln_type: &str,
    severity_override: Option<&str>,
    disposition: FindingDisposition,
    line_num: usize,
    raw_line: &str,
    file_path: Option<&str>,
    desc: String,
) -> Vulnerability {
    let rule = lookup_rule(rule_id).unwrap();
    let severity = severity_override
        .unwrap_or_else(|| rule.default_severity.as_str())
        .to_string();
    let confidence = rule.default_confidence;
    let attack_mapping = rule.attack_technique_id.and_then(|tid| {
        build_attack_mapping(
            tid,
            rule.attack_relevance,
            confidence,
            disposition == FindingDisposition::Confirmed,
        )
    });

    Vulnerability {
        vuln_type: vuln_type.to_string(),
        severity,
        line_number: line_num,
        description: desc,
        fix_suggestion: rule.remediation.to_string(),
        confidence_score: Some(confidence),
        rule_id: Some(rule.rule_id.to_string()),
        name: Some(rule.name.to_string()),
        category: Some(rule.category.to_string()),
        cwe_id: Some(rule.cwe_id.to_string()),
        cwe_url: lookup_cwe(rule.cwe_id).map(|c| c.url.to_string()),
        attack_mapping: attack_mapping.map(|m| vec![m]),
        disposition: Some(disposition),
        file_path: file_path.map(|p| p.to_string()),
        column_number: Some(1),
        end_line: Some(line_num),
        evidence: Some(redact_secrets_in_text(raw_line.trim())),
        source_to_sink: None,
        attack_scenario: None,
        impact: Some(rule.impact.to_string()),
        safe_code_example: Some(rule.safe_code_example.to_string()),
        references: Some(
            lookup_cwe(rule.cwe_id)
                .map(|c| vec![c.url.to_string()])
                .unwrap_or_default(),
        ),
        limitations: Some(rule.limitations.to_string()),
    }
}

/// Context-aware detectors for Priority 2 (PHP, C/C++, C#, Ruby) and Priority 3 (Kotlin, Swift, Bash, SQL).
pub fn run_secondary_language_detectors(
    code: &str,
    lang_slug: &str,
    file_path: Option<&str>,
) -> Vec<Vulnerability> {
    let mut findings = Vec::new();

    for (idx, line) in code.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || (lang_slug != "bash" && trimmed.starts_with('#'))
        {
            continue;
        }

        match lang_slug {
            "php" => {
                if SQL_KW.is_match(line)
                    && (line.contains('$') || line.contains('.'))
                    && PHP_SQL.is_match(line)
                {
                    findings.push(make_rule_finding(
                        "ACR-INJ-001",
                        "php_sql_injection",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "PHP SQL query interpolates variables directly instead of PDO prepared statements.".to_string(),
                    ));
                }
                if PHP_CMD.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-CMD-001",
                        "php_command_injection",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "PHP OS command sink (exec/shell_exec/system/passthru) risks command injection.".to_string(),
                    ));
                }
                if line.contains("eval(") || line.contains("assert(") {
                    findings.push(make_rule_finding(
                        "ACR-CODE-001",
                        "php_dynamic_eval",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "PHP eval()/assert() evaluates dynamic code expressions.".to_string(),
                    ));
                }
                if PHP_LFI.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-PATH-001",
                        "php_file_inclusion",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "Request superglobal passed into file include/read enables LFI/RFI attacks.".to_string(),
                    ));
                }
                if PHP_HASH.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-CRYPTO-002",
                        "php_weak_hash",
                        Some("Medium"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "MD5/SHA1 is weak for integrity tokens or passwords; use password_hash()."
                            .to_string(),
                    ));
                }
            }
            "cpp" => {
                if CPP_BUF.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-MEM-001",
                        "cpp_unsafe_buffer_copy",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "Unbounded C/C++ buffer function (strcpy/strcat/sprintf/gets) risks buffer overflow.".to_string(),
                    ));
                }
                if CPP_CMD.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-CMD-001",
                        "cpp_os_command_injection",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "Calling system()/popen() spawns a shell and risks OS command injection."
                            .to_string(),
                    ));
                }
                if CPP_FMT.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-MEM-002",
                        "cpp_format_string",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "Non-literal variable supplied as format string to printf/fprintf/syslog."
                            .to_string(),
                    ));
                }
            }
            "csharp" => {
                if CSHARP_SQL.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-INJ-001",
                        "csharp_sql_injection",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        ".NET SQL command uses concatenated or interpolated strings instead of SqlParameter bindings.".to_string(),
                    ));
                }
                if CSHARP_CMD.is_match(line) && (line.contains('+') || line.contains("$\"")) {
                    findings.push(make_rule_finding(
                        "ACR-CMD-001",
                        "csharp_process_start_injection",
                        Some("High"),
                        FindingDisposition::Probable,
                        line_num,
                        trimmed,
                        file_path,
                        "Process.Start invoked with dynamic string construction.".to_string(),
                    ));
                }
            }
            "ruby" => {
                if RUBY_CMD.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-CMD-001",
                        "ruby_command_injection",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "Ruby shell execution interpolates variables inside command string."
                            .to_string(),
                    ));
                }
                if RUBY_EVAL.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-CODE-001",
                        "ruby_dynamic_eval",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "Ruby dynamic eval/instance_eval executes arbitrary strings.".to_string(),
                    ));
                }
                if RUBY_SQL.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-INJ-001",
                        "ruby_sql_injection",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "ActiveRecord SQL query interpolates variables directly instead of placeholder bindings.".to_string(),
                    ));
                }
            }
            "kotlin" | "swift" => {
                if SQL_KW.is_match(line) && (line.contains('$') || line.contains('+')) {
                    findings.push(make_rule_finding(
                        "ACR-INJ-001",
                        "mobile_sql_interpolation",
                        Some("High"),
                        FindingDisposition::Probable,
                        line_num,
                        trimmed,
                        file_path,
                        "SQL statement built via string interpolation or concatenation."
                            .to_string(),
                    ));
                }
            }
            "bash" => {
                if !trimmed.starts_with('#') && BASH_INJ.is_match(line) {
                    findings.push(make_rule_finding(
                        "ACR-CMD-001",
                        "bash_remote_pipe_or_eval",
                        Some("High"),
                        FindingDisposition::Confirmed,
                        line_num,
                        trimmed,
                        file_path,
                        "Shell script uses unsafe `eval $...` or pipes remote curl output directly to `sh`/`bash`.".to_string(),
                    ));
                }
            }
            "sql" if SQL_DYNAMIC_EXEC.is_match(line) => {
                findings.push(make_rule_finding(
                    "ACR-INJ-001",
                    "dynamic_sql_exec",
                    Some("High"),
                    FindingDisposition::Probable,
                    line_num,
                    trimmed,
                    file_path,
                    "Dynamic SQL procedure execution (EXEC / EXECUTE IMMEDIATE / sp_executesql) risks SQL injection.".to_string(),
                ));
            }
            _ => {}
        }
    }

    findings
}
