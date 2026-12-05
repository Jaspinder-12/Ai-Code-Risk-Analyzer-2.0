use std::collections::HashMap;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::attack_mapping::build_attack_mapping;
use crate::models::{FindingDisposition, Vulnerability};
use crate::rules::lookup_rule;

static AWS_ACCESS_KEY_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b").unwrap());
static GITHUB_TOKEN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b").unwrap()
});
static GOOGLE_API_KEY_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(AIza[0-9A-Za-z\-_]{35})\b").unwrap());
static STRIPE_OR_AI_KEY_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"\b((?:sk_live|rk_live|sk-proj|sk-ant-api03)-[0-9A-Za-z\-_]{16,}|sk-[0-9A-Za-z]{28,})\b",
    )
    .unwrap()
});
static SLACK_TOKEN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(xox[baprs]-[0-9A-Za-z\-]{14,})\b").unwrap());
static PRIVATE_KEY_HEADER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----").unwrap()
});
static DB_URI_CREDS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r##"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://([A-Za-z0-9._-]+):([^@\s'"`]{4,})@([A-Za-z0-9.\-:\[\]]+)"##).unwrap()
});
static SECRET_ASSIGN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r##"(?i)\b([A-Za-z0-9_]*(?:password|passwd|pwd|secret|api_?key|token|auth_?token|access_?key|client_?secret|signing_?key|private_?key|aws_secret_access_key)[A-Za-z0-9_]*)\b\s*[:=]+\s*['"`]([^'"`\r\n]{6,})['"`]"##,
    )
    .unwrap()
});
static ENV_FILE_SECRET_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r##"(?i)^(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|TOKEN|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*=\s*['"]?([^'"\r\n#\s]{6,})['"]?"##,
    )
    .unwrap()
});
static JWT_TOKEN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b").unwrap()
});

static ENV_LOOKUP_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)\b(?:os\.environ|os\.getenv|std::env|process\.env|System\.getenv|os\.Getenv|getenv|env::|secretsmanager)\b|\$\{\{\s*secrets\.|\$\{[A-Z0-9_]+\}",
    )
    .unwrap()
});

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let total = s.chars().count() as f64;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
    }
    counts.values().fold(0.0, |acc, &count| {
        let p = count as f64 / total;
        acc - p * p.log2()
    })
}

pub fn is_placeholder_secret(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.len() < 6 {
        return true;
    }
    let markers = [
        "example",
        "changeme",
        "change_me",
        "replace_me",
        "your_",
        "my_gemini",
        "placeholder",
        "dummy",
        "sample",
        "fake_",
        "mock_",
        "test_only",
        "insert_",
        "<secret",
        "<token",
        "<password",
        "redacted",
    ];
    if markers.iter().any(|m| lower.contains(m)) {
        return true;
    }
    // Repeated single character like "xxxxxxxx" or "********"
    let first = lower.chars().next();
    if let Some(ch) = first {
        if lower.chars().all(|c| c == ch) {
            return true;
        }
    }
    lower.starts_with("${") || lower.starts_with("env:")
}

/// Redacts recognized secret value keeping only minimal prefix/suffix for triage context.
pub fn mask_secret_value(val: &str) -> String {
    let trimmed = val.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "[REDACTED]".to_string();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars
        .iter()
        .rev()
        .take(2)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{}****{}", prefix, suffix)
}

/// Redacts all sensitive secret patterns in arbitrary text (evidence, logs, snippets, reports).
pub fn redact_secrets_in_text(input: &str) -> String {
    let mut out = input.to_string();

    if PRIVATE_KEY_HEADER_RE.is_match(&out) {
        out = PRIVATE_KEY_HEADER_RE
            .replace_all(&out, "-----BEGIN [REDACTED_PRIVATE_KEY]-----")
            .to_string();
    }

    out = AWS_ACCESS_KEY_RE
        .replace_all(&out, |caps: &regex::Captures| mask_secret_value(&caps[1]))
        .to_string();
    out = GITHUB_TOKEN_RE
        .replace_all(&out, |caps: &regex::Captures| mask_secret_value(&caps[1]))
        .to_string();
    out = GOOGLE_API_KEY_RE
        .replace_all(&out, |caps: &regex::Captures| mask_secret_value(&caps[1]))
        .to_string();
    out = STRIPE_OR_AI_KEY_RE
        .replace_all(&out, |caps: &regex::Captures| mask_secret_value(&caps[1]))
        .to_string();
    out = SLACK_TOKEN_RE
        .replace_all(&out, |caps: &regex::Captures| mask_secret_value(&caps[1]))
        .to_string();
    out = JWT_TOKEN_RE
        .replace_all(&out, |caps: &regex::Captures| mask_secret_value(&caps[1]))
        .to_string();

    out = DB_URI_CREDS_RE
        .replace_all(&out, |caps: &regex::Captures| {
            let full = &caps[0];
            let scheme_end = full.find("://").map(|i| i + 3).unwrap_or(0);
            format!(
                "{}{}:[REDACTED]@{}",
                &full[..scheme_end],
                &caps[1],
                &caps[3]
            )
        })
        .to_string();

    out = SECRET_ASSIGN_RE
        .replace_all(&out, |caps: &regex::Captures| {
            let val = &caps[2];
            if is_placeholder_secret(val) {
                caps[0].to_string()
            } else {
                format!("{} = \"{}\"", &caps[1], mask_secret_value(val))
            }
        })
        .to_string();

    out = ENV_FILE_SECRET_RE
        .replace_all(&out, |caps: &regex::Captures| {
            let val = &caps[2];
            if is_placeholder_secret(val) {
                caps[0].to_string()
            } else {
                format!("{}=\"{}\"", &caps[1], mask_secret_value(val))
            }
        })
        .to_string();

    out
}

fn is_test_context(file_path: Option<&str>, line: &str) -> bool {
    if let Some(fp) = file_path {
        let lower = fp.to_ascii_lowercase();
        if lower.contains("test_")
            || lower.contains("_test.")
            || lower.contains(".test.")
            || lower.contains(".spec.")
            || lower.contains("/tests/")
            || lower.contains("/fixtures/")
        {
            return true;
        }
    }
    let l = line.to_ascii_lowercase();
    l.contains("mock_") || l.contains("fixture")
}

#[allow(clippy::too_many_arguments)]
fn build_secret_vuln(
    rule_id: &str,
    vuln_type: &str,
    severity: &str,
    confidence: f64,
    line_num: usize,
    raw_line: &str,
    description: String,
    disposition: FindingDisposition,
    file_path: Option<&str>,
) -> Vulnerability {
    let rule = lookup_rule(rule_id).unwrap();
    let redacted_evidence = redact_secrets_in_text(raw_line.trim());
    let attack_mapping = rule.attack_technique_id.and_then(|tech| {
        build_attack_mapping(
            tech,
            rule.attack_relevance,
            confidence,
            disposition == FindingDisposition::Confirmed,
        )
    });

    Vulnerability {
        vuln_type: vuln_type.to_string(),
        severity: severity.to_string(),
        line_number: line_num,
        description,
        fix_suggestion: rule.remediation.to_string(),
        confidence_score: Some(confidence),
        rule_id: Some(rule.rule_id.to_string()),
        name: Some(rule.name.to_string()),
        category: Some(rule.category.to_string()),
        cwe_id: Some(rule.cwe_id.to_string()),
        cwe_url: crate::cwe::lookup_cwe(rule.cwe_id).map(|c| c.url.to_string()),
        attack_mapping: attack_mapping.map(|m| vec![m]),
        disposition: Some(disposition),
        file_path: file_path.map(|p| p.to_string()),
        column_number: Some(1),
        end_line: Some(line_num),
        evidence: Some(redacted_evidence),
        source_to_sink: None,
        attack_scenario: Some("Attackers scanning public repositories or extracted container layers harvest plaintext credentials to pivot directly into cloud/API/database infrastructure.".to_string()),
        impact: Some(rule.impact.to_string()),
        safe_code_example: Some(rule.safe_code_example.to_string()),
        references: Some(vec![
            "https://cwe.mitre.org/data/definitions/798.html".to_string(),
            "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password".to_string(),
        ]),
        limitations: Some(rule.limitations.to_string()),
    }
}

/// Scans arbitrary code or config text for hardcoded credentials and ALWAYS redacts extracted evidence.
pub fn scan_secrets(code: &str, file_path: Option<&str>, lang_slug: &str) -> Vec<Vulnerability> {
    let mut findings = Vec::new();

    for (idx, line) in code.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if ENV_LOOKUP_RE.is_match(line) && !AWS_ACCESS_KEY_RE.is_match(line) {
            continue;
        }

        let in_test = is_test_context(file_path, line);

        if PRIVATE_KEY_HEADER_RE.is_match(line) {
            findings.push(build_secret_vuln(
                "ACR-SEC-002",
                "embedded_private_key",
                if in_test { "Low" } else { "Critical" },
                if in_test { 0.55 } else { 0.99 },
                line_num,
                line,
                "Embedded cryptographic private key header detected in artifact. Evidence has been redacted.".to_string(),
                if in_test {
                    FindingDisposition::Suppressed
                } else {
                    FindingDisposition::Confirmed
                },
                file_path,
            ));
            continue;
        }

        if let Some(caps) = AWS_ACCESS_KEY_RE.captures(line) {
            let masked = mask_secret_value(&caps[1]);
            findings.push(build_secret_vuln(
                "ACR-SEC-001",
                "hardcoded_aws_access_key",
                if in_test { "Low" } else { "High" },
                if in_test { 0.60 } else { 0.97 },
                line_num,
                line,
                format!("Hardcoded AWS Access Key ID ({}) detected.", masked),
                if in_test {
                    FindingDisposition::Suppressed
                } else {
                    FindingDisposition::Confirmed
                },
                file_path,
            ));
            continue;
        }

        if let Some(caps) = GITHUB_TOKEN_RE.captures(line) {
            let masked = mask_secret_value(&caps[1]);
            findings.push(build_secret_vuln(
                "ACR-SEC-001",
                "hardcoded_github_token",
                if in_test { "Low" } else { "Critical" },
                if in_test { 0.60 } else { 0.98 },
                line_num,
                line,
                format!(
                    "Hardcoded GitHub Personal Access Token ({}) detected.",
                    masked
                ),
                if in_test {
                    FindingDisposition::Suppressed
                } else {
                    FindingDisposition::Confirmed
                },
                file_path,
            ));
            continue;
        }

        if let Some(caps) = GOOGLE_API_KEY_RE
            .captures(line)
            .or_else(|| STRIPE_OR_AI_KEY_RE.captures(line))
            .or_else(|| SLACK_TOKEN_RE.captures(line))
        {
            let masked = mask_secret_value(&caps[1]);
            findings.push(build_secret_vuln(
                "ACR-SEC-001",
                "hardcoded_api_token",
                if in_test { "Low" } else { "Critical" },
                if in_test { 0.58 } else { 0.96 },
                line_num,
                line,
                format!("Hardcoded third-party API token ({}) detected.", masked),
                if in_test {
                    FindingDisposition::Suppressed
                } else {
                    FindingDisposition::Confirmed
                },
                file_path,
            ));
            continue;
        }

        if let Some(caps) = DB_URI_CREDS_RE.captures(line) {
            let pass = &caps[2];
            if !is_placeholder_secret(pass) {
                findings.push(build_secret_vuln(
                    "ACR-SEC-001",
                    "hardcoded_database_uri_password",
                    if in_test { "Low" } else { "High" },
                    if in_test { 0.55 } else { 0.94 },
                    line_num,
                    line,
                    format!(
                        "Database connection URI for host '{}' contains an embedded plaintext password (redacted).",
                        &caps[3]
                    ),
                    if in_test {
                        FindingDisposition::Suppressed
                    } else {
                        FindingDisposition::Confirmed
                    },
                    file_path,
                ));
                continue;
            }
        }

        if let Some(caps) = JWT_TOKEN_RE.captures(line) {
            let masked = mask_secret_value(&caps[1]);
            findings.push(build_secret_vuln(
                "ACR-SEC-001",
                "hardcoded_jwt_token",
                if in_test { "Low" } else { "High" },
                if in_test { 0.50 } else { 0.90 },
                line_num,
                line,
                format!(
                    "Hardcoded signed JWT bearer token ({}) embedded in source.",
                    masked
                ),
                if in_test {
                    FindingDisposition::Suppressed
                } else {
                    FindingDisposition::Probable
                },
                file_path,
            ));
            continue;
        }

        // Context-aware secret variable assignment (with placeholder suppression + entropy scoring)
        if let Some(caps) = SECRET_ASSIGN_RE.captures(line) {
            let var_name = &caps[1];
            let secret_val = &caps[2];
            if !is_placeholder_secret(secret_val) {
                let entropy = shannon_entropy(secret_val);
                let is_high_entropy = entropy >= 3.2 || secret_val.len() >= 14;
                let conf = if in_test {
                    0.45
                } else if is_high_entropy {
                    0.91
                } else {
                    0.78
                };
                findings.push(build_secret_vuln(
                    "ACR-SEC-001",
                    "hardcoded_credential_assignment",
                    if in_test {
                        "Low"
                    } else if is_high_entropy {
                        "High"
                    } else {
                        "Medium"
                    },
                    conf,
                    line_num,
                    line,
                    format!(
                        "Hardcoded credential assigned to '{}' (entropy {:.2}; secret redacted).",
                        var_name, entropy
                    ),
                    if in_test {
                        FindingDisposition::Suppressed
                    } else if is_high_entropy {
                        FindingDisposition::Confirmed
                    } else {
                        FindingDisposition::Probable
                    },
                    file_path,
                ));
                continue;
            }
        }

        // .env / CI config KEY=VALUE secrets
        if (lang_slug == "cicd" || file_path.map(|p| p.contains(".env")).unwrap_or(false))
            && !trimmed.starts_with('#')
        {
            if let Some(caps) = ENV_FILE_SECRET_RE.captures(trimmed) {
                let key = &caps[1];
                let val = &caps[2];
                if !is_placeholder_secret(val) {
                    let entropy = shannon_entropy(val);
                    findings.push(build_secret_vuln(
                        "ACR-SEC-001",
                        "hardcoded_env_secret",
                        if in_test { "Low" } else { "High" },
                        if in_test { 0.50 } else { 0.92 },
                        line_num,
                        line,
                        format!(
                            "Plaintext secret assigned to '{}' in environment/config file (entropy {:.2}; redacted).",
                            key, entropy
                        ),
                        if in_test {
                            FindingDisposition::Suppressed
                        } else {
                            FindingDisposition::Confirmed
                        },
                        file_path,
                    ));
                }
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_aws_github_and_db_secrets() {
        let raw_aws = concat!("AWS_KEY = \"", "AKIA", "IOSFODNN7EXAMPLE\"");
        let redacted = redact_secrets_in_text(raw_aws);
        assert!(!redacted.contains(concat!("AKIA", "IOSFODNN7EXAMPLE")));
        assert!(redacted.contains("AKIA****LE"));

        let db = "postgres://admin:SuperSecretPass99!@prod.db.internal:5432/app";
        let redacted_db = redact_secrets_in_text(db);
        assert!(!redacted_db.contains("SuperSecretPass99!"));
        assert!(redacted_db.contains("[REDACTED]"));
    }

    #[test]
    fn suppresses_placeholders_and_env_lookups() {
        let clean = r#"
api_key = os.getenv("OPENAI_API_KEY")
sample_token = "your_api_key_here"
test_pwd = "changeme123"
"#;
        let findings = scan_secrets(clean, Some("app.py"), "python");
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_real_secret_and_never_exposes_raw_value() {
        let code = concat!(
            "GITHUB_TOKEN = \"",
            "ghp_",
            "1234567890abcdefghijklmnopqr9999\""
        );
        let findings = scan_secrets(code, Some("deploy.py"), "python");
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.cwe_id.as_deref(), Some("CWE-798"));
        assert!(!f
            .evidence
            .as_deref()
            .unwrap_or("")
            .contains("abcdefghijklmnopqr9999"));
        assert!(!f.description.contains("abcdefghijklmnopqr9999"));
    }
}
