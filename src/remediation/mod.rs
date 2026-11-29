use crate::attack_mapping::build_attack_mapping;
use crate::cwe::lookup_cwe;
use crate::models::{FindingDisposition, Vulnerability};
use crate::rules::lookup_rule_by_legacy_test_name;
use crate::secrets::redact_secrets_in_text;

/// Enriches any finding (static or AI-explained) with authoritative CWE, rule metadata,
/// safe code examples, contextual ATT&CK links, and mandatory secret redaction.
pub fn enrich_vulnerability(v: &mut Vulnerability, code: &str, file_path: Option<&str>) {
    v.description = redact_secrets_in_text(&v.description);
    v.fix_suggestion = redact_secrets_in_text(&v.fix_suggestion);

    if v.evidence.is_none() && v.line_number > 0 {
        if let Some(raw_line) = code.lines().nth(v.line_number - 1) {
            v.evidence = Some(redact_secrets_in_text(raw_line.trim()));
        }
    } else if let Some(ref ev) = v.evidence {
        v.evidence = Some(redact_secrets_in_text(ev));
    }

    if v.file_path.is_none() {
        v.file_path = file_path.map(|s| s.to_string());
    }

    let lookup_hint = v.rule_id.as_deref().unwrap_or(v.vuln_type.as_str());
    let rule = lookup_rule_by_legacy_test_name(lookup_hint);

    if v.rule_id.is_none() {
        v.rule_id = Some(rule.rule_id.to_string());
    }
    if v.name.is_none() {
        v.name = Some(rule.name.to_string());
    }
    if v.category.is_none() {
        v.category = Some(rule.category.to_string());
    }
    if v.cwe_id.is_none() {
        v.cwe_id = Some(rule.cwe_id.to_string());
    }
    if v.cwe_url.is_none() {
        if let Some(cid) = v.cwe_id.as_deref() {
            v.cwe_url = lookup_cwe(cid).map(|c| c.url.to_string());
        }
    }
    if v.disposition.is_none() {
        v.disposition = Some(FindingDisposition::Probable);
    }
    if v.impact.is_none() {
        v.impact = Some(rule.impact.to_string());
    }
    if v.safe_code_example.is_none() {
        v.safe_code_example = Some(rule.safe_code_example.to_string());
    }
    if v.limitations.is_none() {
        v.limitations = Some(rule.limitations.to_string());
    }
    if v.references.is_none() {
        let mut refs = Vec::new();
        if let Some(url) = v.cwe_url.clone() {
            refs.push(url);
        }
        v.references = Some(refs);
    }
    if v.attack_mapping.is_none() {
        if let Some(tech) = rule.attack_technique_id {
            let conf = v.confidence_score.unwrap_or(rule.default_confidence);
            if let Some(m) = build_attack_mapping(
                tech,
                rule.attack_relevance,
                conf,
                v.disposition == Some(FindingDisposition::Confirmed),
            ) {
                v.attack_mapping = Some(vec![m]);
            }
        }
    }
}
