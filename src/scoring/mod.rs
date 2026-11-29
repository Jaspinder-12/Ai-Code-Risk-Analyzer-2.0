use std::collections::HashMap;

use crate::models::{FindingDisposition, RiskSummary, SeverityLevel, Vulnerability};

/// Deduplicates overlapping findings across AST, deserialization, secrets, and specialized detectors.
pub fn deduplicate_findings(vulns: Vec<Vulnerability>) -> Vec<Vulnerability> {
    let mut best_by_key: HashMap<(usize, String), Vulnerability> = HashMap::new();

    for v in vulns {
        let norm_cat = v
            .cwe_id
            .clone()
            .unwrap_or_else(|| v.vuln_type.to_ascii_lowercase());
        let fp = v.file_path.clone().unwrap_or_default();
        let key = (
            v.line_number,
            format!(
                "{}|{}|{}",
                fp,
                norm_cat,
                v.rule_id.as_deref().unwrap_or(&v.vuln_type)
            ),
        );

        match best_by_key.get(&key) {
            Some(existing) => {
                let new_sev = SeverityLevel::from_str_lossy(&v.severity);
                let old_sev = SeverityLevel::from_str_lossy(&existing.severity);
                let new_conf = v.confidence_score.unwrap_or(0.0);
                let old_conf = existing.confidence_score.unwrap_or(0.0);
                if new_sev > old_sev || (new_sev == old_sev && new_conf > old_conf) {
                    best_by_key.insert(key, v);
                }
            }
            None => {
                best_by_key.insert(key, v);
            }
        }
    }

    let mut result: Vec<Vulnerability> = best_by_key.into_values().collect();
    result.sort_by(|a, b| {
        let sa = SeverityLevel::from_str_lossy(&a.severity);
        let sb = SeverityLevel::from_str_lossy(&b.severity);
        sb.cmp(&sa)
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.vuln_type.cmp(&b.vuln_type))
    });
    result
}

pub struct RiskAssessment {
    pub overall_risk_level: &'static str,
    pub summary: RiskSummary,
    pub overall_confidence: f64,
    pub suppressed_count: usize,
    pub explanation: String,
}

/// Computes transparent severity distribution and overall risk separately from detection confidence.
pub fn compute_risk_assessment(vulns: &[Vulnerability]) -> RiskAssessment {
    let mut summary = RiskSummary::default();
    let mut suppressed_count = 0usize;
    let mut conf_sum = 0.0f64;
    let mut active_count = 0usize;

    for v in vulns {
        if v.disposition == Some(FindingDisposition::Suppressed) {
            suppressed_count += 1;
            continue;
        }
        active_count += 1;
        conf_sum += v.confidence_score.unwrap_or(0.85);

        match SeverityLevel::from_str_lossy(&v.severity) {
            SeverityLevel::Critical => summary.critical += 1,
            SeverityLevel::High => summary.high += 1,
            SeverityLevel::Medium => summary.medium += 1,
            SeverityLevel::Low => summary.low += 1,
            SeverityLevel::Info => summary.informational += 1,
        }
    }

    // Keep backward-compatible overall risk tiers while documenting Critical counts explicitly.
    let overall_risk_level = if summary.critical > 0 || summary.high > 0 {
        "High"
    } else if summary.medium > 0 {
        "Medium"
    } else {
        "Low"
    };

    let overall_confidence = if active_count == 0 {
        0.95
    } else {
        (conf_sum / active_count as f64).clamp(0.0, 1.0)
    };

    let explanation = if active_count == 0 {
        if suppressed_count > 0 {
            format!(
                "No active vulnerabilities found ({} test/placeholder finding(s) suppressed).",
                suppressed_count
            )
        } else {
            "No exploitable security weaknesses identified across static, AST, secret, dependency, and config checks.".to_string()
        }
    } else {
        let mut parts = Vec::new();
        if summary.critical > 0 {
            parts.push(format!("{} Critical", summary.critical));
        }
        if summary.high > 0 {
            parts.push(format!("{} High", summary.high));
        }
        if summary.medium > 0 {
            parts.push(format!("{} Medium", summary.medium));
        }
        if summary.low > 0 {
            parts.push(format!("{} Low", summary.low));
        }
        if summary.informational > 0 {
            parts.push(format!("{} Info", summary.informational));
        }
        format!(
            "Overall {} Risk driven by {} active finding(s) ({}), average detection confidence {:.0}%.",
            overall_risk_level,
            active_count,
            parts.join(", "),
            (overall_confidence * 100.0).round()
        )
    };

    RiskAssessment {
        overall_risk_level,
        summary,
        overall_confidence,
        suppressed_count,
        explanation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Vulnerability;

    #[test]
    fn suppressed_findings_do_not_escalate_risk_level() {
        let vulns = vec![Vulnerability {
            vuln_type: "test_secret".to_string(),
            severity: "Critical".to_string(),
            line_number: 1,
            description: "Test fixture secret".to_string(),
            fix_suggestion: "Keep out of prod".to_string(),
            confidence_score: Some(0.5),
            rule_id: None,
            name: None,
            category: None,
            cwe_id: Some("CWE-798".to_string()),
            cwe_url: None,
            attack_mapping: None,
            disposition: Some(FindingDisposition::Suppressed),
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
        }];

        let assessed = compute_risk_assessment(&vulns);
        assert_eq!(assessed.overall_risk_level, "Low");
        assert_eq!(assessed.suppressed_count, 1);
        assert_eq!(assessed.summary.critical, 0);
    }
}
