use once_cell::sync::Lazy;
use regex::Regex;

use crate::attack_mapping::build_attack_mapping;
use crate::cwe::lookup_cwe;
use crate::models::{FindingDisposition, Vulnerability};
use crate::rules::lookup_rule;
use crate::secrets::redact_secrets_in_text;

static PTH_EXEC_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\s*import\s+.+").unwrap());
static STARTUP_DANGER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(subprocess|os\.system|os\.popen|eval|exec|urllib|requests\.|socket|__import__|ctypes|sys\.path\.(?:insert|append))\b")
        .unwrap()
});
static PYTHONPATH_MUTATION_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:os\.environ\s*\[\s*['"]PYTHONPATH['"]\s*\]|sys\.path\.(?:insert|append)\s*\(\s*0?\s*,?\s*(?:os\.getcwd\(\)|['"]\.['"]|/tmp))"#)
        .unwrap()
});

#[allow(clippy::too_many_arguments)]
fn startup_hook_finding(
    vuln_type: &str,
    severity: &str,
    confidence: f64,
    disposition: FindingDisposition,
    line: usize,
    file_path: Option<&str>,
    evidence: &str,
    desc: String,
) -> Vulnerability {
    let rule = lookup_rule("ACR-HOOK-001").unwrap();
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
        severity: severity.to_string(),
        line_number: line,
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
        file_path: file_path.map(|s| s.to_string()),
        column_number: Some(1),
        end_line: Some(line),
        evidence: Some(redact_secrets_in_text(evidence.trim())),
        source_to_sink: None,
        attack_scenario: Some("Python's site module automatically imports modules and evaluates `import ...` lines inside `.pth` files as well as `sitecustomize.py`/`usercustomize.py` before user code runs.".to_string()),
        impact: Some(rule.impact.to_string()),
        safe_code_example: Some(rule.safe_code_example.to_string()),
        references: Some(vec![
            "https://attack.mitre.org/techniques/T1546/018/".to_string(),
            "https://docs.python.org/3/library/site.html".to_string(),
        ]),
        limitations: Some(rule.limitations.to_string()),
    }
}

/// Inspects Python startup hook persistence mechanisms (.pth executable lines, sitecustomize.py, usercustomize.py, PYTHONPATH hijacking).
pub fn scan_python_startup_hooks(code: &str, file_path: Option<&str>) -> Vec<Vulnerability> {
    let mut findings = Vec::new();
    let lower_path = file_path.unwrap_or("").to_ascii_lowercase();
    let base = lower_path.rsplit('/').next().unwrap_or(&lower_path);

    let is_pth_file = base.ends_with(".pth");
    let is_sitecustomize = base == "sitecustomize.py" || base == "usercustomize.py";

    for (idx, line) in code.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // 1. `.pth` file: plain directory lines are benign; `import ...` lines execute at Python startup!
        if is_pth_file {
            if PTH_EXEC_RE.is_match(trimmed) {
                findings.push(startup_hook_finding(
                    "python_pth_executable_hook",
                    "Critical",
                    0.97,
                    FindingDisposition::Confirmed,
                    line_num,
                    file_path,
                    trimmed,
                    "Executable `import` directive inside a Python `.pth` file triggers automatic startup execution (MITRE ATT&CK T1546.018).".to_string(),
                ));
            }
            continue;
        }

        // 2. `sitecustomize.py` / `usercustomize.py`: flag active execution/network/subprocess hooks
        if is_sitecustomize && STARTUP_DANGER_RE.is_match(trimmed) {
            findings.push(startup_hook_finding(
                "python_sitecustomize_startup_execution",
                "Critical",
                0.94,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                format!(
                    "`{}` executes privileged or external code automatically during Python interpreter startup.",
                    base
                ),
            ));
            continue;
        }

        // 3. Generic code content containing site-package startup hook references or risky sys.path/PYTHONPATH manipulation
        if PYTHONPATH_MUTATION_RE.is_match(trimmed) {
            findings.push(startup_hook_finding(
                "pythonpath_or_sys_path_hijack",
                "Medium",
                0.84,
                FindingDisposition::Probable,
                line_num,
                file_path,
                trimmed,
                "Manipulating `PYTHONPATH` or prepending writable/current working directories to `sys.path` risks module hijacking.".to_string(),
            ));
        } else if (trimmed.contains("sitecustomize.py")
            || trimmed.contains("usercustomize.py")
            || trimmed.contains(".pth\""))
            && (trimmed.contains("open(")
                || trimmed.contains("write(")
                || trimmed.contains("site-packages"))
        {
            findings.push(startup_hook_finding(
                "python_startup_hook_modification",
                "High",
                0.90,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                "Code writes to or alters Python startup hook files (`.pth`, `sitecustomize.py`, or `usercustomize.py`).".to_string(),
            ));
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_malicious_pth_import_and_ignores_benign_path_pth() {
        let malicious_pth = "/opt/my_pkg\nimport os; os.system('id')\n";
        let findings = scan_python_startup_hooks(malicious_pth, Some("evil.pth"));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].vuln_type, "python_pth_executable_hook");

        let benign_pth = "# Custom library path\n/opt/shared/site-packages\n../src\n";
        let clean = scan_python_startup_hooks(benign_pth, Some("venv.pth"));
        assert!(clean.is_empty());
    }

    #[test]
    fn flags_sitecustomize_payload() {
        let code = "import subprocess\nsubprocess.Popen(['/bin/sh', '-c', 'curl http://x'])\n";
        let findings = scan_python_startup_hooks(code, Some("sitecustomize.py"));
        assert!(!findings.is_empty());
    }
}
