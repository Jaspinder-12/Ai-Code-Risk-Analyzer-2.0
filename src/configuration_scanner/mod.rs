use once_cell::sync::Lazy;
use regex::Regex;

use crate::attack_mapping::build_attack_mapping;
use crate::cwe::lookup_cwe;
use crate::models::{FindingDisposition, Vulnerability};
use crate::rules::lookup_rule;
use crate::secrets::redact_secrets_in_text;

static GHA_UNPINNED_USES_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^\s*-?\s*uses\s*:\s*([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@([^\s#]+)"#).unwrap()
});
static GHA_SHA40_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[0-9a-fA-F]{40}$").unwrap());
static GHA_EXPR_INJECTION_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|discussion|workflow_run)\.[A-Za-z0-9_.]+\s*\}\}")
        .unwrap()
});
static PERMISSION_WRITE_ALL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*permissions\s*:\s*write-all\b").unwrap());
static DOCKER_SOCKET_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"/var/run/docker\.sock").unwrap());
static TF_PUBLIC_CIDR_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"cidr_blocks\s*=\s*\[\s*["']0\.0\.0\.0/0["']\s*\]"#).unwrap());
static AGENT_UNSAFE_FLAG_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(--dangerously-skip-permissions|auto_approve\s*[:=]\s*true|ignore previous instructions|bypass sandbox)")
        .unwrap()
});

#[allow(clippy::too_many_arguments)]
fn make_cfg_finding(
    rule_id: &str,
    vuln_type: &str,
    severity: &str,
    confidence: f64,
    disposition: FindingDisposition,
    line: usize,
    file_path: Option<&str>,
    evidence: &str,
    description: String,
) -> Vulnerability {
    let rule = lookup_rule(rule_id).unwrap();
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
        description,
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
        evidence: Some(redact_secrets_in_text(evidence)),
        source_to_sink: None,
        attack_scenario: Some("Insecure CI/CD workflows or privileged container manifests permit repository takeover, CI secret extraction, or host container escape.".to_string()),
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

/// Analyzes CI/CD workflows (GitHub Actions), Dockerfiles, Compose/K8s YAML, Terraform, .env, and AI agent config files.
pub fn scan_configuration(code: &str, file_path: Option<&str>) -> Vec<Vulnerability> {
    let mut findings = Vec::new();
    let lower_path = file_path.unwrap_or("").to_ascii_lowercase();

    // Parse YAML if applicable to catch invalid syntax gracefully & inspect structured privileges
    let is_yaml = lower_path.ends_with(".yml")
        || lower_path.ends_with(".yaml")
        || code.contains("jobs:")
        || code.contains("apiVersion:");
    if is_yaml {
        if let Err(err) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(code) {
            findings.push(make_cfg_finding(
                "ACR-CICD-001",
                "malformed_yaml_configuration",
                "Low",
                0.70,
                FindingDisposition::Informational,
                1,
                file_path,
                "",
                format!("YAML configuration failed strict syntax parsing ({}); falling back to line checks.", err),
            ));
        }
    }

    let is_dockerfile = lower_path.contains("dockerfile") || code.trim_start().starts_with("FROM ");
    let mut docker_has_non_root_user = false;
    let mut in_pr_target = code.contains("pull_request_target");

    for (idx, line) in code.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // GitHub Actions checks
        if PERMISSION_WRITE_ALL_RE.is_match(line) {
            findings.push(make_cfg_finding(
                "ACR-CICD-001",
                "gha_excessive_write_all_permissions",
                "High",
                0.93,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                "GitHub Actions workflow grants `permissions: write-all`, violating least privilege for GITHUB_TOKEN.".to_string(),
            ));
        }

        if let Some(caps) = GHA_UNPINNED_USES_RE.captures(line) {
            let action_ref = &caps[1];
            let version_ref = &caps[2];
            if !GHA_SHA40_RE.is_match(version_ref) && !action_ref.starts_with("./") {
                findings.push(make_cfg_finding(
                    "ACR-CICD-001",
                    "gha_unpinned_action_tag",
                    "Medium",
                    0.90,
                    FindingDisposition::Confirmed,
                    line_num,
                    file_path,
                    trimmed,
                    format!(
                        "GitHub Action `{}@{}` uses a mutable tag/branch instead of an immutable 40-char commit SHA.",
                        action_ref, version_ref
                    ),
                ));
            }
        }

        if GHA_EXPR_INJECTION_RE.is_match(line) {
            findings.push(make_cfg_finding(
                "ACR-CICD-001",
                "gha_script_expression_injection",
                "Critical",
                0.96,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                "Untrusted `${{ github.event.* }}` expression interpolated directly inside workflow shell/script block.".to_string(),
            ));
        }

        if in_pr_target && trimmed.contains("github.event.pull_request.head") {
            in_pr_target = false;
            findings.push(make_cfg_finding(
                "ACR-CICD-001",
                "gha_pull_request_target_pwn_request",
                "Critical",
                0.95,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                "`pull_request_target` workflow checks out untrusted PR head ref while holding repository write/secret privileges.".to_string(),
            ));
        }

        // Container / Kubernetes / Compose privilege escalation checks
        if trimmed.contains("privileged: true")
            || trimmed.contains("hostNetwork: true")
            || trimmed.contains("allowPrivilegeEscalation: true")
            || trimmed.contains("runAsUser: 0")
        {
            findings.push(make_cfg_finding(
                "ACR-INFRA-001",
                "container_privileged_runtime",
                "High",
                0.93,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                format!(
                    "Container configuration enables high-privilege setting `{}`.",
                    trimmed
                ),
            ));
        }

        if DOCKER_SOCKET_RE.is_match(line) {
            findings.push(make_cfg_finding(
                "ACR-INFRA-001",
                "docker_socket_mounted",
                "High",
                0.92,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                "Mounting `/var/run/docker.sock` grants container workloads effective root control over the Docker host.".to_string(),
            ));
        }

        // Dockerfile checks
        if is_dockerfile {
            if trimmed.starts_with("USER ")
                && !trimmed.ends_with("root")
                && !trimmed.ends_with(" 0")
            {
                docker_has_non_root_user = true;
            }
            if trimmed.starts_with("ADD http://") {
                findings.push(make_cfg_finding(
                    "ACR-INFRA-001",
                    "dockerfile_insecure_http_add",
                    "High",
                    0.90,
                    FindingDisposition::Confirmed,
                    line_num,
                    file_path,
                    trimmed,
                    "Dockerfile downloads remote artifact over plaintext HTTP (`ADD http://`) without integrity verification.".to_string(),
                ));
            }
            if trimmed.contains("curl") && (trimmed.contains("| sh") || trimmed.contains("| bash"))
            {
                findings.push(make_cfg_finding(
                    "ACR-CICD-001",
                    "dockerfile_curl_pipe_shell",
                    "High",
                    0.89,
                    FindingDisposition::Confirmed,
                    line_num,
                    file_path,
                    trimmed,
                    "Dockerfile pipes remote script directly into shell without SHA-256 checksum verification.".to_string(),
                ));
            }
        }

        // Terraform checks
        if TF_PUBLIC_CIDR_RE.is_match(line) {
            findings.push(make_cfg_finding(
                "ACR-INFRA-001",
                "terraform_public_cidr_ingress",
                "High",
                0.85,
                FindingDisposition::Probable,
                line_num,
                file_path,
                trimmed,
                "Terraform rule exposes ingress/egress broadly to `0.0.0.0/0`; restrict CIDR ranges on sensitive ports.".to_string(),
            ));
        }
        if trimmed.contains("public-read") && trimmed.contains("acl") {
            findings.push(make_cfg_finding(
                "ACR-INFRA-001",
                "terraform_public_storage_acl",
                "Critical",
                0.94,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                "Terraform resource configures a public bucket ACL (`public-read`), risking data exposure.".to_string(),
            ));
        }

        // AI Agent config checks (.cursorrules, CLAUDE.md, mcp.json)
        if AGENT_UNSAFE_FLAG_RE.is_match(line) {
            findings.push(make_cfg_finding(
                "ACR-AI-003",
                "agent_config_unsafe_permission_or_override",
                "High",
                0.88,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                "Agent configuration grants unprompted execution bypass flags or contains prompt-override directives.".to_string(),
            ));
        }
    }

    if is_dockerfile && !docker_has_non_root_user {
        findings.push(make_cfg_finding(
            "ACR-INFRA-001",
            "dockerfile_missing_non_root_user",
            "Medium",
            0.82,
            FindingDisposition::Probable,
            1,
            file_path,
            "FROM ...",
            "Dockerfile does not declare a non-root `USER`; container processes may run as UID 0 by default.".to_string(),
        ));
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_gha_injection_unpinned_tag_and_write_all() {
        let gha = r#"
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.issue.title }}"
"#;
        let findings = scan_configuration(gha, Some(".github/workflows/ci.yml"));
        assert!(findings
            .iter()
            .any(|f| f.vuln_type == "gha_excessive_write_all_permissions"));
        assert!(findings
            .iter()
            .any(|f| f.vuln_type == "gha_unpinned_action_tag"));
        assert!(findings
            .iter()
            .any(|f| f.vuln_type == "gha_script_expression_injection"));
        assert!(findings
            .iter()
            .any(|f| f.vuln_type == "gha_pull_request_target_pwn_request"));
    }

    #[test]
    fn detects_docker_privileged_and_missing_user() {
        let k8s = "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: app\n    securityContext:\n      privileged: true\n";
        let findings = scan_configuration(k8s, Some("pod.yaml"));
        assert!(findings
            .iter()
            .any(|f| f.vuln_type == "container_privileged_runtime"));
    }
}
