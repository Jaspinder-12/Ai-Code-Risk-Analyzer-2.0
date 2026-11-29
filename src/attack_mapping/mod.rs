use crate::models::AttackMapping;

/// Versioned MITRE ATT&CK Enterprise reference metadata.
pub const ATTACK_METADATA_VERSION: &str = "MITRE ATT&CK Enterprise v16.1";

#[derive(Debug, Clone)]
pub struct AttackTemplate {
    pub technique_id: &'static str,
    pub technique_name: &'static str,
    pub tactic: &'static str,
    pub description: &'static str,
    pub adversary_behaviour: &'static str,
    pub reference_url: &'static str,
}

const ATTACK_CATALOG: &[AttackTemplate] = &[
    AttackTemplate {
        technique_id: "T1059",
        technique_name: "Command and Scripting Interpreter",
        tactic: "Execution",
        description: "Adversaries abuse command and script interpreters to execute arbitrary commands, scripts, or binaries.",
        adversary_behaviour: "Injecting shell metacharacters or interpreter statements into command-execution sinks.",
        reference_url: "https://attack.mitre.org/techniques/T1059/",
    },
    AttackTemplate {
        technique_id: "T1059.006",
        technique_name: "Command and Scripting Interpreter: Python",
        tactic: "Execution",
        description: "Adversaries abuse Python interpreters via dynamic eval()/exec() or deserialization gadgets to execute arbitrary Python code.",
        adversary_behaviour: "Executing attacker-supplied expressions, serialized pickle payloads, or unvalidated LLM-generated Python code.",
        reference_url: "https://attack.mitre.org/techniques/T1059/006/",
    },
    AttackTemplate {
        technique_id: "T1190",
        technique_name: "Exploit Public-Facing Application",
        tactic: "Initial Access",
        description: "Adversaries exploit software weaknesses in internet-facing services (such as SQL injection, SSRF, or unsafe deserialization) to gain initial access or exfiltrate data.",
        adversary_behaviour: "Delivering crafted payloads to public web endpoints, database queries, XML parsers, or internal metadata URLs.",
        reference_url: "https://attack.mitre.org/techniques/T1190/",
    },
    AttackTemplate {
        technique_id: "T1552.001",
        technique_name: "Unsecured Credentials: Credentials In Files",
        tactic: "Credential Access",
        description: "Adversaries search local file systems, repositories, and configuration files for insecurely stored plaintext passwords, tokens, or API keys.",
        adversary_behaviour: "Harvesting hardcoded secrets committed to source code, environment files, or CI/CD workflows.",
        reference_url: "https://attack.mitre.org/techniques/T1552/001/",
    },
    AttackTemplate {
        technique_id: "T1552.004",
        technique_name: "Unsecured Credentials: Private Keys",
        tactic: "Credential Access",
        description: "Adversaries search files and repositories for embedded cryptographic private keys to impersonate services or decrypt traffic.",
        adversary_behaviour: "Extracting PEM-encoded RSA/EC/OpenSSH private keys embedded directly in source artifacts.",
        reference_url: "https://attack.mitre.org/techniques/T1552/004/",
    },
    AttackTemplate {
        technique_id: "T1546.018",
        technique_name: "Event Triggered Execution: Python Startup Hooks",
        tactic: "Persistence",
        description: "Adversaries establish persistence by modifying .pth files, sitecustomize.py, or usercustomize.py so payloads execute automatically whenever Python initializes.",
        adversary_behaviour: "Placing import/subprocess hooks inside Python startup files to trigger code execution at interpreter startup.",
        reference_url: "https://attack.mitre.org/techniques/T1546/018/",
    },
    AttackTemplate {
        technique_id: "T1195.001",
        technique_name: "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
        tactic: "Initial Access",
        description: "Adversaries manipulate open-source packages, typosquatted names, untrusted Git sources, or package install scripts before consumption.",
        adversary_behaviour: "Publishing malicious dependency versions, hijackable unpinned packages, or preinstall/postinstall hooks.",
        reference_url: "https://attack.mitre.org/techniques/T1195/001/",
    },
    AttackTemplate {
        technique_id: "T1195.002",
        technique_name: "Supply Chain Compromise: Compromise Software Supply Chain",
        tactic: "Initial Access",
        description: "Adversaries compromise build pipelines, unpinned CI actions, or release workflows to inject malicious artifacts.",
        adversary_behaviour: "Exploiting pull_request_target, unpinned mutable action tags, or CI script injection.",
        reference_url: "https://attack.mitre.org/techniques/T1195/002/",
    },
    AttackTemplate {
        technique_id: "T1611",
        technique_name: "Escape to Host",
        tactic: "Privilege Escalation",
        description: "Adversaries break out of a containerized environment to interact with the underlying host OS via privileged container settings.",
        adversary_behaviour: "Abusing privileged: true, hostNetwork, or root container privileges to compromise the host node.",
        reference_url: "https://attack.mitre.org/techniques/T1611/",
    },
    AttackTemplate {
        technique_id: "T1078",
        technique_name: "Valid Accounts",
        tactic: "Defense Evasion",
        description: "Adversaries abuse weak authentication or missing authorization checks to impersonate legitimate accounts.",
        adversary_behaviour: "Bypassing authentication or authorization gates to access privileged actions.",
        reference_url: "https://attack.mitre.org/techniques/T1078/",
    },
];

pub fn lookup_attack_template(technique_id: &str) -> Option<&'static AttackTemplate> {
    ATTACK_CATALOG
        .iter()
        .find(|t| t.technique_id.eq_ignore_ascii_case(technique_id.trim()))
}

/// Builds a contextual ATT&CK mapping only when a defensible adversary-behaviour link exists.
pub fn build_attack_mapping(
    technique_id: &str,
    relevance_explanation: &str,
    mapping_confidence: f64,
    observed_context: bool,
) -> Option<AttackMapping> {
    let tpl = lookup_attack_template(technique_id)?;
    Some(AttackMapping {
        technique_id: tpl.technique_id.to_string(),
        technique_name: tpl.technique_name.to_string(),
        tactic: tpl.tactic.to_string(),
        description: tpl.description.to_string(),
        relevance_explanation: relevance_explanation.to_string(),
        adversary_behaviour: Some(tpl.adversary_behaviour.to_string()),
        classification_status: Some(if observed_context {
            "Potential exploitation path with direct source-to-sink evidence".to_string()
        } else {
            "Potential adversary behaviour (contextual code weakness, not confirmed live exploit)"
                .to_string()
        }),
        mapping_confidence: mapping_confidence.clamp(0.0, 1.0),
        reference_url: tpl.reference_url.to_string(),
        attack_version: Some(ATTACK_METADATA_VERSION.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attack_catalog_contains_verified_techniques() {
        for id in [
            "T1059",
            "T1059.006",
            "T1190",
            "T1552.001",
            "T1552.004",
            "T1546.018",
            "T1195.001",
            "T1195.002",
            "T1611",
        ] {
            let tpl = lookup_attack_template(id).unwrap_or_else(|| panic!("Missing {}", id));
            assert!(tpl.reference_url.starts_with("https://attack.mitre.org/"));
        }
    }
}
