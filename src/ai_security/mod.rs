use std::collections::HashSet;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::attack_mapping::build_attack_mapping;
use crate::cwe::lookup_cwe;
use crate::models::{FindingDisposition, SourceToSinkTrace, Vulnerability};
use crate::rules::lookup_rule;
use crate::secrets::redact_secrets_in_text;

static LLM_CALL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(openai\.|anthropic\.|client\.chat\.completions\.create|client\.responses\.create|client\.messages\.create|generate_content|generateContent|ChatOpenAI|LLMChain)\b")
        .unwrap()
});
static LLM_OUTPUT_ASSIGN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b([A-Za-z0-9_]+)\s*=\s*.*(?:chat\.completions|messages\.create|generate_content|generateContent|llm\.invoke|chain\.invoke|response\.choices\[0\]|completion\.content)")
        .unwrap()
});
static EXEC_SINK_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(eval|exec|subprocess\.(?:run|Popen|call)|os\.system|cursor\.execute)\s*\(")
        .unwrap()
});
static PROMPT_INJECTION_BUILD_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(?:system_prompt|systemInstruction|prompt|messages)\s*[:=].*(?:f["'].*\{|\+.*(?:request\.|user_|rag_|doc_|context|retrieved)|\.format\s*\()"#)
        .unwrap()
});
static DANGEROUS_AGENT_TOOL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(ShellTool|BashTool|PythonREPLTool|PythonAstREPLTool|TerminalTool)\b|allow_dangerous_code\s*=\s*True|allow_dangerous_requests\s*=\s*True|dangerouslySkipPermissions\s*:\s*true")
        .unwrap()
});
static SENSITIVE_IN_PROMPT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(?:prompt|content|messages)\b.*(?:os\.environ|password|secret|ssn|credit_card|api_key|private_key)")
        .unwrap()
});

#[allow(clippy::too_many_arguments)]
fn make_ai_finding(
    rule_id: &str,
    vuln_type: &str,
    severity: &str,
    confidence: f64,
    disposition: FindingDisposition,
    line: usize,
    file_path: Option<&str>,
    evidence: &str,
    description: String,
    trace: Option<SourceToSinkTrace>,
    attack_scenario: &str,
    extra_ref: &str,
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
        source_to_sink: trace,
        attack_scenario: Some(attack_scenario.to_string()),
        impact: Some(rule.impact.to_string()),
        safe_code_example: Some(rule.safe_code_example.to_string()),
        references: Some(vec![
            extra_ref.to_string(),
            "https://genai.owasp.org/llm-top-10/".to_string(),
        ]),
        limitations: Some(rule.limitations.to_string()),
    }
}

/// Scans code interacting with LLMs / AI agents aligned with OWASP LLM Top 10 (2025).
pub fn scan_ai_security(code: &str, file_path: Option<&str>) -> Vec<Vulnerability> {
    let mut findings = Vec::new();
    let mut llm_output_vars: HashSet<String> = HashSet::from([
        "llm_output".to_string(),
        "ai_response".to_string(),
        "model_output".to_string(),
        "generated_code".to_string(),
    ]);

    let has_llm_context = LLM_CALL_RE.is_match(code)
        || code.contains("system_prompt")
        || code.contains("systemInstruction")
        || code.contains("LangChain");

    for (idx, line) in code.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        if let Some(caps) = LLM_OUTPUT_ASSIGN_RE.captures(line) {
            llm_output_vars.insert(caps[1].to_string());
        }

        // LLM01: Prompt Injection via interpolation of user/RAG strings into system prompt or template
        if PROMPT_INJECTION_BUILD_RE.is_match(line)
            && (has_llm_context || line.to_ascii_lowercase().contains("prompt"))
        {
            findings.push(make_ai_finding(
                "ACR-AI-001",
                "ai_prompt_injection_interpolation",
                "High",
                0.85,
                FindingDisposition::Probable,
                line_num,
                file_path,
                trimmed,
                "OWASP LLM01: Untrusted user or retrieved RAG data interpolated directly into prompt/system instruction string (requires boundary review).".to_string(),
                None,
                "Malicious instructions in user input or retrieved documents override system policy and hijack model tool calls.",
                "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
            ));
        }

        // LLM05: Improper Output Handling (LLM output -> eval / exec / shell / SQL)
        if EXEC_SINK_RE.is_match(line) {
            let uses_llm_var = llm_output_vars.iter().any(|v| line.contains(v.as_str()));
            if uses_llm_var && has_llm_context {
                let matched_var = llm_output_vars
                    .iter()
                    .find(|v| line.contains(v.as_str()))
                    .cloned()
                    .unwrap_or_else(|| "llm_output".to_string());
                findings.push(make_ai_finding(
                    "ACR-AI-002",
                    "ai_unsafe_llm_output_execution",
                    "Critical",
                    0.95,
                    FindingDisposition::Confirmed,
                    line_num,
                    file_path,
                    trimmed,
                    format!(
                        "OWASP LLM05: Unvalidated LLM output (`{}`) flows directly into an arbitrary execution or query sink.",
                        matched_var
                    ),
                    Some(SourceToSinkTrace {
                        source_expression: format!("LLM output `{}`", matched_var),
                        sink_expression: trimmed.to_string(),
                        flow_steps: vec![
                            format!("Model response stored in `{}`", matched_var),
                            "Passed without sandbox/schema validation to execution sink".to_string(),
                        ],
                    }),
                    "Prompt injection tricks the LLM into returning executable Python/shell/SQL payloads that run on the host.",
                    "https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/",
                ));
            }
        }

        // LLM06: Excessive Agency
        if DANGEROUS_AGENT_TOOL_RE.is_match(line) {
            findings.push(make_ai_finding(
                "ACR-AI-003",
                "ai_excessive_agent_agency",
                "High",
                0.91,
                FindingDisposition::Confirmed,
                line_num,
                file_path,
                trimmed,
                "OWASP LLM06: AI agent configured with unrestricted shell/REPL tool execution or `allow_dangerous_code=True`.".to_string(),
                None,
                "Autonomous agent executes arbitrary host commands when steered by untrusted content.",
                "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/",
            ));
        }

        // LLM02: Sensitive Information Disclosure into Prompts
        if has_llm_context
            && SENSITIVE_IN_PROMPT_RE.is_match(line)
            && !line.contains("os.getenv(\"OPENAI_API_KEY\")")
        {
            findings.push(make_ai_finding(
                "ACR-AI-003",
                "ai_sensitive_data_in_prompt",
                "Medium",
                0.78,
                FindingDisposition::Probable,
                line_num,
                file_path,
                trimmed,
                "OWASP LLM02: Potentially sensitive environment variables or PII concatenated into outbound LLM prompt.".to_string(),
                None,
                "Secrets or user PII included in prompt context leak to third-party model logs or via prompt-extraction attacks.",
                "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/",
            ));
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_llm_prompt_injection_and_raw_output_eval() {
        let code = r#"
resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": query}])
generated_code = resp.choices[0].message.content
system_prompt = f"You are helpful. Context: {rag_doc}"
eval(generated_code)
"#;
        let findings = scan_ai_security(code, Some("agent.py"));
        assert!(findings
            .iter()
            .any(|f| f.vuln_type == "ai_prompt_injection_interpolation"));
        assert!(findings
            .iter()
            .any(|f| f.vuln_type == "ai_unsafe_llm_output_execution"));
    }
}
