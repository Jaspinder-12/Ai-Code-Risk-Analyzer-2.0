use once_cell::sync::Lazy;
use regex::Regex;

use crate::attack_mapping::build_attack_mapping;
use crate::cwe::lookup_cwe;
use crate::models::{FindingDisposition, SourceToSinkTrace, Vulnerability};
use crate::rules::lookup_rule;
use crate::secrets::redact_secrets_in_text;

static PY_PICKLE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(pickle|_pickle|cPickle|dill|shelve|marshal|jsonpickle)\.(loads?|decode|open)\s*\(([^)]*)\)")
        .unwrap()
});
static PY_YAML_LOAD_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\byaml\.(unsafe_load|load_all|load)\s*\(([^)]*)\)").unwrap());
static JAVA_DESER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:ObjectInputStream|XMLDecoder)\b|\.read(?:Object|Unshared)\s*\(").unwrap()
});
static PHP_UNSERIALIZE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bunserialize\s*\(([^)]*)\)").unwrap());
static JS_DESER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:\bnode-serialize\b|serialize-javascript|\.unserialize\s*\(|yaml\.load\s*\()")
        .unwrap()
});
static JS_PROTO_MERGE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:__proto__|constructor\.prototype|Object\.assign\s*\([^)]*req\.(?:body|query|params)|lodash\.merge|_\.merge\s*\()").unwrap()
});
static RUBY_DESER_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:Marshal|YAML)\.(?:load|restore)\s*\(").unwrap());
static CSHARP_DESER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|ObjectStateFormatter|LosFormatter)\b")
        .unwrap()
});

static UNTRUSTED_SOURCE_HINT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(request\.|req\.|\$_GET|\$_POST|\$_COOKIE|sys\.argv|input|payload|body|stream|socket|raw_data|untrusted|user)")
        .unwrap()
});
static SAFE_BYTE_LITERAL_HINT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s*b?['"][^'"]{1,80}['"]\s*$"#).unwrap());

#[allow(clippy::too_many_arguments)]
fn make_deser_finding(
    rule_id: &str,
    vuln_type: &str,
    severity: &str,
    confidence: f64,
    disposition: FindingDisposition,
    line_num: usize,
    raw_line: &str,
    file_path: Option<&str>,
    desc: String,
    source_hint: Option<&str>,
    sink_name: &str,
) -> Vulnerability {
    let rule = lookup_rule(rule_id).unwrap();
    let cwe_url = lookup_cwe(rule.cwe_id).map(|c| c.url.to_string());
    let attack_mapping = rule.attack_technique_id.and_then(|tid| {
        build_attack_mapping(
            tid,
            rule.attack_relevance,
            confidence,
            disposition == FindingDisposition::Confirmed,
        )
    });
    let trace = source_hint.map(|src| SourceToSinkTrace {
        source_expression: src.to_string(),
        sink_expression: sink_name.to_string(),
        flow_steps: vec![
            format!("Untrusted source '{}'", src),
            format!("Passed into unsafe deserializer sink '{}'", sink_name),
        ],
    });

    Vulnerability {
        vuln_type: vuln_type.to_string(),
        severity: severity.to_string(),
        line_number: line_num,
        description: desc,
        fix_suggestion: rule.remediation.to_string(),
        confidence_score: Some(confidence),
        rule_id: Some(rule.rule_id.to_string()),
        name: Some(rule.name.to_string()),
        category: Some(rule.category.to_string()),
        cwe_id: Some(rule.cwe_id.to_string()),
        cwe_url,
        attack_mapping: attack_mapping.map(|m| vec![m]),
        disposition: Some(disposition),
        file_path: file_path.map(|s| s.to_string()),
        column_number: Some(1),
        end_line: Some(line_num),
        evidence: Some(redact_secrets_in_text(raw_line.trim())),
        source_to_sink: trace,
        attack_scenario: Some("An attacker crafts a malicious serialized object graph containing gadget classes (e.g., __reduce__ in Python, CommonsCollections in Java, or PHP __wakeup__ magic methods) to achieve remote code execution.".to_string()),
        impact: Some(rule.impact.to_string()),
        safe_code_example: Some(rule.safe_code_example.to_string()),
        references: Some(vec![
            "https://cwe.mitre.org/data/definitions/502.html".to_string(),
            "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html".to_string(),
        ]),
        limitations: Some(rule.limitations.to_string()),
    }
}

/// Cross-language unsafe deserialization & prototype pollution analyzer.
pub fn scan_unsafe_deserialization(
    code: &str,
    lang_slug: &str,
    file_path: Option<&str>,
) -> Vec<Vulnerability> {
    let mut out = Vec::new();

    for (idx, line) in code.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        let untrusted = UNTRUSTED_SOURCE_HINT.is_match(line);

        match lang_slug {
            "python" => {
                if let Some(caps) = PY_PICKLE_RE.captures(line) {
                    let module = &caps[1];
                    let func = &caps[2];
                    let args = &caps[3];
                    let is_const = SAFE_BYTE_LITERAL_HINT.is_match(args);
                    let (sev, conf, disp) = if untrusted {
                        ("Critical", 0.96, FindingDisposition::Confirmed)
                    } else if is_const {
                        ("Medium", 0.72, FindingDisposition::Probable)
                    } else {
                        ("High", 0.91, FindingDisposition::Confirmed)
                    };
                    out.push(make_deser_finding(
                        "ACR-DESER-001",
                        &format!("unsafe_{}_deserialization", module.to_ascii_lowercase()),
                        sev,
                        conf,
                        disp,
                        line_num,
                        line,
                        file_path,
                        format!(
                            "Python '{}.{}()' deserializes executable object streams; untrusted input yields direct RCE.",
                            module, func
                        ),
                        if untrusted { Some("request/untrusted payload") } else { None },
                        &format!("{}.{}()", module, func),
                    ));
                }

                if let Some(caps) = PY_YAML_LOAD_RE.captures(line) {
                    let method = &caps[1];
                    let is_safe = line.contains("SafeLoader") || line.contains("CSafeLoader");
                    if !is_safe {
                        let (sev, conf, disp) = if method == "unsafe_load" || untrusted {
                            ("High", 0.94, FindingDisposition::Confirmed)
                        } else {
                            ("High", 0.88, FindingDisposition::Probable)
                        };
                        out.push(make_deser_finding(
                            "ACR-DESER-001",
                            "unsafe_yaml_deserialization",
                            sev,
                            conf,
                            disp,
                            line_num,
                            line,
                            file_path,
                            format!(
                                "yaml.{}() without SafeLoader allows arbitrary Python object instantiation (!!python/object).",
                                method
                            ),
                            if untrusted { Some("untrusted YAML stream") } else { None },
                            &format!("yaml.{}()", method),
                        ));
                    }
                }
            }
            "java" => {
                if JAVA_DESER_RE.is_match(line) && !line.contains("ObjectInputFilter") {
                    out.push(make_deser_finding(
                        "ACR-DESER-001",
                        "java_insecure_deserialization",
                        if untrusted { "Critical" } else { "High" },
                        if untrusted { 0.95 } else { 0.90 },
                        if untrusted {
                            FindingDisposition::Confirmed
                        } else {
                            FindingDisposition::Probable
                        },
                        line_num,
                        line,
                        file_path,
                        "Java ObjectInputStream/XMLDecoder deserialization without ObjectInputFilter allows gadget-chain RCE.".to_string(),
                        if untrusted { Some("InputStream / payload") } else { None },
                        "ObjectInputStream.readObject()",
                    ));
                }
            }
            "php" => {
                if let Some(caps) = PHP_UNSERIALIZE_RE.captures(line) {
                    let args = &caps[1];
                    let allows_classes_false =
                        args.contains("allowed_classes") && args.contains("false");
                    if !allows_classes_false {
                        out.push(make_deser_finding(
                            "ACR-DESER-001",
                            "php_unsafe_unserialize",
                            if untrusted { "Critical" } else { "High" },
                            if untrusted { 0.96 } else { 0.89 },
                            FindingDisposition::Confirmed,
                            line_num,
                            line,
                            file_path,
                            "PHP unserialize() without allowed_classes => false allows POP-chain object injection.".to_string(),
                            if untrusted { Some("$_GET / $_POST / $_COOKIE") } else { None },
                            "unserialize()",
                        ));
                    }
                }
            }
            "javascript" | "typescript" => {
                if JS_DESER_RE.is_match(line) {
                    out.push(make_deser_finding(
                        "ACR-DESER-001",
                        "js_unsafe_deserialization",
                        "High",
                        0.90,
                        FindingDisposition::Confirmed,
                        line_num,
                        line,
                        file_path,
                        "Unsafe JS/Node deserialization (node-serialize / unsafe YAML load) risks RCE via IIFE payloads.".to_string(),
                        if untrusted { Some("req.body / payload") } else { None },
                        "unserialize() / yaml.load()",
                    ));
                }
                if JS_PROTO_MERGE_RE.is_match(line) {
                    out.push(make_deser_finding(
                        "ACR-PROTO-001",
                        "js_prototype_pollution",
                        if untrusted { "High" } else { "Medium" },
                        if untrusted { 0.88 } else { 0.78 },
                        FindingDisposition::Probable,
                        line_num,
                        line,
                        file_path,
                        "Unfiltered object merge or prototype manipulation risks Prototype Pollution (CWE-1321).".to_string(),
                        if untrusted { Some("req.body / req.query") } else { None },
                        "Object merge / __proto__",
                    ));
                }
            }
            "ruby" => {
                if RUBY_DESER_RE.is_match(line) && !line.contains("safe_load") {
                    out.push(make_deser_finding(
                        "ACR-DESER-001",
                        "ruby_unsafe_deserialization",
                        if untrusted { "Critical" } else { "High" },
                        0.91,
                        FindingDisposition::Confirmed,
                        line_num,
                        line,
                        file_path,
                        "Ruby Marshal.load() or YAML.load() deserializes arbitrary Ruby objects and risks RCE.".to_string(),
                        None,
                        "Marshal.load / YAML.load",
                    ));
                }
            }
            "csharp" if CSHARP_DESER_RE.is_match(line) => {
                out.push(make_deser_finding(
                    "ACR-DESER-001",
                    "csharp_binaryformatter_deserialization",
                    "Critical",
                    0.95,
                    FindingDisposition::Confirmed,
                    line_num,
                    line,
                    file_path,
                    ".NET BinaryFormatter / SoapFormatter / NetDataContractSerializer is inherently unsafe and deprecated for untrusted input.".to_string(),
                    None,
                    "BinaryFormatter",
                ));
            }
            _ => {}
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_python_pickle_and_yaml_while_allowing_safe_load() {
        let vuln_code = "import pickle, yaml\ndata = pickle.loads(request.data)\ncfg = yaml.load(raw_data, Loader=yaml.Loader)";
        let findings = scan_unsafe_deserialization(vuln_code, "python", Some("app.py"));
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .all(|f| f.cwe_id.as_deref() == Some("CWE-502")));

        let safe_code = "import yaml\ncfg = yaml.load(raw_data, Loader=yaml.SafeLoader)";
        let safe_findings = scan_unsafe_deserialization(safe_code, "python", Some("app.py"));
        assert!(safe_findings.is_empty());
    }

    #[test]
    fn detects_java_php_csharp_ruby_deserialization() {
        assert!(!scan_unsafe_deserialization(
            "new ObjectInputStream(in).readObject();",
            "java",
            None
        )
        .is_empty());
        assert!(
            !scan_unsafe_deserialization("unserialize($_COOKIE['sess']);", "php", None).is_empty()
        );
        assert!(
            !scan_unsafe_deserialization("var fmt = new BinaryFormatter();", "csharp", None)
                .is_empty()
        );
        assert!(
            !scan_unsafe_deserialization("obj = Marshal.load(params[:blob])", "ruby", None)
                .is_empty()
        );
    }
}
