use once_cell::sync::Lazy;
use regex::Regex;

use crate::attack_mapping::build_attack_mapping;
use crate::cwe::lookup_cwe;
use crate::models::{FindingDisposition, SourceToSinkTrace, Vulnerability};
use crate::parsers::ParsedProgram;
use crate::rules::lookup_rule;
use crate::secrets::redact_secrets_in_text;

static SQL_KW_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|UNION\s+SELECT)\b")
        .unwrap()
});
static DYNAMIC_STR_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(\+|%s|%d|\.format\s*\(|f["']|\$\{|format!)"#).unwrap());
static HARDCODED_EVAL_LITERAL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s*\(\s*(?:['"][A-Za-z0-9_.\-+*/\s]+['"]|\d+)\s*\)\s*$"#).unwrap());
static REGEX_REDOS_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"\([^)]*[+*][^)]*\)[+*]"#).unwrap());
static HTTP_SINK_TIMEOUT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(requests\.(get|post|put|delete|head|request)|urllib\.request\.urlopen|httpx\.(get|post))\b")
        .unwrap()
});

#[allow(clippy::too_many_arguments)]
fn build_finding(
    rule_id: &str,
    vuln_type: &str,
    severity_override: Option<&str>,
    confidence_override: Option<f64>,
    disposition: FindingDisposition,
    line: usize,
    column: Option<usize>,
    end_line: Option<usize>,
    file_path: Option<&str>,
    evidence: &str,
    description: String,
    source_to_sink: Option<SourceToSinkTrace>,
    attack_scenario: &str,
) -> Vulnerability {
    let rule = lookup_rule(rule_id).unwrap();
    let severity = severity_override
        .unwrap_or_else(|| rule.default_severity.as_str())
        .to_string();
    let confidence = confidence_override
        .unwrap_or(rule.default_confidence)
        .clamp(0.0, 1.0);
    let cwe_url = lookup_cwe(rule.cwe_id).map(|c| c.url.to_string());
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
        line_number: line,
        description,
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
        column_number: column,
        end_line,
        evidence: Some(redact_secrets_in_text(evidence.trim())),
        source_to_sink,
        attack_scenario: Some(attack_scenario.to_string()),
        impact: Some(rule.impact.to_string()),
        safe_code_example: Some(rule.safe_code_example.to_string()),
        references: Some(
            [
                lookup_cwe(rule.cwe_id).map(|c| c.url.to_string()),
                Some("https://owasp.org/www-project-top-ten/".to_string()),
            ]
            .into_iter()
            .flatten()
            .collect(),
        ),
        limitations: Some(rule.limitations.to_string()),
    }
}

/// AST + intra-procedural taint detector for Priority 1 Tree-sitter languages.
pub fn run_ast_detectors(
    code: &str,
    lang_slug: &str,
    parsed: &ParsedProgram,
    file_path: Option<&str>,
) -> Vec<Vulnerability> {
    let mut findings = Vec::new();
    if !parsed.ast_parsed {
        return findings;
    }

    for call in &parsed.calls {
        let qc = call.qualified_callee.as_str();
        let qc_lower = qc.to_ascii_lowercase();
        let has_taint = !call.tainted_args.is_empty();
        let trace = call.tainted_args.first().cloned();
        let first_line = call.full_text.lines().next().unwrap_or(&call.full_text);

        // 1. SQL Injection (Syntax-aware across Python / JS / TS / Java / Go / Rust)
        let is_sql_sink = qc_lower.ends_with(".execute")
            || qc_lower.ends_with(".executemany")
            || qc_lower.ends_with(".raw")
            || qc_lower.ends_with(".query")
            || qc_lower.ends_with(".queryrow")
            || qc_lower.ends_with(".exec")
            || qc_lower.ends_with(".executequery")
            || qc_lower.ends_with(".executeupdate")
            || qc_lower.ends_with(".createnativequery")
            || qc_lower.contains("sqlx::query")
            || qc_lower.contains("$queryraw");

        if is_sql_sink {
            let arg_has_sql_or_taint = call.args.iter().any(|arg| {
                let first_part = arg.split(',').next().unwrap_or(arg);
                (SQL_KW_RE.is_match(first_part)
                    && (DYNAMIC_STR_RE.is_match(first_part) || has_taint))
                    || (has_taint && call.args.len() == 1 && !arg.trim().starts_with('['))
            });
            // Parameterized guard: 2+ args where first arg is static literal string without interpolation
            let parameterized_literal_first = call.args.len() >= 2
                && call
                    .args
                    .first()
                    .map(|a| {
                        let t = a.trim();
                        (t.starts_with('"') || t.starts_with('\''))
                            && !t.starts_with("f\"")
                            && !t.starts_with("f'")
                            && !t.contains("${")
                            && !t.contains('+')
                            && !t.contains(".format")
                    })
                    .unwrap_or(false);

            if !parameterized_literal_first
                && (arg_has_sql_or_taint
                    || (SQL_KW_RE.is_match(&call.args_text)
                        && DYNAMIC_STR_RE.is_match(&call.args_text)))
            {
                let disp = if has_taint {
                    FindingDisposition::Confirmed
                } else {
                    FindingDisposition::Probable
                };
                findings.push(build_finding(
                    "ACR-INJ-001",
                    "sql_injection",
                    Some(if has_taint { "Critical" } else { "High" }),
                    Some(if has_taint { 0.96 } else { 0.89 }),
                    disp,
                    call.line,
                    Some(call.column),
                    Some(call.end_line),
                    file_path,
                    first_line,
                    format!(
                        "Dynamic SQL expression flows into `{}` without query parameter binding.",
                        qc
                    ),
                    trace.clone(),
                    "An attacker supplies SQL syntax (e.g., `' OR 1=1--`) inside request/user input to exfiltrate or modify database records.",
                ));
            }
        }

        // 2. Command Injection
        let is_py_cmd = lang_slug == "python"
            && ((qc.starts_with("subprocess.") && call.args_text.contains("shell=True"))
                || qc == "os.system"
                || qc == "os.popen"
                || qc == "posix.system"
                || qc == "posix.popen");
        let is_js_cmd = (lang_slug == "javascript" || lang_slug == "typescript")
            && (qc.contains("child_process.exec")
                || qc == "exec"
                || qc == "execSync"
                || ((qc.ends_with(".spawn") || qc == "spawn")
                    && call.args_text.contains("shell: true")));
        let is_go_cmd = lang_slug == "go"
            && qc == "exec.Command"
            && (call.args_text.contains("\"sh\"")
                || call.args_text.contains("\"bash\"")
                || call.args_text.contains("\"cmd\"")
                || has_taint);
        let is_java_cmd = lang_slug == "java"
            && (qc.contains("getRuntime().exec") || qc.starts_with("new ProcessBuilder"));
        let is_rust_cmd = lang_slug == "rust"
            && qc.ends_with("Command::new")
            && (call.args_text.contains("\"sh\"")
                || call.args_text.contains("\"bash\"")
                || call.args_text.contains("\"cmd\"")
                || has_taint);

        if is_py_cmd || is_js_cmd || is_go_cmd || is_java_cmd || is_rust_cmd {
            let is_pure_static_literal_py = is_py_cmd
                && !has_taint
                && !call.args_text.contains('+')
                && !call.args_text.contains('{')
                && !call.args_text.contains('%');
            let (sev, conf, disp) = if has_taint {
                ("Critical", 0.96, FindingDisposition::Confirmed)
            } else if is_pure_static_literal_py {
                ("Medium", 0.76, FindingDisposition::Probable)
            } else {
                ("High", 0.91, FindingDisposition::Confirmed)
            };
            findings.push(build_finding(
                "ACR-CMD-001",
                "command_injection",
                Some(sev),
                Some(conf),
                disp,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                format!(
                    "OS process invocation via `{}` uses a shell interpreter or receives dynamic arguments.",
                    qc
                ),
                trace.clone(),
                "Shell metacharacters (`;`, `|`, `$(...)`) in untrusted input break out of the intended command.",
            ));
        }

        // 3. Dynamic Code Execution (eval / exec / new Function)
        let is_eval_sink = (lang_slug == "python" && (qc == "eval" || qc == "exec"))
            || ((lang_slug == "javascript" || lang_slug == "typescript")
                && (qc == "eval" || qc == "new Function" || qc == "vm.runInNewContext"));
        if is_eval_sink {
            let is_constant = HARDCODED_EVAL_LITERAL.is_match(&call.args_text);
            let (sev, conf, disp) = if has_taint {
                ("Critical", 0.96, FindingDisposition::Confirmed)
            } else if is_constant {
                ("Low", 0.65, FindingDisposition::Informational)
            } else {
                ("High", 0.91, FindingDisposition::Confirmed)
            };
            findings.push(build_finding(
                "ACR-CODE-001",
                "unsafe_code_execution",
                Some(sev),
                Some(conf),
                disp,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                format!(
                    "Dynamic code evaluation call `{}` executes arbitrary code strings at runtime.",
                    qc
                ),
                trace.clone(),
                "Malicious payloads evaluated dynamically gain full code execution inside the application process.",
            ));
        }

        // 4. Path Traversal
        let is_fs_sink = (lang_slug == "python" && qc == "open")
            || ((lang_slug == "javascript" || lang_slug == "typescript")
                && (qc.starts_with("fs.readFile")
                    || qc.starts_with("fs.writeFile")
                    || qc.starts_with("fs.createReadStream")
                    || qc.starts_with("fs.unlink")))
            || (lang_slug == "rust"
                && (qc.ends_with("fs::read")
                    || qc.ends_with("fs::read_to_string")
                    || qc.ends_with("fs::write")
                    || qc.ends_with("File::open")))
            || (lang_slug == "go"
                && (qc == "os.Open" || qc == "os.ReadFile" || qc == "ioutil.ReadFile"))
            || (lang_slug == "java"
                && (qc == "Files.readString" || qc == "new FileInputStream" || qc == "new File"));

        if is_fs_sink
            && (has_taint
                || call.args_text.contains("..")
                || DYNAMIC_STR_RE.is_match(&call.args_text))
        {
            findings.push(build_finding(
                "ACR-PATH-001",
                "path_traversal",
                Some(if has_taint { "High" } else { "Medium" }),
                Some(if has_taint { 0.91 } else { 0.80 }),
                if has_taint {
                    FindingDisposition::Confirmed
                } else {
                    FindingDisposition::Probable
                },
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                format!(
                    "File I/O call `{}` accepts uncanonicalized or tainted path input.",
                    qc
                ),
                trace.clone(),
                "Sequences like `../../etc/passwd` traverse outside the intended root directory.",
            ));
        }

        // 5. SSRF (HTTP Client Calls with Tainted/Dynamic URL)
        let is_http_call = qc_lower.starts_with("requests.")
            || qc_lower.starts_with("httpx.")
            || qc_lower.contains("urllib.request.urlopen")
            || qc == "fetch"
            || qc_lower.starts_with("axios.")
            || qc == "http.Get"
            || qc == "http.Post";
        if is_http_call && has_taint {
            findings.push(build_finding(
                "ACR-SSRF-001",
                "ssrf_untrusted_url",
                Some("High"),
                Some(0.89),
                FindingDisposition::Confirmed,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                format!(
                    "Outbound HTTP client `{}` fetches a user-controllable URL without visible host allowlisting.",
                    qc
                ),
                trace.clone(),
                "An attacker points the server toward `http://169.254.169.254/latest/meta-data/` or private internal services.",
            ));
        }

        // 6. Missing Timeout / DoS (Python HTTP clients)
        if lang_slug == "python"
            && HTTP_SINK_TIMEOUT_RE.is_match(qc)
            && !call.args_text.contains("timeout=")
        {
            findings.push(build_finding(
                "ACR-DOS-001",
                "missing_http_timeout",
                Some("Low"),
                Some(0.82),
                FindingDisposition::Informational,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                format!(
                    "`{}` called without an explicit `timeout=` parameter, risking hung worker threads.",
                    qc
                ),
                None,
                "Slowloris or unresponsive upstreams tie up worker processes indefinitely.",
            ));
        }

        // 7. Weak Crypto / PRNG / TLS Verification
        if (lang_slug == "python" && (qc == "hashlib.md5" || qc == "hashlib.sha1"))
            || ((lang_slug == "javascript" || lang_slug == "typescript")
                && qc == "crypto.createHash"
                && (call.args_text.contains("md5") || call.args_text.contains("sha1")))
            || (lang_slug == "java"
                && qc == "MessageDigest.getInstance"
                && (call.args_text.contains("MD5") || call.args_text.contains("SHA-1")))
            || (lang_slug == "go" && (qc == "md5.New" || qc == "md5.Sum" || qc == "sha1.New"))
            || (lang_slug == "rust" && (qc.contains("Md5::new") || qc.contains("Sha1::new")))
        {
            findings.push(build_finding(
                "ACR-CRYPTO-002",
                "weak_cryptographic_hash",
                Some("Medium"),
                Some(0.87),
                FindingDisposition::Confirmed,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                format!(
                    "Weak hash primitive `{}` is vulnerable to collision attacks.",
                    qc
                ),
                None,
                "Attackers forge colliding artifacts or brute-force fast digests offline.",
            ));
        }

        if (lang_slug == "python" && qc.starts_with("random."))
            && (call.full_text.to_ascii_lowercase().contains("token")
                || code
                    .lines()
                    .nth(call.line.saturating_sub(1))
                    .map(|l| {
                        let ll = l.to_ascii_lowercase();
                        ll.contains("token")
                            || ll.contains("secret")
                            || ll.contains("key")
                            || ll.contains("password")
                            || ll.contains("otp")
                    })
                    .unwrap_or(false))
        {
            findings.push(build_finding(
                "ACR-CRYPTO-003",
                "insecure_prng_in_security_context",
                Some("Medium"),
                Some(0.85),
                FindingDisposition::Probable,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                "Non-cryptographic `random` module used in a security/token generation context.".to_string(),
                None,
                "Predictable Mersenne Twister outputs allow attackers to guess future reset tokens or session keys.",
            ));
        }

        if call.args_text.contains("verify=False")
            || call.args_text.contains("InsecureSkipVerify: true")
            || call.args_text.contains("NODE_TLS_REJECT_UNAUTHORIZED")
        {
            findings.push(build_finding(
                "ACR-TLS-001",
                "tls_verification_disabled",
                Some("High"),
                Some(0.95),
                FindingDisposition::Confirmed,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                "TLS certificate verification is explicitly disabled, exposing connections to MITM tampering.".to_string(),
                None,
                "Any on-path attacker presents a self-signed certificate and intercepts sensitive traffic.",
            ));
        }

        // 8. XXE / XML External Entity Risk
        if (lang_slug == "python"
            && (qc == "xml.etree.ElementTree.fromstring"
                || qc == "ET.fromstring"
                || qc == "xml.etree.ElementTree.parse"
                || qc == "lxml.etree.XMLParser"))
            || (lang_slug == "java" && qc == "DocumentBuilderFactory.newInstance")
        {
            let has_hardening =
                code.contains("disallow-doctype-decl") || code.contains("resolve_entities=False");
            if !has_hardening {
                findings.push(build_finding(
                    "ACR-XXE-001",
                    "xxe_xml_parser",
                    Some("High"),
                    Some(0.86),
                    FindingDisposition::Probable,
                    call.line,
                    Some(call.column),
                    Some(call.end_line),
                    file_path,
                    first_line,
                    format!("XML parser `{}` invoked without explicit DTD/external-entity hardening or defusedxml.", qc),
                    trace.clone(),
                    "Crafted DOCTYPE entity declarations read local files or exhaust memory via entity expansion.",
                ));
            }
        }

        // 9. Python Flask debug / tempfile.mktemp / chmod 0777
        if lang_slug == "python" && qc == "tempfile.mktemp" {
            findings.push(build_finding(
                "ACR-RACE-001",
                "insecure_mktemp",
                Some("Medium"),
                Some(0.92),
                FindingDisposition::Confirmed,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                "Deprecated `tempfile.mktemp()` creates a race condition between filename generation and creation.".to_string(),
                None,
                "Local attacker pre-creates a symlink at the predicted path to overwrite arbitrary files.",
            ));
        }

        if lang_slug == "python" && qc.ends_with(".run") && call.args_text.contains("debug=True") {
            findings.push(build_finding(
                "ACR-DBG-001",
                "active_debug_server",
                Some("High"),
                Some(0.92),
                FindingDisposition::Confirmed,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                "Web framework server started with `debug=True`, exposing the interactive debugger console.".to_string(),
                None,
                "Unhandled exceptions present an interactive Python debugger allowing arbitrary code execution.",
            ));
        }

        if qc == "os.chmod" && (call.args_text.contains("0o777") || call.args_text.contains("0777"))
        {
            findings.push(build_finding(
                "ACR-PERM-001",
                "world_writable_permissions",
                Some("Medium"),
                Some(0.91),
                FindingDisposition::Confirmed,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                "`os.chmod(..., 0o777)` grants world-writable and executable permissions to all local users.".to_string(),
                None,
                "Unprivileged local users modify scripts or steal secrets from overly permissive files.",
            ));
        }

        // 10. Go template.HTML / Rust format! SQL / JS XSS calls
        if lang_slug == "go"
            && (qc == "template.HTML" || qc == "template.JS" || qc == "template.HTMLAttr")
        {
            findings.push(build_finding(
                "ACR-XSS-001",
                "unescaped_go_template_cast",
                Some("High"),
                Some(0.91),
                if has_taint {
                    FindingDisposition::Confirmed
                } else {
                    FindingDisposition::Probable
                },
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                format!(
                    "Casting data with `{}` disables Go html/template contextual auto-escaping.",
                    qc
                ),
                trace.clone(),
                "Injected `<script>` tags render unescaped in the victim's browser.",
            ));
        }

        // 10b. AST-resolved Unsafe Deserialization (handles import aliases like `import pickle as pk`)
        let is_py_pickle_ast = lang_slug == "python"
            && (qc.starts_with("pickle.")
                || qc.starts_with("_pickle.")
                || qc.starts_with("cPickle.")
                || qc.starts_with("dill.")
                || qc.starts_with("marshal.")
                || qc.starts_with("jsonpickle.")
                || qc.starts_with("shelve."))
            && (qc.ends_with(".loads")
                || qc.ends_with(".load")
                || qc.ends_with(".decode")
                || qc.ends_with(".open"));
        let is_py_yaml_ast = lang_slug == "python"
            && (qc == "yaml.load" || qc == "yaml.load_all" || qc == "yaml.unsafe_load")
            && !call.args_text.contains("SafeLoader")
            && !call.args_text.contains("CSafeLoader");

        if is_py_pickle_ast || is_py_yaml_ast {
            let (sev, conf, disp) = if has_taint || qc == "yaml.unsafe_load" {
                ("Critical", 0.96, FindingDisposition::Confirmed)
            } else {
                ("High", 0.91, FindingDisposition::Confirmed)
            };
            findings.push(build_finding(
                "ACR-DESER-001",
                if is_py_yaml_ast {
                    "unsafe_yaml_deserialization"
                } else {
                    "unsafe_pickle_deserialization"
                },
                Some(sev),
                Some(conf),
                disp,
                call.line,
                Some(call.column),
                Some(call.end_line),
                file_path,
                first_line,
                format!(
                    "AST-resolved call `{}` deserializes executable object streams; untrusted data yields RCE.",
                    qc
                ),
                trace.clone(),
                "An attacker crafts a serialized payload (`__reduce__` or `!!python/object`) that executes arbitrary code during deserialization.",
            ));
        }
    }

    // 11. Rust AST unsafe blocks & format! SQL
    if lang_slug == "rust" {
        for (line, end_line, snippet) in &parsed.unsafe_blocks {
            findings.push(build_finding(
                "ACR-MEM-001",
                "rust_unsafe_block",
                Some("Medium"),
                Some(0.86),
                FindingDisposition::Informational,
                *line,
                Some(1),
                Some(*end_line),
                file_path,
                snippet,
                "Rust `unsafe` block bypasses borrow-checker memory safety; audit pointer and FFI invariants.".to_string(),
                None,
                "Soundness violations in `unsafe` code can cause undefined behavior or memory corruption.",
            ));
        }
        for call in &parsed.calls {
            if call.callee == "format!" && SQL_KW_RE.is_match(&call.args_text) {
                findings.push(build_finding(
                    "ACR-INJ-001",
                    "rust_sql_format_injection",
                    Some("High"),
                    Some(0.94),
                    if call.tainted_args.is_empty() {
                        FindingDisposition::Probable
                    } else {
                        FindingDisposition::Confirmed
                    },
                    call.line,
                    Some(call.column),
                    Some(call.end_line),
                    file_path,
                    call.full_text.lines().next().unwrap_or(&call.full_text),
                    "SQL statement constructed dynamically via `format!()` instead of bound query parameters.".to_string(),
                    call.tainted_args.first().cloned(),
                    "Interpolated strings inside SQL allow attacker input to escape literal boundaries.",
                ));
            }
        }
    }

    // 12. DOM XSS / React dangerouslySetInnerHTML + Auth/CSRF/ReDoS line checks in AST-supported languages
    for (idx, line) in code.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        if (lang_slug == "javascript" || lang_slug == "typescript")
            && (trimmed.contains(".innerHTML =")
                || trimmed.contains(".innerHTML=")
                || trimmed.contains(".outerHTML =")
                || trimmed.contains("document.write(")
                || trimmed.contains("dangerouslySetInnerHTML")
                || trimmed.contains(".insertAdjacentHTML("))
        {
            findings.push(build_finding(
                "ACR-XSS-001",
                "dom_xss_sink",
                Some("High"),
                Some(0.93),
                FindingDisposition::Confirmed,
                line_num,
                Some(1),
                Some(line_num),
                file_path,
                trimmed,
                "Unsafe HTML DOM sink executes embedded script payloads if assigned unescaped data.".to_string(),
                None,
                "Untrusted strings assigned to `innerHTML` or `dangerouslySetInnerHTML` run arbitrary JavaScript.",
            ));
        }

        if trimmed.contains("jwt.decode(")
            && (trimmed.contains("verify_signature\": False")
                || trimmed.contains("verify=False")
                || trimmed.contains("algorithms=None"))
        {
            findings.push(build_finding(
                "ACR-AUTH-001",
                "jwt_signature_verification_disabled",
                Some("Critical"),
                Some(0.95),
                FindingDisposition::Confirmed,
                line_num,
                Some(1),
                Some(line_num),
                file_path,
                trimmed,
                "JWT decoding disables cryptographic signature verification (`verify_signature=False` / `verify=False`).".to_string(),
                None,
                "Attackers modify JWT claims (such as `sub` or `role: admin`) with alg=none and forge valid sessions.",
            ));
        }

        if trimmed.contains("@csrf_exempt")
            || trimmed.contains("CSRF_ENABLED = False")
            || trimmed.contains("WTF_CSRF_ENABLED = False")
        {
            findings.push(build_finding(
                "ACR-CSRF-001",
                "csrf_protection_disabled",
                Some("Medium"),
                Some(0.86),
                FindingDisposition::Probable,
                line_num,
                Some(1),
                Some(line_num),
                file_path,
                trimmed,
                "CSRF protection appears explicitly disabled (`@csrf_exempt` / `WTF_CSRF_ENABLED = False`).".to_string(),
                None,
                "Cross-origin forms submit forged state-changing requests using the victim's session cookie.",
            ));
        }

        if REGEX_REDOS_RE.is_match(trimmed)
            && (trimmed.contains("re.compile") || trimmed.contains("new RegExp"))
        {
            findings.push(build_finding(
                "ACR-DOS-001",
                "potential_redos_regex",
                Some("Medium"),
                Some(0.79),
                FindingDisposition::Probable,
                line_num,
                Some(1),
                Some(line_num),
                file_path,
                trimmed,
                "Nested regex quantifiers may exhibit catastrophic backtracking (ReDoS) on crafted input.".to_string(),
                None,
                "Malformed input causes exponential regex engine backtracking and stalls the event loop.",
            ));
        }

        if lang_slug == "python"
            && (trimmed.contains("if request.") && trimmed.contains("is_admin"))
        {
            findings.push(build_finding(
                "ACR-AUTHZ-002",
                "client_controlled_role_check",
                Some("High"),
                Some(0.84),
                FindingDisposition::Probable,
                line_num,
                Some(1),
                Some(line_num),
                file_path,
                trimmed,
                "Authorization check relies directly on client-supplied request field instead of server-verified claims.".to_string(),
                None,
                "A caller sets `is_admin=true` in the request payload to gain administrative privileges.",
            ));
        }
    }

    findings
}
