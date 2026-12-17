use std::collections::{HashMap, HashSet};

use once_cell::sync::Lazy;
use regex::Regex;
use tree_sitter::{Node, Parser};

use crate::models::SourceToSinkTrace;

static UNTRUSTED_EXPR_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(request|req|input|raw_input|sys\.argv|os\.environ|argv|params|query|body|headers|cookies|form|files|args|\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|r\.URL|c\.Query|HttpServletRequest|getParameter|user_input|untrusted|payload|filename|file_path)\b")
        .unwrap()
});

static SANITIZER_EXPR_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(shlex\.quote|os\.path\.basename|basename|escape|html\.escape|DOMPurify\.sanitize|bleach\.clean|int\(|float\(|uuid\.UUID|defusedxml|PreparedStatement|SafeLoader|safe_load)\b")
        .unwrap()
});

static SUSPICIOUS_PARAM_NAME_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^(?:user_?(?:id|input|name|data)?|input|query|cmd|command|path|file_?path|filename|url|target_url|payload|raw|data|expr|code|body|term|host|domain|template|sql|id)$")
        .unwrap()
});

#[derive(Debug, Clone)]
pub struct AstCallSite {
    pub callee: String,
    pub qualified_callee: String,
    pub args_text: String,
    pub args: Vec<String>,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub full_text: String,
    pub tainted_args: Vec<SourceToSinkTrace>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AstAssignment {
    pub target: String,
    pub rhs_text: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct AstImport {
    pub module: String,
    pub alias: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct ParsedProgram {
    #[allow(dead_code)]
    pub language: &'static str,
    pub ast_parsed: bool,
    pub has_syntax_errors: bool,
    pub parser_warnings: Vec<String>,
    pub calls: Vec<AstCallSite>,
    pub assignments: Vec<AstAssignment>,
    pub imports: Vec<AstImport>,
    pub unsafe_blocks: Vec<(usize, usize, String)>,
    pub tainted_vars: HashMap<String, SourceToSinkTrace>,
}

pub fn normalize_language_slug(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" | "auto-detect" | "autodetect" => Some("auto"),
        "python" | "py" => Some("python"),
        "javascript" | "js" | "jsx" | "mjs" | "cjs" | "js/ts" | "javascript / typescript" => {
            Some("javascript")
        }
        "typescript" | "ts" | "tsx" | "mts" | "cts" => Some("typescript"),
        "rust" | "rs" => Some("rust"),
        "go" | "golang" => Some("go"),
        "java" => Some("java"),
        "php" => Some("php"),
        "c" | "cpp" | "c++" | "c / c++" | "c/c++" | "cc" | "h" | "hpp" => Some("cpp"),
        "c#" | "csharp" | "cs" => Some("csharp"),
        "ruby" | "rb" => Some("ruby"),
        "kotlin" | "kt" | "kts" => Some("kotlin"),
        "swift" => Some("swift"),
        "bash" | "sh" | "zsh" | "shell" => Some("bash"),
        "sql" => Some("sql"),
        "dependencies" | "dependency" | "manifest" | "manifests" | "sbom" => Some("dependencies"),
        "cicd" | "ci/cd" | "config" | "yaml" | "dockerfile" | "terraform" => Some("cicd"),
        _ => None,
    }
}

pub fn language_display_name(slug: &str) -> &'static str {
    match slug {
        "python" => "Python",
        "javascript" => "JavaScript",
        "typescript" => "TypeScript",
        "rust" => "Rust",
        "go" => "Go",
        "java" => "Java",
        "php" => "PHP",
        "cpp" => "C / C++",
        "csharp" => "C#",
        "ruby" => "Ruby",
        "kotlin" => "Kotlin",
        "swift" => "Swift",
        "bash" => "Shell / Bash",
        "sql" => "SQL",
        "dependencies" => "Dependency Manifest",
        "cicd" => "CI/CD & Infrastructure Config",
        _ => "Python",
    }
}

pub fn language_from_file_path(file_path: &str) -> Option<&'static str> {
    let normalized = file_path.trim().replace('\\', "/").to_ascii_lowercase();
    let base = normalized.rsplit('/').next().unwrap_or(&normalized);

    if base == "requirements.txt"
        || base.ends_with("requirements.txt")
        || base == "pyproject.toml"
        || base == "poetry.lock"
        || base == "pipfile.lock"
        || base == "package.json"
        || base == "package-lock.json"
        || base == "pnpm-lock.yaml"
        || base == "yarn.lock"
        || base == "cargo.toml"
        || base == "cargo.lock"
        || base == "go.mod"
        || base == "go.sum"
        || base == "pom.xml"
        || base == "build.gradle"
        || base == "build.gradle.kts"
        || base == "composer.json"
        || base == "gemfile.lock"
    {
        return Some("dependencies");
    }

    if normalized.contains(".github/workflows/")
        || base == "dockerfile"
        || base.starts_with("dockerfile.")
        || base.starts_with("docker-compose")
        || base == ".env"
        || base.starts_with(".env.")
        || base.ends_with(".tf")
        || base == ".cursorrules"
        || base == "claude.md"
        || base == "agents.md"
        || base == "mcp.json"
    {
        return Some("cicd");
    }

    if base.ends_with(".pth") || base == "sitecustomize.py" || base == "usercustomize.py" {
        return Some("python");
    }

    let ext = base.rsplit('.').next()?;
    match ext {
        "py" | "pyw" => Some("python"),
        "ts" | "tsx" | "mts" | "cts" => Some("typescript"),
        "js" | "jsx" | "mjs" | "cjs" => Some("javascript"),
        "rs" => Some("rust"),
        "go" => Some("go"),
        "java" => Some("java"),
        "php" => Some("php"),
        "c" | "cpp" | "cc" | "cxx" | "h" | "hpp" => Some("cpp"),
        "cs" => Some("csharp"),
        "rb" => Some("ruby"),
        "kt" | "kts" => Some("kotlin"),
        "swift" => Some("swift"),
        "sh" | "bash" | "zsh" => Some("bash"),
        "sql" => Some("sql"),
        "yml" | "yaml" => Some("cicd"),
        _ => None,
    }
}

pub fn resolve_target_language(
    code: &str,
    requested: Option<&str>,
    file_path: Option<&str>,
) -> &'static str {
    if let Some(req) = requested {
        if let Some(slug) = normalize_language_slug(req) {
            if slug != "auto" {
                return slug;
            }
        }
    }

    if let Some(fp) = file_path {
        if let Some(slug) = language_from_file_path(fp) {
            return slug;
        }
    }

    // Content-based auto detection: check specialized configs & manifests first
    let trimmed = code.trim_start();
    if (code.contains("jobs:") && code.contains("steps:") && code.contains("uses:"))
        || trimmed.starts_with("FROM ")
        || (code.contains("FROM ") && code.contains("RUN "))
        || (code.contains("apiVersion:") && code.contains("kind:"))
        || (code.contains("resource \"") && code.contains("{"))
    {
        return "cicd";
    }

    if (trimmed.starts_with('{') && code.contains("\"dependencies\""))
        || (code.contains("[project]") && code.contains("dependencies"))
        || (code.contains("[dependencies]") && code.contains('='))
        || (code.contains("require (") && code.contains("module "))
    {
        return "dependencies";
    }

    if code.contains("<?php")
        || code.contains("$_GET")
        || code.contains("$_POST")
        || code.contains("mysqli_query")
        || code.contains("shell_exec(")
    {
        return "php";
    }

    if code.contains("fn main(")
        || code.contains("pub fn ")
        || code.contains("let mut ")
        || code.contains("Command::new")
        || code.contains("println!(")
        || code.contains("unsafe {")
        || code.contains("unsafe fn ")
        || code.contains("#[derive(")
    {
        return "rust";
    }

    if code.contains("package main")
        || (code.contains("func ")
            && (code.contains("fmt.") || code.contains("exec.") || code.contains(":= ")))
        || code.contains("template.HTML")
    {
        return "go";
    }

    if code.contains("public class ")
        || code.contains("public static void main")
        || code.contains("Runtime.getRuntime()")
        || code.contains("ObjectInputStream")
        || code.contains("MessageDigest.getInstance")
        || code.contains("import java.")
    {
        return "java";
    }

    if code.contains("using System")
        || code.contains("BinaryFormatter")
        || code.contains("SqlCommand")
        || code.contains("Console.WriteLine")
    {
        return "csharp";
    }

    if code.contains("Marshal.load")
        || code.contains("Rails.application")
        || (code.contains("def ") && code.contains("end") && code.contains("params["))
    {
        return "ruby";
    }

    if code.contains("#include <")
        || code.contains("#include \"")
        || code.contains("std::")
        || code.contains("int main(")
        || code.contains("strcpy(")
        || code.contains("sprintf(")
    {
        return "cpp";
    }

    if (code.contains("interface ") || code.contains(": string") || code.contains(": number"))
        && (code.contains("const ") || code.contains("function ") || code.contains("=>"))
    {
        return "typescript";
    }

    if code.contains("const ")
        || code.contains("let ")
        || code.contains("function ")
        || code.contains("=>")
        || code.contains("require(")
        || code.contains("module.exports")
        || code.contains("innerHTML")
        || code.contains("dangerouslySetInnerHTML")
        || code.contains("document.write")
        || code.contains("child_process")
        || code.contains("console.log(")
    {
        return "javascript";
    }

    if code.contains("#!/bin/bash") || code.contains("#!/bin/sh") {
        return "bash";
    }

    "python"
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn node_text<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn collect_arg_texts(args_node: Node, src: &[u8]) -> Vec<String> {
    let mut args = Vec::new();
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        if child.kind() != "comment" {
            args.push(node_text(child, src).to_string());
        }
    }
    args
}

fn extract_identifiers(text: &str) -> Vec<String> {
    let mut idents = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            cur.push(ch);
        } else if !cur.is_empty() {
            idents.push(cur.clone());
            cur.clear();
        }
    }
    if !cur.is_empty() {
        idents.push(cur);
    }
    idents
}

fn trace_expr_taint(
    expr: &str,
    sink: &str,
    tainted_vars: &HashMap<String, SourceToSinkTrace>,
) -> Option<SourceToSinkTrace> {
    if SANITIZER_EXPR_RE.is_match(expr) && !expr.contains("format") && !expr.contains('+') {
        return None;
    }

    if let Some(mat) = UNTRUSTED_EXPR_RE.find(expr) {
        let source = mat.as_str().to_string();
        return Some(SourceToSinkTrace {
            source_expression: source.clone(),
            sink_expression: sink.to_string(),
            flow_steps: vec![
                format!("Direct untrusted source '{}' used in expression", source),
                format!("Flows directly into sink '{}'", sink),
            ],
        });
    }

    if !tainted_vars.is_empty() {
        for ident in extract_identifiers(expr) {
            let root = ident.split('.').next().unwrap_or(&ident);
            if let Some(prev_trace) = tainted_vars.get(root) {
                let mut steps = prev_trace.flow_steps.clone();
                steps.push(format!(
                    "Propagates via variable '{}' into sink '{}'",
                    root, sink
                ));
                return Some(SourceToSinkTrace {
                    source_expression: prev_trace.source_expression.clone(),
                    sink_expression: sink.to_string(),
                    flow_steps: steps,
                });
            }
        }
    }
    None
}

/// Parses supported Priority 1 source code using Tree-sitter without ever executing it.
pub fn parse_source_program(code: &str, lang_slug: &str, file_path: Option<&str>) -> ParsedProgram {
    let mut program = ParsedProgram {
        language: language_display_name(lang_slug),
        ast_parsed: false,
        has_syntax_errors: false,
        parser_warnings: Vec::new(),
        calls: Vec::new(),
        assignments: Vec::new(),
        imports: Vec::new(),
        unsafe_blocks: Vec::new(),
        tainted_vars: HashMap::new(),
    };

    let mut parser = Parser::new();
    let ts_lang_res = match lang_slug {
        "python" => parser.set_language(&tree_sitter_python::LANGUAGE.into()),
        "javascript" => parser.set_language(&tree_sitter_javascript::LANGUAGE.into()),
        "typescript" => {
            let is_tsx =
                file_path.map(|p| p.ends_with(".tsx")).unwrap_or(false) || code.contains("</");
            if is_tsx {
                parser.set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
            } else {
                parser.set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            }
        }
        "java" => parser.set_language(&tree_sitter_java::LANGUAGE.into()),
        "go" => parser.set_language(&tree_sitter_go::LANGUAGE.into()),
        "rust" => parser.set_language(&tree_sitter_rust::LANGUAGE.into()),
        _ => return program,
    };

    if let Err(e) = ts_lang_res {
        program
            .parser_warnings
            .push(format!("Tree-sitter grammar initialization failed: {}", e));
        return program;
    }

    let Some(tree) = parser.parse(code, None) else {
        program
            .parser_warnings
            .push("Parser failed to construct syntax tree within resource bounds".to_string());
        return program;
    };

    program.ast_parsed = true;
    let root = tree.root_node();
    if root.has_error() {
        program.has_syntax_errors = true;
        program.parser_warnings.push(
            "Syntax errors detected in input; Tree-sitter recovered partial AST and findings may be incomplete."
                .to_string(),
        );
    }

    let src = code.as_bytes();
    let mut alias_map: HashMap<String, String> = HashMap::new();
    let mut seen_calls: HashSet<(usize, usize, String)> = HashSet::new();

    // Iterative pre-order AST traversal so assignments & imports populate before downstream calls
    let mut stack = vec![root];
    let mut ordered_nodes = Vec::new();
    while let Some(node) = stack.pop() {
        ordered_nodes.push(node);
        let child_count = node.named_child_count();
        for idx in (0..child_count).rev() {
            if let Some(child) = node.named_child(idx) {
                stack.push(child);
            }
        }
    }

    for node in ordered_nodes {
        let kind = node.kind();
        let line = node.start_position().row + 1;
        let column = node.start_position().column + 1;
        let end_line = node.end_position().row + 1;

        // 1. Collect function parameters into tainted_vars when name matches untrusted/handler parameter heuristic
        if kind == "parameters" || kind == "formal_parameters" || kind == "parameter_list" {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                let raw_param = node_text(child, src);
                let name = raw_param
                    .split([':', '=', ' '])
                    .next()
                    .unwrap_or("")
                    .trim_start_matches(['*', '&']);
                if !name.is_empty()
                    && name != "self"
                    && name != "cls"
                    && SUSPICIOUS_PARAM_NAME_RE.is_match(name)
                {
                    program
                        .tainted_vars
                        .entry(name.to_string())
                        .or_insert_with(|| SourceToSinkTrace {
                            source_expression: format!("parameter `{}`", name),
                            sink_expression: String::new(),
                            flow_steps: vec![format!(
                                "Input parameter `{}` enters function at line {}",
                                name, line
                            )],
                        });
                }
            }
        }

        // 2. Collect Python & multi-language imports + aliases
        if kind == "import_statement" || kind == "import_from_statement" {
            let txt = node_text(node, src).trim().to_string();
            if let Some(rest) = txt.strip_prefix("from ") {
                if let Some((mod_part, items_part)) = rest.split_once(" import ") {
                    let module = mod_part.trim();
                    for item in items_part.split(',') {
                        let item = item.trim();
                        if let Some((orig, alias)) = item.split_once(" as ") {
                            let full = format!("{}.{}", module, orig.trim());
                            alias_map.insert(alias.trim().to_string(), full.clone());
                            program.imports.push(AstImport {
                                module: full,
                                alias: Some(alias.trim().to_string()),
                                line,
                            });
                        } else if !item.is_empty() {
                            let full = format!("{}.{}", module, item);
                            alias_map.insert(item.to_string(), full.clone());
                            program.imports.push(AstImport {
                                module: full,
                                alias: None,
                                line,
                            });
                        }
                    }
                }
            } else if let Some(rest) = txt.strip_prefix("import ") {
                for item in rest.split(',') {
                    let item = item.trim();
                    if let Some((orig, alias)) = item.split_once(" as ") {
                        alias_map.insert(alias.trim().to_string(), orig.trim().to_string());
                        program.imports.push(AstImport {
                            module: orig.trim().to_string(),
                            alias: Some(alias.trim().to_string()),
                            line,
                        });
                    } else if !item.is_empty() {
                        program.imports.push(AstImport {
                            module: item.to_string(),
                            alias: None,
                            line,
                        });
                    }
                }
            }
        }

        // 3. Collect assignments & propagate intra-procedural taint
        let is_assign = matches!(
            kind,
            "assignment"
                | "assignment_expression"
                | "variable_declarator"
                | "let_declaration"
                | "short_var_declaration"
                | "assignment_statement"
                | "local_variable_declaration"
        );
        if is_assign && node.byte_range().len() <= 8192 {
            let assign_text = node_text(node, src);
            let split_delim = if assign_text.contains(":=") {
                ":="
            } else {
                "="
            };
            if let Some((lhs_raw, rhs_raw)) = assign_text.split_once(split_delim) {
                let lhs_clean = lhs_raw
                    .trim()
                    .trim_start_matches("const ")
                    .trim_start_matches("let mut ")
                    .trim_start_matches("let ")
                    .trim_start_matches("var ")
                    .trim_start_matches("String ")
                    .split([':', ' '])
                    .next_back()
                    .unwrap_or("")
                    .trim();
                let rhs = rhs_raw.trim().trim_end_matches(';');
                if !lhs_clean.is_empty() && !rhs.is_empty() {
                    program.assignments.push(AstAssignment {
                        target: lhs_clean.to_string(),
                        rhs_text: rhs.to_string(),
                        line,
                        column,
                    });

                    if let Some(trace) = trace_expr_taint(rhs, lhs_clean, &program.tainted_vars) {
                        let mut updated = trace;
                        updated.flow_steps.push(format!(
                            "Assigned to variable `{}` at line {}",
                            lhs_clean, line
                        ));
                        program.tainted_vars.insert(lhs_clean.to_string(), updated);
                    }
                }
            }
        }

        // 4. Rust unsafe blocks/functions
        if lang_slug == "rust" && kind == "unsafe_block" {
            program.unsafe_blocks.push((
                line,
                end_line,
                truncate_utf8(
                    node_text(node, src).lines().next().unwrap_or("").trim(),
                    256,
                ),
            ));
        }

        // 5. Extract calls & resolve aliases + argument taint traces
        let is_call = matches!(
            kind,
            "call"
                | "call_expression"
                | "new_expression"
                | "method_invocation"
                | "object_creation_expression"
                | "macro_invocation"
        );
        if is_call {
            let (callee_raw, args_node_opt) = match kind {
                "call" => (
                    node.child_by_field_name("function")
                        .filter(|n| n.byte_range().len() <= 512)
                        .map(|n| node_text(n, src).trim().to_string())
                        .unwrap_or_default(),
                    node.child_by_field_name("arguments"),
                ),
                "call_expression" => (
                    node.child_by_field_name("function")
                        .filter(|n| n.byte_range().len() <= 512)
                        .map(|n| node_text(n, src).trim().to_string())
                        .unwrap_or_default(),
                    node.child_by_field_name("arguments"),
                ),
                "new_expression" => (
                    node.child_by_field_name("constructor")
                        .filter(|n| n.byte_range().len() <= 512)
                        .map(|n| format!("new {}", node_text(n, src).trim()))
                        .unwrap_or_default(),
                    node.child_by_field_name("arguments"),
                ),
                "method_invocation" => {
                    let obj = node
                        .child_by_field_name("object")
                        .filter(|n| n.byte_range().len() <= 256)
                        .map(|n| node_text(n, src).trim().to_string());
                    let name = node
                        .child_by_field_name("name")
                        .filter(|n| n.byte_range().len() <= 256)
                        .map(|n| node_text(n, src).trim().to_string())
                        .unwrap_or_default();
                    let full_callee = match obj {
                        Some(o) if !o.is_empty() => format!("{}.{}", o, name),
                        _ => name,
                    };
                    (full_callee, node.child_by_field_name("arguments"))
                }
                "object_creation_expression" => (
                    node.child_by_field_name("type")
                        .filter(|n| n.byte_range().len() <= 512)
                        .map(|n| format!("new {}", node_text(n, src).trim()))
                        .unwrap_or_default(),
                    node.child_by_field_name("arguments"),
                ),
                "macro_invocation" => (
                    node.child_by_field_name("macro")
                        .filter(|n| n.byte_range().len() <= 512)
                        .map(|n| format!("{}!", node_text(n, src).trim()))
                        .unwrap_or_default(),
                    node.child_by_field_name("token_tree"),
                ),
                _ => (String::new(), None),
            };

            if callee_raw.is_empty() {
                continue;
            }
            if !seen_calls.insert((line, column, callee_raw.clone())) {
                continue;
            }

            let qualified_callee = if let Some(resolved) = alias_map.get(&callee_raw) {
                resolved.clone()
            } else if let Some((head, tail)) = callee_raw.split_once('.') {
                if let Some(resolved_head) = alias_map.get(head) {
                    format!("{}.{}", resolved_head, tail)
                } else {
                    callee_raw.clone()
                }
            } else {
                callee_raw.clone()
            };

            let raw_full = truncate_utf8(node_text(node, src), 512);
            let (args_text, args) = match args_node_opt {
                Some(n) if n.byte_range().len() <= 8192 => {
                    (node_text(n, src).to_string(), collect_arg_texts(n, src))
                }
                Some(n) => (truncate_utf8(node_text(n, src), 2048), Vec::new()),
                None => (raw_full.clone(), Vec::new()),
            };

            let mut tainted_args = Vec::new();
            for arg in &args {
                if let Some(trace) = trace_expr_taint(arg, &qualified_callee, &program.tainted_vars)
                {
                    tainted_args.push(trace);
                }
            }
            if tainted_args.is_empty() {
                if let Some(trace) =
                    trace_expr_taint(&args_text, &qualified_callee, &program.tainted_vars)
                {
                    tainted_args.push(trace);
                }
            }

            program.calls.push(AstCallSite {
                callee: callee_raw,
                qualified_callee,
                args_text,
                args,
                line,
                column,
                end_line,
                full_text: raw_full,
                tainted_args,
            });
        }
    }

    program
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_python_import_aliases_and_tracks_taint_across_lines() {
        let code = r#"
from subprocess import Popen as spawn_proc
def run_report(user_input):
    cmd = f"grep {user_input} /var/log/app.log"
    # comment: eval(x) must never count as an AST call
    spawn_proc(
        cmd,
        shell=True,
    )
"#;
        let parsed = parse_source_program(code, "python", Some("report.py"));
        assert!(parsed.ast_parsed);
        assert!(!parsed.has_syntax_errors);
        assert!(parsed.tainted_vars.contains_key("cmd"));
        let spawn = parsed
            .calls
            .iter()
            .find(|c| c.callee == "spawn_proc")
            .expect("spawn_proc call captured");
        assert_eq!(spawn.qualified_callee, "subprocess.Popen");
        assert!(!spawn.tainted_args.is_empty());
        assert!(!parsed.calls.iter().any(|c| c.callee == "eval"));
    }

    #[test]
    fn recovers_gracefully_on_malformed_python_syntax() {
        let broken = "def f(x:\n    eval(request.args['q'])\n";
        let parsed = parse_source_program(broken, "python", None);
        assert!(parsed.ast_parsed);
        assert!(parsed.has_syntax_errors);
        assert!(!parsed.parser_warnings.is_empty());
        assert!(parsed.calls.iter().any(|c| c.callee == "eval"));
    }

    #[test]
    fn distinguishes_typescript_and_configs_by_file_path() {
        assert_eq!(
            resolve_target_language(
                "const x: string = req.body.name;",
                None,
                Some("src/handler.ts")
            ),
            "typescript"
        );
        assert_eq!(
            resolve_target_language("requests==2.31.0", None, Some("requirements.txt")),
            "dependencies"
        );
        assert_eq!(
            resolve_target_language("on: push", None, Some(".github/workflows/ci.yml")),
            "cicd"
        );
    }
}
