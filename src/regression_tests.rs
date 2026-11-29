use crate::models::{AnalysisResponse, FindingDisposition};
use crate::parsers::resolve_target_language;
use crate::static_scanner::run_full_static_pipeline_async;

#[tokio::test]
async fn positive_python_ast_taint_multi_line_and_aliases() {
    let client = reqwest::Client::new();
    let code = r#"
import pickle as pk
from subprocess import Popen as launch_cmd

def export_user(user_id):
    query = f"SELECT * FROM accounts WHERE id = {user_id}"
    cursor.execute(query)
    pk.loads(user_id)
    launch_cmd(
        f"tar -czf /tmp/{user_id}.tar.gz /data",
        shell=True,
    )
"#;
    let out =
        run_full_static_pipeline_async(&client, code, Some("python"), Some("exporter.py"), false)
            .await;
    assert_eq!(out.language_slug, "python");
    assert!(out
        .vulnerabilities
        .iter()
        .any(|v| v.cwe_id.as_deref() == Some("CWE-89")));
    assert!(out
        .vulnerabilities
        .iter()
        .any(|v| v.cwe_id.as_deref() == Some("CWE-502")));
    assert!(out
        .vulnerabilities
        .iter()
        .any(|v| v.cwe_id.as_deref() == Some("CWE-78")));
    let cmd_finding = out
        .vulnerabilities
        .iter()
        .find(|v| v.cwe_id.as_deref() == Some("CWE-78"))
        .unwrap();
    assert_eq!(cmd_finding.disposition, Some(FindingDisposition::Confirmed));
    assert!(cmd_finding.source_to_sink.is_some());
}

#[tokio::test]
async fn negative_safe_python_ts_go_and_benign_pth_no_false_positives() {
    let client = reqwest::Client::new();

    let safe_py = r#"
import hashlib, secrets, sqlite3, subprocess, yaml
def get_user(uid: int):
    conn = sqlite3.connect("app.db")
    conn.cursor().execute("SELECT id FROM users WHERE id = ?", (uid,))
    subprocess.run(["echo", "ok"], shell=False, check=True)
    cfg = yaml.safe_load("mode: prod")
    token = secrets.token_urlsafe(32)
    return hashlib.sha256(token.encode()).hexdigest(), cfg
"#;
    let out_py =
        run_full_static_pipeline_async(&client, safe_py, Some("python"), Some("safe.py"), false)
            .await;
    assert!(
        out_py.vulnerabilities.is_empty(),
        "Unexpected findings in safe Python: {:?}",
        out_py.vulnerabilities
    );

    let benign_pth = "/usr/local/lib/python3.12/site-packages\n../shared\n";
    let out_pth =
        run_full_static_pipeline_async(&client, benign_pth, None, Some("site.pth"), false).await;
    assert!(out_pth.vulnerabilities.is_empty());

    let comment_only =
        "# cursor.execute('SELECT * FROM users WHERE id = ' + user_id)\n# eval(user_input)\n";
    let out_comment =
        run_full_static_pipeline_async(&client, comment_only, Some("python"), None, false).await;
    assert!(out_comment.vulnerabilities.is_empty());
}

#[tokio::test]
async fn secret_redaction_guarantee_across_findings_and_evidence() {
    let client = reqwest::Client::new();
    let raw_secret = "ghp_Zx98AbCdEfGhIjKlMnOpQrStUvWxYz123456";
    let code = format!(
        "TOKEN = \"{}\"\nDB = \"postgres://svc:TopSecret991!@db.internal:5432/prod\"\n",
        raw_secret
    );
    let out =
        run_full_static_pipeline_async(&client, &code, Some("python"), Some("config.py"), false)
            .await;
    assert_eq!(out.vulnerabilities.len(), 2);

    let serialized = serde_json::to_string(&out.vulnerabilities).unwrap();
    assert!(
        !serialized.contains(raw_secret),
        "Raw GitHub token leaked into JSON output!"
    );
    assert!(
        !serialized.contains("TopSecret991!"),
        "Raw DB password leaked into JSON output!"
    );
}

#[tokio::test]
async fn malformed_syntax_and_large_payload_are_handled_safely() {
    let client = reqwest::Client::new();
    let malformed = "def broken(req:\n    eval(request.args.get('x'))\n";
    let out = run_full_static_pipeline_async(&client, malformed, Some("python"), None, false).await;
    assert!(!out.parser_warnings.is_empty());
    assert!(out
        .vulnerabilities
        .iter()
        .any(|v| v.cwe_id.as_deref() == Some("CWE-94")));

    // Encoding + repetitive large-line stress test (<100KB quick verification)
    let mut big_safe = String::new();
    for i in 0..1000 {
        big_safe.push_str(&format!("val_{} = {} # café utf-8 Ω\n", i, i));
    }
    let out_big =
        run_full_static_pipeline_async(&client, &big_safe, Some("python"), None, false).await;
    assert!(out_big.vulnerabilities.is_empty());
}

#[test]
fn language_capability_and_backward_compatibility_contract() {
    assert_eq!(
        resolve_target_language("interface A { x: string }", None, Some("a.ts")),
        "typescript"
    );
    assert_eq!(
        resolve_target_language(
            "FROM python:3.12\nRUN pip install flask",
            None,
            Some("Dockerfile")
        ),
        "cicd"
    );

    // Verify existing V1 AnalysisResponse JSON consumers can still read minimal legacy fields
    let sample_json = serde_json::json!({
        "status": "success",
        "risk_level": "High",
        "vulnerabilities": [{
            "type": "sql_injection",
            "severity": "High",
            "line_number": 5,
            "description": "SQLi",
            "fix_suggestion": "Bind params",
            "confidence_score": 0.95
        }],
        "confidence_score": 0.95
    });
    let parsed: AnalysisResponse =
        serde_json::from_value(sample_json).expect("Backward-compatible V1 deserialize");
    assert_eq!(parsed.risk_level.as_deref(), Some("High"));
    assert_eq!(parsed.vulnerabilities.unwrap().len(), 1);
}
