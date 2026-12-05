use crate::config::FIREBASE_RUNTIME_CONFIG_FILE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortResolution {
    pub port: u16,
    pub source: &'static str,
    pub raw_invalid: Option<String>,
}

pub fn clean_env_value(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

pub fn clean_env_var(key: &str) -> Option<String> {
    std::env::var(key).ok().and_then(|v| clean_env_value(&v))
}

#[cfg(test)]
pub fn resolve_port_from_str(raw: Option<&str>) -> PortResolution {
    match raw.and_then(clean_env_value) {
        Some(val) => match val.parse::<u16>() {
            Ok(p) if p > 0 => PortResolution {
                port: p,
                source: "PORT env",
                raw_invalid: None,
            },
            _ => PortResolution {
                port: 3000,
                source: "default 3000 (invalid PORT fallback)",
                raw_invalid: Some(val),
            },
        },
        None => PortResolution {
            port: 3000,
            source: "default 3000 (PORT unset)",
            raw_invalid: None,
        },
    }
}

pub fn resolve_server_port_with(
    port_raw: Option<&str>,
    default_app_port_raw: Option<&str>,
    nginx_port_raw: Option<&str>,
) -> PortResolution {
    let nginx_port = nginx_port_raw
        .and_then(clean_env_value)
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p > 0);
    let default_app_port = default_app_port_raw
        .and_then(clean_env_value)
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p > 0 && Some(p) != nginx_port)
        .unwrap_or(3000);

    match port_raw.and_then(clean_env_value) {
        Some(val) => match val.parse::<u16>() {
            Ok(p) if p > 0 && Some(p) == nginx_port => PortResolution {
                port: default_app_port,
                source: "DEFAULT_APP_PORT fallback (PORT matches NGINX_PORT proxy)",
                raw_invalid: None,
            },
            Ok(p) if p > 0 => PortResolution {
                port: p,
                source: "PORT env",
                raw_invalid: None,
            },
            _ => PortResolution {
                port: default_app_port,
                source: "default 3000 (invalid PORT fallback)",
                raw_invalid: Some(val),
            },
        },
        None => PortResolution {
            port: default_app_port,
            source: "default 3000 (PORT unset)",
            raw_invalid: None,
        },
    }
}

pub fn resolve_server_port() -> PortResolution {
    resolve_server_port_with(
        std::env::var("PORT").ok().as_deref(),
        std::env::var("DEFAULT_APP_PORT").ok().as_deref(),
        std::env::var("NGINX_PORT").ok().as_deref(),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvVarStatus {
    Present { len: usize },
    Placeholder,
    MissingOrEmpty,
}

impl EnvVarStatus {
    pub fn label(self) -> &'static str {
        match self {
            EnvVarStatus::Present { .. } => "loaded",
            EnvVarStatus::Placeholder => "placeholder",
            EnvVarStatus::MissingOrEmpty => "missing",
        }
    }

    pub fn is_loaded(self) -> bool {
        matches!(self, EnvVarStatus::Present { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeEnvAudit {
    pub gemini_api_key: EnvVarStatus,
    pub firebase_project_id: EnvVarStatus,
    pub firebase_api_key: EnvVarStatus,
    pub firebase_app_id: EnvVarStatus,
    pub firebase_firestore_database_id: EnvVarStatus,
    pub firebase_messaging_sender_id: EnvVarStatus,
    pub firebase_oauth_client_id: EnvVarStatus,
    pub firebase_json_file_exists: bool,
}

impl RuntimeEnvAudit {
    pub fn firebase_env_ready(&self) -> bool {
        self.firebase_project_id.is_loaded() && self.firebase_api_key.is_loaded()
    }

    pub fn summary_line(&self) -> String {
        format!(
            "GEMINI_API_KEY={} FIREBASE_PROJECT_ID={} FIREBASE_API_KEY={} FIREBASE_APP_ID={} FIREBASE_FIRESTORE_DATABASE_ID={} FIREBASE_MESSAGING_SENDER_ID={} FIREBASE_OAUTH_CLIENT_ID={} firebase_json_fallback={}",
            self.gemini_api_key.label(),
            self.firebase_project_id.label(),
            self.firebase_api_key.label(),
            self.firebase_app_id.label(),
            self.firebase_firestore_database_id.label(),
            self.firebase_messaging_sender_id.label(),
            self.firebase_oauth_client_id.label(),
            self.firebase_json_file_exists,
        )
    }
}

fn classify_env_status(val: Option<String>, placeholders: &[&str]) -> EnvVarStatus {
    match val {
        None => EnvVarStatus::MissingOrEmpty,
        Some(v) => {
            let trimmed = v.trim();
            if trimmed.is_empty()
                || placeholders.iter().any(|p| trimmed.eq_ignore_ascii_case(p))
                || trimmed.starts_with("YOUR_")
            {
                EnvVarStatus::Placeholder
            } else {
                EnvVarStatus::Present { len: trimmed.len() }
            }
        }
    }
}

pub fn evaluate_runtime_env_audit_with<F>(
    mut lookup: F,
    firebase_json_file_exists: bool,
) -> RuntimeEnvAudit
where
    F: FnMut(&str) -> Option<String>,
{
    let gemini = lookup("GEMINI_API_KEY").or_else(|| lookup("GOOGLE_API_KEY"));
    RuntimeEnvAudit {
        gemini_api_key: classify_env_status(
            gemini,
            &["MY_GEMINI_API_KEY", "YOUR_GEMINI_API_KEY", "PLACEHOLDER"],
        ),
        firebase_project_id: classify_env_status(
            lookup("FIREBASE_PROJECT_ID"),
            &["YOUR_FIREBASE_PROJECT_ID", "remixed-project-id"],
        ),
        firebase_api_key: classify_env_status(
            lookup("FIREBASE_API_KEY"),
            &["YOUR_FIREBASE_API_KEY", "MY_FIREBASE_API_KEY"],
        ),
        firebase_app_id: classify_env_status(lookup("FIREBASE_APP_ID"), &["YOUR_FIREBASE_APP_ID"]),
        firebase_firestore_database_id: classify_env_status(
            lookup("FIREBASE_FIRESTORE_DATABASE_ID"),
            &["YOUR_FIREBASE_FIRESTORE_DATABASE_ID"],
        ),
        firebase_messaging_sender_id: classify_env_status(
            lookup("FIREBASE_MESSAGING_SENDER_ID"),
            &["YOUR_FIREBASE_MESSAGING_SENDER_ID"],
        ),
        firebase_oauth_client_id: classify_env_status(
            lookup("FIREBASE_OAUTH_CLIENT_ID"),
            &["YOUR_FIREBASE_OAUTH_CLIENT_ID"],
        ),
        firebase_json_file_exists,
    }
}

pub fn evaluate_runtime_env_audit() -> RuntimeEnvAudit {
    let json_exists = std::path::Path::new(FIREBASE_RUNTIME_CONFIG_FILE).exists();
    evaluate_runtime_env_audit_with(clean_env_var, json_exists)
}

pub fn log_startup_diagnostics(
    dotenv_status: &str,
    port_res: &PortResolution,
    env_audit: &RuntimeEnvAudit,
) {
    tracing::info!(
        dotenv = %dotenv_status,
        port = port_res.port,
        port_source = %port_res.source,
        runtime_env = %env_audit.summary_line(),
        "Startup runtime & environment diagnostics"
    );

    if let Some(ref invalid_port) = port_res.raw_invalid {
        tracing::warn!(
            raw_port = %invalid_port,
            fallback_port = port_res.port,
            "Invalid PORT environment variable value; falling back to default port"
        );
    }

    if !env_audit.gemini_api_key.is_loaded() {
        tracing::warn!(
            status = %env_audit.gemini_api_key.label(),
            "GEMINI_API_KEY / GOOGLE_API_KEY is not configured; running in deterministic Rust static analysis mode"
        );
    }

    if !env_audit.firebase_messaging_sender_id.is_loaded() {
        tracing::warn!(
            status = %env_audit.firebase_messaging_sender_id.label(),
            "FIREBASE_MESSAGING_SENDER_ID is not present at runtime; Firebase config will omit messagingSenderId"
        );
    } else {
        tracing::info!("FIREBASE_MESSAGING_SENDER_ID verified at runtime");
    }

    if !env_audit.firebase_oauth_client_id.is_loaded() {
        tracing::warn!(
            status = %env_audit.firebase_oauth_client_id.label(),
            "FIREBASE_OAUTH_CLIENT_ID is not present at runtime; Firebase config will omit oAuthClientId"
        );
    } else {
        tracing::info!("FIREBASE_OAUTH_CLIENT_ID verified at runtime");
    }

    if !env_audit.firebase_env_ready() && !env_audit.firebase_json_file_exists {
        tracing::warn!(
            "Firebase runtime config unavailable (missing FIREBASE_PROJECT_ID / FIREBASE_API_KEY and no {} fallback); /firebase-applet-config.json will return 404",
            FIREBASE_RUNTIME_CONFIG_FILE
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    #[test]
    fn runtime_firebase_config_rejects_placeholders_and_accepts_valid_json() {
        let fallback_path = std::path::Path::new(FIREBASE_RUNTIME_CONFIG_FILE);
        let placeholder =
            r#"{"projectId":"YOUR_FIREBASE_PROJECT_ID","apiKey":"YOUR_FIREBASE_API_KEY"}"#;
        assert!(config::validate_firebase_config_json_str(placeholder, fallback_path).is_err());

        let remixed = r#"{"projectId":"remixed-project-id","apiKey":"example-key"}"#;
        assert!(config::validate_firebase_config_json_str(remixed, fallback_path).is_err());

        let synthetic_key = format!("{}{}", "AIza", "SyDemoValidFormatKey000000000000000");
        let valid = format!(
            r#"{{"projectId":"demo-project","apiKey":"{}","appId":"1:522896267186:web:abcdef1234567890","firestoreDatabaseId":"(default)","messagingSenderId":"522896267186"}}"#,
            synthetic_key
        );
        assert!(config::validate_firebase_config_json_str(&valid, fallback_path).is_ok());
    }

    #[test]
    fn firebase_boot_validator_rejects_stray_quotes_and_reports_exact_keys() {
        let mut vars = std::collections::HashMap::new();
        let quoted_key = format!("\"{}{}\"", "AIza", "SyDemoValidFormatKey000000000000000");
        vars.insert("FIREBASE_PROJECT_ID", "demo-proj\"".to_string());
        vars.insert("FIREBASE_API_KEY", quoted_key);
        vars.insert(
            "FIREBASE_APP_ID",
            "1:522896267186:web:abcdef1234567890".to_string(),
        );
        vars.insert("FIREBASE_FIRESTORE_DATABASE_ID", "db-123\"".to_string());
        vars.insert("FIREBASE_MESSAGING_SENDER_ID", "522896267186".to_string());

        let err = config::validate_firebase_config_with(
            |k| vars.get(k).cloned(),
            None,
            std::path::Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect_err("stray quotes must fail strict boot validation");

        let rendered = err.to_string();
        assert!(rendered.contains("FIREBASE_PROJECT_ID"));
        assert!(rendered.contains("FIREBASE_API_KEY"));
        assert!(rendered.contains("FIREBASE_FIRESTORE_DATABASE_ID"));
        assert!(rendered.contains("STRAY_QUOTES"));
    }

    #[test]
    fn resolve_port_diagnostics_handles_valid_missing_and_invalid() {
        let missing = resolve_port_from_str(None);
        assert_eq!(missing.port, 3000);
        assert_eq!(missing.raw_invalid, None);

        let valid = resolve_port_from_str(Some("8081"));
        assert_eq!(valid.port, 8081);
        assert_eq!(valid.source, "PORT env");

        let zero = resolve_port_from_str(Some("0"));
        assert_eq!(zero.port, 3000);
        assert_eq!(zero.raw_invalid.as_deref(), Some("0"));

        let bad = resolve_port_from_str(Some("not-a-port"));
        assert_eq!(bad.port, 3000);
        assert_eq!(bad.raw_invalid.as_deref(), Some("not-a-port"));

        let proxy_collision = resolve_server_port_with(Some("8080"), Some("3000"), Some("8080"));
        assert_eq!(proxy_collision.port, 3000);
        assert_eq!(proxy_collision.raw_invalid, None);

        let standalone_cloud_run = resolve_server_port_with(Some("8080"), None, None);
        assert_eq!(standalone_cloud_run.port, 8080);
        assert_eq!(standalone_cloud_run.source, "PORT env");
    }

    #[test]
    fn runtime_env_audit_reports_firebase_messaging_and_oauth_without_leaking_secrets() {
        let mut vars = std::collections::HashMap::new();
        vars.insert("GEMINI_API_KEY", "secret-gemini-value-999");
        vars.insert("FIREBASE_PROJECT_ID", "demo-project");
        vars.insert("FIREBASE_API_KEY", "secret-firebase-key-888");
        vars.insert("FIREBASE_MESSAGING_SENDER_ID", "522896267186");

        let audit =
            evaluate_runtime_env_audit_with(|key| vars.get(key).map(|v| (*v).to_string()), false);

        assert!(audit.gemini_api_key.is_loaded());
        assert!(audit.firebase_env_ready());
        assert!(audit.firebase_messaging_sender_id.is_loaded());
        assert_eq!(audit.firebase_oauth_client_id, EnvVarStatus::MissingOrEmpty);

        let summary = audit.summary_line();
        assert!(summary.contains("FIREBASE_MESSAGING_SENDER_ID=loaded"));
        assert!(summary.contains("FIREBASE_OAUTH_CLIENT_ID=missing"));
        assert!(!summary.contains("secret-gemini-value-999"));
        assert!(!summary.contains("secret-firebase-key-888"));
        assert!(!summary.contains("522896267186"));
    }
}
