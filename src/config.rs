use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::json;

pub const FIREBASE_RUNTIME_CONFIG_FILE: &str = "firebase-applet-config.json";

pub const ALL_FIREBASE_ENV_KEYS: &[&str] = &[
    "FIREBASE_PROJECT_ID",
    "FIREBASE_API_KEY",
    "FIREBASE_APP_ID",
    "FIREBASE_AUTH_DOMAIN",
    "FIREBASE_FIRESTORE_DATABASE_ID",
    "FIREBASE_STORAGE_BUCKET",
    "FIREBASE_MESSAGING_SENDER_ID",
    "FIREBASE_OAUTH_CLIENT_ID",
    "FIREBASE_MEASUREMENT_ID",
    "FIREBASE_RECAPTCHA_SITE_KEY",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    Environment,
    FallbackFile(PathBuf),
}

impl ConfigSource {
    pub fn label(&self) -> String {
        match self {
            ConfigSource::Environment => "environment variables".to_string(),
            ConfigSource::FallbackFile(path) => format!("fallback file ({})", path.display()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigIssueKind {
    Missing,
    Placeholder,
    StrayQuotes,
    ContainsWhitespace,
    InvalidFormat,
}

impl ConfigIssueKind {
    pub fn label(self) -> &'static str {
        match self {
            ConfigIssueKind::Missing => "MISSING",
            ConfigIssueKind::Placeholder => "PLACEHOLDER",
            ConfigIssueKind::StrayQuotes => "STRAY_QUOTES",
            ConfigIssueKind::ContainsWhitespace => "WHITESPACE",
            ConfigIssueKind::InvalidFormat => "MALFORMED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigFieldIssue {
    pub key: String,
    pub kind: ConfigIssueKind,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigValidationError {
    pub source_label: String,
    pub issues: Vec<ConfigFieldIssue>,
    pub warnings: Vec<String>,
    pub fallback_checked: bool,
    pub fallback_found: bool,
}

fn to_env_var_name(key: &str) -> &str {
    match key {
        "projectId" => "FIREBASE_PROJECT_ID",
        "apiKey" => "FIREBASE_API_KEY",
        "appId" => "FIREBASE_APP_ID",
        "authDomain" => "FIREBASE_AUTH_DOMAIN",
        "firestoreDatabaseId" => "FIREBASE_FIRESTORE_DATABASE_ID",
        "storageBucket" => "FIREBASE_STORAGE_BUCKET",
        "messagingSenderId" => "FIREBASE_MESSAGING_SENDER_ID",
        "oAuthClientId" => "FIREBASE_OAUTH_CLIENT_ID",
        "measurementId" => "FIREBASE_MEASUREMENT_ID",
        "recaptchaSiteKey" => "FIREBASE_RECAPTCHA_SITE_KEY",
        other => other,
    }
}

impl fmt::Display for ConfigValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Firebase configuration validation failed (source: {}). Halting server startup.",
            self.source_label
        )?;
        for issue in &self.issues {
            writeln!(
                f,
                "  - [{}] {}: {} | Fix: {}",
                issue.kind.label(),
                issue.key,
                issue.detail,
                issue.remediation
            )?;
        }
        if self.fallback_checked && !self.fallback_found {
            writeln!(
                f,
                "  - Fallback file '{}' was also not found on disk.",
                FIREBASE_RUNTIME_CONFIG_FILE
            )?;
        }
        for warn in &self.warnings {
            writeln!(f, "  - [WARN] {}", warn)?;
        }
        let env_keys: Vec<&str> = self
            .issues
            .iter()
            .filter(|i| i.key != FIREBASE_RUNTIME_CONFIG_FILE)
            .map(|i| to_env_var_name(&i.key))
            .collect();
        if !env_keys.is_empty() {
            writeln!(
                f,
                "Provide valid, unquoted values for these keys in your .env file:"
            )?;
            for env_key in env_keys {
                writeln!(f, "  {}=<valid_value>", env_key)?;
            }
        }
        write!(
            f,
            "Action: Set valid FIREBASE_* values in .env / environment secrets (or copy firebase-applet-config.example.json -> {}) without quotes, spaces, or YOUR_* placeholders.",
            FIREBASE_RUNTIME_CONFIG_FILE
        )
    }
}

impl std::error::Error for ConfigValidationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedFirebaseConfig {
    pub project_id: String,
    pub app_id: String,
    pub api_key: String,
    pub auth_domain: String,
    pub firestore_database_id: String,
    pub storage_bucket: String,
    pub messaging_sender_id: String,
    pub measurement_id: String,
    pub oauth_client_id: String,
    pub recaptcha_site_key: String,
    pub source: ConfigSource,
    pub warnings: Vec<String>,
}

impl ValidatedFirebaseConfig {
    pub fn to_client_json_string(&self) -> Result<String, String> {
        let payload = json!({
            "projectId": self.project_id,
            "appId": self.app_id,
            "apiKey": self.api_key,
            "authDomain": self.auth_domain,
            "firestoreDatabaseId": self.firestore_database_id,
            "storageBucket": self.storage_bucket,
            "messagingSenderId": self.messaging_sender_id,
            "measurementId": self.measurement_id,
            "oAuthClientId": self.oauth_client_id,
            "recaptchaSiteKey": self.recaptcha_site_key,
        });
        serde_json::to_string(&payload).map_err(|e| e.to_string())
    }
}

fn is_placeholder_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    lower.starts_with("your_")
        || lower.starts_with("my_")
        || matches!(
            lower.as_str(),
            "remixed-project-id"
                | "placeholder"
                | "example-key"
                | "changeme"
                | "replace-me"
                | "replace_me"
                | "none"
                | "null"
                | "undefined"
        )
        || (val.starts_with('<') && val.ends_with('>'))
}

fn check_hygiene(
    key: &str,
    raw: &str,
    remediation: &str,
    issues: &mut Vec<ConfigFieldIssue>,
) -> bool {
    if raw.is_empty() {
        return false;
    }
    if raw.trim().is_empty() {
        issues.push(ConfigFieldIssue {
            key: key.to_string(),
            kind: ConfigIssueKind::ContainsWhitespace,
            detail: "value contains only whitespace".to_string(),
            remediation: remediation.to_string(),
        });
        return false;
    }
    if raw.contains('"') || raw.contains('\'') {
        issues.push(ConfigFieldIssue {
            key: key.to_string(),
            kind: ConfigIssueKind::StrayQuotes,
            detail: "contains literal quote characters (`\"` or `'`)".to_string(),
            remediation: format!("Remove surrounding or embedded quotes; {}", remediation),
        });
        return false;
    }
    if raw.chars().any(|c| c.is_whitespace()) {
        issues.push(ConfigFieldIssue {
            key: key.to_string(),
            kind: ConfigIssueKind::ContainsWhitespace,
            detail: "contains leading, trailing, or embedded whitespace".to_string(),
            remediation: format!("Trim all spaces/newlines; {}", remediation),
        });
        return false;
    }
    if is_placeholder_value(raw) {
        issues.push(ConfigFieldIssue {
            key: key.to_string(),
            kind: ConfigIssueKind::Placeholder,
            detail: "contains an unreplaced placeholder value".to_string(),
            remediation: remediation.to_string(),
        });
        return false;
    }
    true
}

fn is_valid_project_id(val: &str) -> bool {
    let bytes = val.as_bytes();
    (4..=30).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_valid_firebase_api_key(val: &str) -> bool {
    val.starts_with("AIza")
        && (35..=48).contains(&val.len())
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_firebase_app_id(val: &str) -> bool {
    let parts: Vec<&str> = val.split(':').collect();
    if parts.len() != 4 {
        return false;
    }
    let (version, sender, platform, app_hash) = (parts[0], parts[1], parts[2], parts[3]);
    version == "1"
        && (5..=20).contains(&sender.len())
        && sender.bytes().all(|b| b.is_ascii_digit())
        && matches!(platform, "web" | "ios" | "android")
        && (8..=64).contains(&app_hash.len())
        && app_hash
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_firestore_database_id(val: &str) -> bool {
    if val == "(default)" {
        return true;
    }
    let bytes = val.as_bytes();
    (4..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_valid_messaging_sender_id(val: &str) -> bool {
    (6..=20).contains(&val.len()) && val.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_domain_or_bucket(val: &str) -> bool {
    !val.contains("://")
        && val.contains('.')
        && !val.starts_with('.')
        && !val.ends_with('.')
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn is_valid_oauth_client_id(val: &str) -> bool {
    val.ends_with(".apps.googleusercontent.com")
        && val.len() > ".apps.googleusercontent.com".len() + 6
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn is_valid_measurement_id(val: &str) -> bool {
    val.starts_with("G-")
        && val.len() >= 8
        && val[2..]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_valid_recaptcha_site_key(val: &str) -> bool {
    (20..=80).contains(&val.len())
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn validate_required_field(
    key: &str,
    raw: Option<String>,
    format_check: fn(&str) -> bool,
    format_detail: &str,
    remediation: &str,
    issues: &mut Vec<ConfigFieldIssue>,
) -> Option<String> {
    match raw {
        None => {
            issues.push(ConfigFieldIssue {
                key: key.to_string(),
                kind: ConfigIssueKind::Missing,
                detail: "required environment/config key is missing".to_string(),
                remediation: remediation.to_string(),
            });
            None
        }
        Some(v) if v.is_empty() => {
            issues.push(ConfigFieldIssue {
                key: key.to_string(),
                kind: ConfigIssueKind::Missing,
                detail: "required environment/config key is empty".to_string(),
                remediation: remediation.to_string(),
            });
            None
        }
        Some(v) => {
            if !check_hygiene(key, &v, remediation, issues) {
                return None;
            }
            if !format_check(&v) {
                issues.push(ConfigFieldIssue {
                    key: key.to_string(),
                    kind: ConfigIssueKind::InvalidFormat,
                    detail: format_detail.to_string(),
                    remediation: remediation.to_string(),
                });
                return None;
            }
            Some(v)
        }
    }
}

struct ValidationAccumulator {
    issues: Vec<ConfigFieldIssue>,
    warnings: Vec<String>,
}

fn validate_optional_field(
    key: &str,
    raw: Option<String>,
    format_check: fn(&str) -> bool,
    format_detail: &str,
    remediation: &str,
    unset_warning: Option<&str>,
    acc: &mut ValidationAccumulator,
) -> String {
    match raw {
        None => {
            if let Some(w) = unset_warning {
                acc.warnings.push(w.to_string());
            }
            String::new()
        }
        Some(v) if v.is_empty() => {
            if let Some(w) = unset_warning {
                acc.warnings.push(w.to_string());
            }
            String::new()
        }
        Some(v) => {
            if !check_hygiene(key, &v, remediation, &mut acc.issues) {
                return String::new();
            }
            if !format_check(&v) {
                acc.issues.push(ConfigFieldIssue {
                    key: key.to_string(),
                    kind: ConfigIssueKind::InvalidFormat,
                    detail: format_detail.to_string(),
                    remediation: remediation.to_string(),
                });
                return String::new();
            }
            v
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_field_collection(
    project_id_raw: Option<String>,
    api_key_raw: Option<String>,
    app_id_raw: Option<String>,
    auth_domain_raw: Option<String>,
    firestore_db_raw: Option<String>,
    storage_bucket_raw: Option<String>,
    messaging_sender_raw: Option<String>,
    oauth_client_raw: Option<String>,
    measurement_id_raw: Option<String>,
    recaptcha_raw: Option<String>,
    key_names: [&str; 10],
    source: ConfigSource,
    fallback_checked: bool,
    fallback_found: bool,
) -> Result<ValidatedFirebaseConfig, ConfigValidationError> {
    let mut acc = ValidationAccumulator {
        issues: Vec::new(),
        warnings: Vec::new(),
    };

    let project_id = validate_required_field(
        key_names[0],
        project_id_raw,
        is_valid_project_id,
        "must be 4-30 lowercase alphanumeric characters or hyphens starting with a letter",
        "Set your Firebase project ID slug (e.g. my-firebase-project)",
        &mut acc.issues,
    );

    let api_key = validate_required_field(
        key_names[1],
        api_key_raw,
        is_valid_firebase_api_key,
        "must be a valid Firebase web API key starting with 'AIza' (35-48 URL-safe characters)",
        "Set your Firebase Web API key from Project Settings",
        &mut acc.issues,
    );

    let app_id = validate_required_field(
        key_names[2],
        app_id_raw,
        is_valid_firebase_app_id,
        "must match Firebase App ID format '1:<digits>:web:<id>'",
        "Set your Firebase App ID from Project Settings",
        &mut acc.issues,
    );

    let auth_domain = validate_optional_field(
        key_names[3],
        auth_domain_raw,
        is_valid_domain_or_bucket,
        "must be a valid hostname (no protocol scheme) such as '<project>.firebaseapp.com'",
        "Omit to derive '<projectId>.firebaseapp.com' or supply a valid auth domain",
        None,
        &mut acc,
    );

    let (normalized_firestore_db_raw, firestore_quote_warning) = match firestore_db_raw {
        Some(raw)
            if raw.starts_with("ai-studio-")
                && raw.ends_with('"')
                && raw.matches('"').count() == 1
                && !raw.contains('\'')
                && !raw.chars().any(|c| c.is_whitespace()) =>
        {
            let trimmed = raw.trim_end_matches('"').to_string();
            (
                Some(trimmed),
                Some(format!(
                    "{} contained an unmatched trailing platform quote; normalized for Firestore compatibility",
                    key_names[4]
                )),
            )
        }
        other => (other, None),
    };
    if let Some(warn) = firestore_quote_warning {
        acc.warnings.push(warn);
    }

    let firestore_database_id = validate_required_field(
        key_names[4],
        normalized_firestore_db_raw,
        is_valid_firestore_database_id,
        "must be '(default)' or a valid 4-63 character lowercase alphanumeric/hyphen database ID",
        "Set your Firestore database ID or '(default)'",
        &mut acc.issues,
    );

    let storage_bucket = validate_optional_field(
        key_names[5],
        storage_bucket_raw,
        is_valid_domain_or_bucket,
        "must be a valid storage bucket hostname (no 'gs://' prefix)",
        "Omit to derive '<projectId>.firebasestorage.app' or supply a valid bucket hostname",
        None,
        &mut acc,
    );

    let messaging_sender_id = validate_required_field(
        key_names[6],
        messaging_sender_raw,
        is_valid_messaging_sender_id,
        "must be a 6-20 digit numeric Firebase Cloud Messaging sender ID",
        "Set the numeric Messaging Sender ID from Firebase Project Settings",
        &mut acc.issues,
    );

    let oauth_client_id = validate_optional_field(
        key_names[7],
        oauth_client_raw,
        is_valid_oauth_client_id,
        "must be a valid Google OAuth client ID ending in '.apps.googleusercontent.com'",
        "Leave unset/empty if not using a custom OAuth Web Client ID, or provide '<id>.apps.googleusercontent.com'",
        Some("FIREBASE_OAUTH_CLIENT_ID is unset; oAuthClientId will default to empty in /firebase-applet-config.json"),
        &mut acc,
    );

    let measurement_id = validate_optional_field(
        key_names[8],
        measurement_id_raw,
        is_valid_measurement_id,
        "must match Google Analytics measurement ID format 'G-XXXXXXXXXX'",
        "Leave unset/empty or provide a valid 'G-...' measurement ID",
        None,
        &mut acc,
    );

    let recaptcha_site_key = validate_optional_field(
        key_names[9],
        recaptcha_raw,
        is_valid_recaptcha_site_key,
        "must be a 20-80 character URL-safe reCAPTCHA site key",
        "Leave unset/empty or provide a valid reCAPTCHA site key",
        None,
        &mut acc,
    );

    if !acc.issues.is_empty() {
        return Err(ConfigValidationError {
            source_label: source.label(),
            issues: acc.issues,
            warnings: acc.warnings,
            fallback_checked,
            fallback_found,
        });
    }

    let resolved_project_id = project_id.expect("project_id validated");
    let resolved_auth_domain = if auth_domain.is_empty() {
        format!("{}.firebaseapp.com", resolved_project_id)
    } else {
        auth_domain
    };
    let resolved_storage_bucket = if storage_bucket.is_empty() {
        format!("{}.firebasestorage.app", resolved_project_id)
    } else {
        storage_bucket
    };

    Ok(ValidatedFirebaseConfig {
        project_id: resolved_project_id,
        app_id: app_id.expect("app_id validated"),
        api_key: api_key.expect("api_key validated"),
        auth_domain: resolved_auth_domain,
        firestore_database_id: firestore_database_id.expect("firestore_database_id validated"),
        storage_bucket: resolved_storage_bucket,
        messaging_sender_id: messaging_sender_id.expect("messaging_sender_id validated"),
        measurement_id,
        oauth_client_id,
        recaptcha_site_key,
        source,
        warnings: acc.warnings,
    })
}

pub fn validate_firebase_config_json_str(
    raw: &str,
    fallback_path: &Path,
) -> Result<ValidatedFirebaseConfig, ConfigValidationError> {
    let parsed: serde_json::Value =
        serde_json::from_str(raw).map_err(|err| ConfigValidationError {
            source_label: format!("fallback file ({})", fallback_path.display()),
            issues: vec![ConfigFieldIssue {
                key: FIREBASE_RUNTIME_CONFIG_FILE.to_string(),
                kind: ConfigIssueKind::InvalidFormat,
                detail: format!("invalid JSON syntax ({})", err),
                remediation: format!(
                    "Fix JSON formatting in {} or regenerate it from firebase-applet-config.example.json",
                    fallback_path.display()
                ),
            }],
            warnings: Vec::new(),
            fallback_checked: true,
            fallback_found: true,
        })?;

    let Some(obj) = parsed.as_object() else {
        return Err(ConfigValidationError {
            source_label: format!("fallback file ({})", fallback_path.display()),
            issues: vec![ConfigFieldIssue {
                key: FIREBASE_RUNTIME_CONFIG_FILE.to_string(),
                kind: ConfigIssueKind::InvalidFormat,
                detail: "top-level JSON value must be an object".to_string(),
                remediation: "Ensure firebase-applet-config.json contains a JSON object"
                    .to_string(),
            }],
            warnings: Vec::new(),
            fallback_checked: true,
            fallback_found: true,
        });
    };

    let get_str_field = |field: &str| -> Option<String> {
        obj.get(field).map(|val| match val {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => String::new(),
            other => other.to_string(),
        })
    };

    validate_field_collection(
        get_str_field("projectId"),
        get_str_field("apiKey"),
        get_str_field("appId"),
        get_str_field("authDomain"),
        get_str_field("firestoreDatabaseId"),
        get_str_field("storageBucket"),
        get_str_field("messagingSenderId"),
        get_str_field("oAuthClientId"),
        get_str_field("measurementId"),
        get_str_field("recaptchaSiteKey"),
        [
            "projectId",
            "apiKey",
            "appId",
            "authDomain",
            "firestoreDatabaseId",
            "storageBucket",
            "messagingSenderId",
            "oAuthClientId",
            "measurementId",
            "recaptchaSiteKey",
        ],
        ConfigSource::FallbackFile(fallback_path.to_path_buf()),
        true,
        true,
    )
}

pub fn validate_firebase_config_with<F>(
    mut lookup: F,
    fallback_json: Option<&str>,
    fallback_path: &Path,
) -> Result<ValidatedFirebaseConfig, ConfigValidationError>
where
    F: FnMut(&str) -> Option<String>,
{
    let env_values: Vec<Option<String>> = ALL_FIREBASE_ENV_KEYS.iter().map(|k| lookup(k)).collect();

    let any_env_set = env_values
        .iter()
        .any(|opt| matches!(opt, Some(v) if !v.is_empty()));

    if !any_env_set {
        if let Some(raw_json) = fallback_json {
            return validate_firebase_config_json_str(raw_json, fallback_path);
        }
    }

    validate_field_collection(
        env_values[0].clone(),
        env_values[1].clone(),
        env_values[2].clone(),
        env_values[3].clone(),
        env_values[4].clone(),
        env_values[5].clone(),
        env_values[6].clone(),
        env_values[7].clone(),
        env_values[8].clone(),
        env_values[9].clone(),
        [
            "FIREBASE_PROJECT_ID",
            "FIREBASE_API_KEY",
            "FIREBASE_APP_ID",
            "FIREBASE_AUTH_DOMAIN",
            "FIREBASE_FIRESTORE_DATABASE_ID",
            "FIREBASE_STORAGE_BUCKET",
            "FIREBASE_MESSAGING_SENDER_ID",
            "FIREBASE_OAUTH_CLIENT_ID",
            "FIREBASE_MEASUREMENT_ID",
            "FIREBASE_RECAPTCHA_SITE_KEY",
        ],
        ConfigSource::Environment,
        !any_env_set,
        fallback_json.is_some(),
    )
}

pub fn validate_firebase_config() -> Result<ValidatedFirebaseConfig, ConfigValidationError> {
    let fallback_path = Path::new(FIREBASE_RUNTIME_CONFIG_FILE);
    let fallback_json = std::fs::read_to_string(fallback_path).ok();
    validate_firebase_config_with(
        |key| std::env::var(key).ok(),
        fallback_json.as_deref(),
        fallback_path,
    )
}

pub fn resolve_client_config_json() -> Option<String> {
    validate_firebase_config()
        .ok()
        .and_then(|cfg| cfg.to_client_json_string().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn synthetic_api_key() -> String {
        format!("{}{}", "AIza", "SyDemoValidFormatKey000000000000000")
    }

    fn valid_env_map() -> HashMap<&'static str, String> {
        let mut map = HashMap::new();
        map.insert("FIREBASE_PROJECT_ID", "demo-security-project".to_string());
        map.insert("FIREBASE_API_KEY", synthetic_api_key());
        map.insert(
            "FIREBASE_APP_ID",
            "1:522896267186:web:abcdef1234567890".to_string(),
        );
        map.insert(
            "FIREBASE_FIRESTORE_DATABASE_ID",
            "ai-studio-demo-db-01".to_string(),
        );
        map.insert("FIREBASE_MESSAGING_SENDER_ID", "522896267186".to_string());
        map
    }

    #[test]
    fn accepts_valid_core_firebase_env_and_warns_on_unset_oauth_client() {
        let vars = valid_env_map();
        let cfg = validate_firebase_config_with(
            |k| vars.get(k).cloned(),
            None,
            Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect("valid core env should pass");

        assert_eq!(cfg.project_id, "demo-security-project");
        assert_eq!(cfg.auth_domain, "demo-security-project.firebaseapp.com");
        assert_eq!(
            cfg.storage_bucket,
            "demo-security-project.firebasestorage.app"
        );
        assert!(cfg.oauth_client_id.is_empty());
        assert!(cfg
            .warnings
            .iter()
            .any(|w| w.contains("FIREBASE_OAUTH_CLIENT_ID")));

        let json_str = cfg.to_client_json_string().expect("json serializes");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert_eq!(parsed["projectId"], "demo-security-project");
        assert_eq!(parsed["messagingSenderId"], "522896267186");
    }

    #[test]
    fn rejects_missing_required_keys_with_exact_key_names() {
        let mut vars = HashMap::new();
        vars.insert("FIREBASE_PROJECT_ID", "demo-security-project".to_string());

        let err = validate_firebase_config_with(
            |k| vars.get(k).cloned(),
            None,
            Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect_err("missing required keys must fail");

        let missing_keys: Vec<&str> = err.issues.iter().map(|i| i.key.as_str()).collect();
        assert!(missing_keys.contains(&"FIREBASE_API_KEY"));
        assert!(missing_keys.contains(&"FIREBASE_APP_ID"));
        assert!(missing_keys.contains(&"FIREBASE_FIRESTORE_DATABASE_ID"));
        assert!(missing_keys.contains(&"FIREBASE_MESSAGING_SENDER_ID"));
        assert!(!missing_keys.contains(&"FIREBASE_PROJECT_ID"));

        let rendered = err.to_string();
        assert!(rendered.contains("FIREBASE_API_KEY"));
        assert!(rendered.contains("MISSING"));
    }

    #[test]
    fn rejects_quotes_whitespace_placeholders_and_malformed_formats_without_leaking_secrets() {
        let mut vars = valid_env_map();
        let bad_api_key = format!("\"{}\"", synthetic_api_key());
        vars.insert("FIREBASE_API_KEY", bad_api_key.clone());
        vars.insert(
            "FIREBASE_PROJECT_ID",
            "YOUR_FIREBASE_PROJECT_ID".to_string(),
        );
        vars.insert("FIREBASE_APP_ID", "bad-app-id".to_string());
        vars.insert("FIREBASE_MESSAGING_SENDER_ID", "abc123 ".to_string());
        vars.insert(
            "FIREBASE_OAUTH_CLIENT_ID",
            "not-a-google-oauth-client".to_string(),
        );

        let err = validate_firebase_config_with(
            |k| vars.get(k).cloned(),
            None,
            Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect_err("malformed fields must fail");

        let by_key: HashMap<&str, ConfigIssueKind> = err
            .issues
            .iter()
            .map(|i| (i.key.as_str(), i.kind))
            .collect();

        assert_eq!(
            by_key.get("FIREBASE_API_KEY"),
            Some(&ConfigIssueKind::StrayQuotes)
        );
        assert_eq!(
            by_key.get("FIREBASE_PROJECT_ID"),
            Some(&ConfigIssueKind::Placeholder)
        );
        assert_eq!(
            by_key.get("FIREBASE_APP_ID"),
            Some(&ConfigIssueKind::InvalidFormat)
        );
        assert_eq!(
            by_key.get("FIREBASE_MESSAGING_SENDER_ID"),
            Some(&ConfigIssueKind::ContainsWhitespace)
        );
        assert_eq!(
            by_key.get("FIREBASE_OAUTH_CLIENT_ID"),
            Some(&ConfigIssueKind::InvalidFormat)
        );

        let rendered = err.to_string();
        assert!(!rendered.contains("SyDemoValidFormatKey"));
        assert!(!rendered.contains(&bad_api_key));
    }

    #[test]
    fn allows_valid_fallback_json_when_env_unset_but_rejects_malformed_env_even_if_file_exists() {
        let valid_json = format!(
            r#"{{
              "projectId": "demo-security-project",
              "apiKey": "{}",
              "appId": "1:522896267186:web:abcdef1234567890",
              "firestoreDatabaseId": "(default)",
              "messagingSenderId": "522896267186"
            }}"#,
            synthetic_api_key()
        );

        let cfg = validate_firebase_config_with(
            |_| None,
            Some(&valid_json),
            Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect("fallback json should pass when env is unset");
        assert!(matches!(cfg.source, ConfigSource::FallbackFile(_)));

        let mut bad_env = HashMap::new();
        bad_env.insert(
            "FIREBASE_PROJECT_ID",
            "YOUR_FIREBASE_PROJECT_ID".to_string(),
        );
        let err = validate_firebase_config_with(
            |k| bad_env.get(k).cloned(),
            Some(&valid_json),
            Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect_err("malformed env must not be masked by fallback file");
        assert!(err
            .issues
            .iter()
            .any(|i| i.key == "FIREBASE_PROJECT_ID" && i.kind == ConfigIssueKind::Placeholder));
    }

    #[test]
    fn rejects_invalid_fallback_json_placeholders() {
        let placeholder_json =
            r#"{"projectId":"YOUR_FIREBASE_PROJECT_ID","apiKey":"YOUR_FIREBASE_API_KEY"}"#;
        let err = validate_firebase_config_with(
            |_| None,
            Some(placeholder_json),
            Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect_err("placeholder json must fail");
        assert!(err
            .issues
            .iter()
            .any(|i| i.key == "projectId" && i.kind == ConfigIssueKind::Placeholder));
    }

    #[test]
    fn error_display_lists_exact_dotenv_variables_to_provide() {
        let vars = HashMap::<&str, String>::new();
        let err = validate_firebase_config_with(
            |k| vars.get(k).cloned(),
            None,
            Path::new(FIREBASE_RUNTIME_CONFIG_FILE),
        )
        .expect_err("empty env must fail");
        let rendered = err.to_string();
        assert!(
            rendered.contains("Provide valid, unquoted values for these keys in your .env file:")
        );
        assert!(rendered.contains("FIREBASE_PROJECT_ID=<valid_value>"));
        assert!(rendered.contains("FIREBASE_API_KEY=<valid_value>"));
        assert!(rendered.contains("FIREBASE_APP_ID=<valid_value>"));
        assert!(rendered.contains("FIREBASE_FIRESTORE_DATABASE_ID=<valid_value>"));
        assert!(rendered.contains("FIREBASE_MESSAGING_SENDER_ID=<valid_value>"));
    }
}
