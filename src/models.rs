use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[allow(dead_code)]
pub enum SeverityLevel {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[allow(dead_code)]
impl SeverityLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            SeverityLevel::Critical => "Critical",
            SeverityLevel::High => "High",
            SeverityLevel::Medium => "Medium",
            SeverityLevel::Low => "Low",
            SeverityLevel::Info => "Info",
        }
    }

    pub fn as_upper_str(&self) -> &'static str {
        match self {
            SeverityLevel::Critical => "CRITICAL",
            SeverityLevel::High => "HIGH",
            SeverityLevel::Medium => "MEDIUM",
            SeverityLevel::Low => "LOW",
            SeverityLevel::Info => "INFO",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" => SeverityLevel::Critical,
            "high" => SeverityLevel::High,
            "low" => SeverityLevel::Low,
            "info" | "informational" => SeverityLevel::Info,
            _ => SeverityLevel::Medium,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FindingDisposition {
    Confirmed,
    Probable,
    Informational,
    Suppressed,
}

impl FindingDisposition {
    pub fn as_label(&self) -> &'static str {
        match self {
            FindingDisposition::Confirmed => "Confirmed",
            FindingDisposition::Probable => "Probable",
            FindingDisposition::Informational => "Informational",
            FindingDisposition::Suppressed => "Suppressed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackMapping {
    pub technique_id: String,
    pub technique_name: String,
    pub tactic: String,
    pub description: String,
    pub relevance_explanation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adversary_behaviour: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification_status: Option<String>,
    pub mapping_confidence: f64,
    pub reference_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attack_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceToSinkTrace {
    pub source_expression: String,
    pub sink_expression: String,
    pub flow_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RiskSummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub informational: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageCapability {
    pub language: String,
    pub slug: String,
    pub priority_tier: String,
    pub parser_backend: String,
    pub ast_supported: bool,
    pub taint_tracking: bool,
    pub secrets_supported: bool,
    pub deserialization_supported: bool,
    pub dependency_manifests: Vec<String>,
    pub limitations: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanditIssue {
    pub test_name: String,
    pub issue_text: String,
    pub issue_severity: String,
    pub line_number: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_snippet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub more_info: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanErrorItem {
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanditScanResult {
    pub results: Vec<BanditIssue>,
    pub errors: Vec<ScanErrorItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vulnerability {
    #[serde(rename = "type")]
    pub vuln_type: String,
    pub severity: String,
    pub line_number: usize,
    pub description: String,
    pub fix_suggestion: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence_score: Option<f64>,
    // Extended V2 evidence-based fields (additive, backward compatible)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attack_mapping: Option<Vec<AttackMapping>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<FindingDisposition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_number: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_to_sink: Option<SourceToSinkTrace>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attack_scenario: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safe_code_example: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub references: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitations: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vulnerabilities: Option<Vec<Vulnerability>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_findings_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_findings: Option<Vec<BanditIssue>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    // Extended V2 telemetry & governance fields (additive, backward compatible)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<RiskSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_explanation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<LanguageCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advisory_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parser_warnings: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct CodeFileInput {
    pub file_path: String,
    pub content: String,
    #[serde(default)]
    pub language: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PresetSnippet {
    pub id: &'static str,
    pub name: &'static str,
    pub language: &'static str,
    pub category: &'static str,
    pub risk: &'static str,
    pub description: &'static str,
    pub code: &'static str,
}

impl PresetSnippet {
    pub fn language_badge(&self) -> &'static str {
        match self.language {
            "python" => "Python",
            "javascript" => "JS/TS",
            "typescript" => "TypeScript",
            "rust" => "Rust",
            "go" => "Go",
            "java" => "Java",
            "php" => "PHP",
            "cpp" => "C/C++",
            "dependencies" => "Manifest",
            "cicd" => "CI/CD",
            "ai-security" => "LLM/AI",
            _ => "Code",
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ExportMetadata {
    pub language: Option<String>,
    pub risk_level: Option<String>,
    pub confidence_score: Option<f64>,
    pub provider: Option<String>,
    pub total_findings: usize,
    pub timestamp: String,
    pub filter_applied: Option<String>,
    pub summary: Option<RiskSummary>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CachedAudit {
    pub audit_id: String,
    pub code: String,
    pub result: AnalysisResponse,
}
