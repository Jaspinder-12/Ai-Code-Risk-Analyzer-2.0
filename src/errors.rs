use thiserror::Error;

/// Structured errors emitted by the AI Code Risk Analyzer security engine.
#[derive(Debug, Error)]
#[allow(dead_code)]
pub enum AnalyzerError {
    #[error("Empty input provided for security analysis")]
    EmptyInput,

    #[error("Input exceeded maximum allowed size ({actual_bytes} bytes > {max_bytes} bytes)")]
    InputTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },

    #[error("Syntax parsing failed or incomplete for {language}: {reason}")]
    ParseIncomplete { language: String, reason: String },

    #[error("Malformed dependency or configuration manifest ({file_path}): {reason}")]
    ManifestParseError { file_path: String, reason: String },

    #[error("External advisory lookup failed ({source_name}): {reason}")]
    AdvisoryLookupError { source_name: String, reason: String },

    #[error("Unsupported or unrecognized target language: {0}")]
    UnsupportedLanguage(String),
}
