use serde::{Deserialize, Serialize};

/// Authoritative MITRE CWE catalog version metadata.
pub const CWE_CATALOG_VERSION: &str = "MITRE CWE v4.16 (Authoritative Reference Subset)";

/// Authoritative Common Weakness Enumeration entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CweDefinition {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub url: &'static str,
}

const CWE_CATALOG: &[CweDefinition] = &[
    CweDefinition {
        id: "CWE-22",
        name: "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        description: "The product uses external input to construct a pathname intended to identify a file or directory within a restricted parent directory without properly neutralizing '..' or symlink escapes.",
        url: "https://cwe.mitre.org/data/definitions/22.html",
    },
    CweDefinition {
        id: "CWE-78",
        name: "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        description: "The product constructs all or part of an OS command using externally-influenced input without neutralizing special elements that could modify the intended command.",
        url: "https://cwe.mitre.org/data/definitions/78.html",
    },
    CweDefinition {
        id: "CWE-79",
        name: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        description: "The product does not neutralize or incorrectly neutralizes user-controllable input before placing it into output served as a web page.",
        url: "https://cwe.mitre.org/data/definitions/79.html",
    },
    CweDefinition {
        id: "CWE-89",
        name: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        description: "The product constructs all or part of an SQL command using externally-influenced input without neutralizing special elements that could modify the SQL logic.",
        url: "https://cwe.mitre.org/data/definitions/89.html",
    },
    CweDefinition {
        id: "CWE-94",
        name: "Improper Control of Generation of Code ('Code Injection')",
        description: "The product constructs all or part of a code segment using externally-influenced input without neutralizing elements that alter syntax or control flow.",
        url: "https://cwe.mitre.org/data/definitions/94.html",
    },
    CweDefinition {
        id: "CWE-120",
        name: "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
        description: "The product copies an input buffer to an output buffer without verifying that the size of the input buffer is less than the size of the output buffer.",
        url: "https://cwe.mitre.org/data/definitions/120.html",
    },
    CweDefinition {
        id: "CWE-134",
        name: "Use of Externally-Controlled Format String",
        description: "The product uses a function that accepts a format string as an argument, where the format string originates from an external source.",
        url: "https://cwe.mitre.org/data/definitions/134.html",
    },
    CweDefinition {
        id: "CWE-200",
        name: "Exposure of Sensitive Information to an Unauthorized Actor",
        description: "The product exposes sensitive information (such as PII, secrets, or internal configuration) to an actor not explicitly authorized to have access.",
        url: "https://cwe.mitre.org/data/definitions/200.html",
    },
    CweDefinition {
        id: "CWE-250",
        name: "Execution with Unnecessary Privileges",
        description: "The product performs an operation at a privilege level higher than the minimum level required (e.g., privileged containers or unrestricted workflow permissions).",
        url: "https://cwe.mitre.org/data/definitions/250.html",
    },
    CweDefinition {
        id: "CWE-287",
        name: "Improper Authentication",
        description: "When an actor claims to have a given identity, the product does not prove or insufficiently proves that the claim is correct.",
        url: "https://cwe.mitre.org/data/definitions/287.html",
    },
    CweDefinition {
        id: "CWE-295",
        name: "Improper Certificate Validation",
        description: "The product does not validate, or incorrectly validates, a TLS/SSL certificate, allowing man-in-the-middle interception.",
        url: "https://cwe.mitre.org/data/definitions/295.html",
    },
    CweDefinition {
        id: "CWE-327",
        name: "Use of a Broken or Risky Cryptographic Algorithm",
        description: "The product uses a broken or risky cryptographic algorithm or protocol (such as DES, RC4, MD5, SHA-1, or ECB mode).",
        url: "https://cwe.mitre.org/data/definitions/327.html",
    },
    CweDefinition {
        id: "CWE-328",
        name: "Use of Weak Hash",
        description: "The product uses a hashing algorithm that produces predictable or collision-prone digests for integrity or credential verification.",
        url: "https://cwe.mitre.org/data/definitions/328.html",
    },
    CweDefinition {
        id: "CWE-330",
        name: "Use of Insufficiently Random Values",
        description: "The product uses insufficiently random numbers or values in a security context that depends on unpredictable values.",
        url: "https://cwe.mitre.org/data/definitions/330.html",
    },
    CweDefinition {
        id: "CWE-352",
        name: "Cross-Site Request Forgery (CSRF)",
        description: "The web application does not sufficiently verify whether a well-formed, valid, consistent request was intentionally provided by the user.",
        url: "https://cwe.mitre.org/data/definitions/352.html",
    },
    CweDefinition {
        id: "CWE-362",
        name: "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
        description: "The product contains a concurrent code sequence requiring temporary, exclusive access to a shared resource, including TOCTOU temporary file flaws.",
        url: "https://cwe.mitre.org/data/definitions/362.html",
    },
    CweDefinition {
        id: "CWE-377",
        name: "Insecure Temporary File",
        description: "Creating and using insecure temporary files can expose application data or enable symlink/race-condition attacks.",
        url: "https://cwe.mitre.org/data/definitions/377.html",
    },
    CweDefinition {
        id: "CWE-400",
        name: "Uncontrolled Resource Consumption",
        description: "The product does not properly control the allocation and maintenance of a limited resource, enabling denial of service.",
        url: "https://cwe.mitre.org/data/definitions/400.html",
    },
    CweDefinition {
        id: "CWE-489",
        name: "Active Debug Code",
        description: "The application is deployed with active debugging code or interactive debuggers enabled, exposing sensitive state or execution consoles.",
        url: "https://cwe.mitre.org/data/definitions/489.html",
    },
    CweDefinition {
        id: "CWE-502",
        name: "Deserialization of Untrusted Data",
        description: "The product deserializes untrusted data without sufficiently verifying that the resulting data will be valid, risking arbitrary code execution.",
        url: "https://cwe.mitre.org/data/definitions/502.html",
    },
    CweDefinition {
        id: "CWE-611",
        name: "Improper Restriction of XML External Entity Reference",
        description: "The product processes an XML document containing XML entities with URIs that resolve to external documents without disabling external entity expansion.",
        url: "https://cwe.mitre.org/data/definitions/611.html",
    },
    CweDefinition {
        id: "CWE-732",
        name: "Incorrect Permission Assignment for Critical Resource",
        description: "The product specifies permissions for a security-critical resource in a way that allows unintended actors to read or modify it.",
        url: "https://cwe.mitre.org/data/definitions/732.html",
    },
    CweDefinition {
        id: "CWE-798",
        name: "Use of Hard-coded Credentials",
        description: "The product contains hard-coded credentials, such as a password, API token, or cryptographic key, for inbound or outbound authentication.",
        url: "https://cwe.mitre.org/data/definitions/798.html",
    },
    CweDefinition {
        id: "CWE-829",
        name: "Inclusion of Functionality from Untrusted Control Sphere",
        description: "The product imports or includes executable functionality (such as unpinned third-party CI actions or untrusted packages) from outside its control sphere.",
        url: "https://cwe.mitre.org/data/definitions/829.html",
    },
    CweDefinition {
        id: "CWE-862",
        name: "Missing Authorization",
        description: "The product does not perform an authorization check when an actor attempts to access a resource or perform an action.",
        url: "https://cwe.mitre.org/data/definitions/862.html",
    },
    CweDefinition {
        id: "CWE-863",
        name: "Incorrect Authorization",
        description: "The product performs an authorization check when an actor attempts to access a resource or perform an action, but does not correctly perform the check.",
        url: "https://cwe.mitre.org/data/definitions/863.html",
    },
    CweDefinition {
        id: "CWE-918",
        name: "Server-Side Request Forgery (SSRF)",
        description: "The web server receives a URL or similar request from an upstream component and retrieves the contents without sufficiently validating the destination.",
        url: "https://cwe.mitre.org/data/definitions/918.html",
    },
    CweDefinition {
        id: "CWE-1104",
        name: "Use of Unmaintained Third Party Components",
        description: "The product relies on third-party components or unpinned dependencies with known vulnerabilities or unverified provenance.",
        url: "https://cwe.mitre.org/data/definitions/1104.html",
    },
    CweDefinition {
        id: "CWE-1321",
        name: "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
        description: "The product receives input that sets or modifies object prototype attributes such as __proto__ or constructor.prototype.",
        url: "https://cwe.mitre.org/data/definitions/1321.html",
    },
];

pub fn lookup_cwe(cwe_id: &str) -> Option<&'static CweDefinition> {
    CWE_CATALOG
        .iter()
        .find(|entry| entry.id.eq_ignore_ascii_case(cwe_id.trim()))
}

pub fn all_cwes() -> &'static [CweDefinition] {
    CWE_CATALOG
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_core_cwe_definitions() {
        for id in [
            "CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-120", "CWE-287", "CWE-327",
            "CWE-352", "CWE-362", "CWE-400", "CWE-502", "CWE-611", "CWE-732", "CWE-798", "CWE-862",
            "CWE-863", "CWE-918",
        ] {
            let def = lookup_cwe(id).unwrap_or_else(|| panic!("Missing CWE {}", id));
            assert!(def.url.starts_with("https://cwe.mitre.org/"));
        }
    }
}
