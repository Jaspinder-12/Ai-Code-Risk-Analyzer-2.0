use crate::models::{LanguageCapability, SeverityLevel};

pub const RULE_REGISTRY_VERSION: &str = "2026.11-v2.0";

#[derive(Debug, Clone)]
pub struct VulnerabilityRule {
    pub rule_id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub cwe_id: &'static str,
    pub default_severity: SeverityLevel,
    pub default_confidence: f64,
    pub attack_technique_id: Option<&'static str>,
    pub attack_relevance: &'static str,
    pub remediation: &'static str,
    pub safe_code_example: &'static str,
    pub impact: &'static str,
    pub limitations: &'static str,
}

const RULE_CATALOG: &[VulnerabilityRule] = &[
    VulnerabilityRule {
        rule_id: "ACR-INJ-001",
        name: "SQL Injection via Dynamic Query Construction",
        category: "Injection",
        cwe_id: "CWE-89",
        default_severity: SeverityLevel::High,
        default_confidence: 0.94,
        attack_technique_id: Some("T1190"),
        attack_relevance: "Public or service endpoints building SQL queries via string interpolation/concatenation allow attackers to alter query logic.",
        remediation: "Use parameterized prepared statements or ORM bind parameters instead of f-strings, format!(), fmt.Sprintf(), or string concatenation.",
        safe_code_example: "cursor.execute(\"SELECT id, email FROM users WHERE id = ?\", (user_id,))",
        impact: "Unauthorized database read, modification, privilege escalation, or schema dump.",
        limitations: "Static intra-procedural check cannot prove runtime ORM escaping wrappers across external modules.",
    },
    VulnerabilityRule {
        rule_id: "ACR-CMD-001",
        name: "OS Command Injection / Unsafe Shell Execution",
        category: "Injection",
        cwe_id: "CWE-78",
        default_severity: SeverityLevel::Critical,
        default_confidence: 0.94,
        attack_technique_id: Some("T1059"),
        attack_relevance: "Spawning a shell or passing unvalidated variables to command execution sinks enables arbitrary OS command execution.",
        remediation: "Disable shell interpretation (shell=False) and pass the executable and validated arguments as an explicit array/vector.",
        safe_code_example: "subprocess.run([\"ping\", \"-c\", \"1\", validated_host], shell=False, check=True)",
        impact: "Remote code execution under the service process privileges.",
        limitations: "Argument allowlisting implemented in custom helper functions may appear flagged when sink receives dynamic arguments.",
    },
    VulnerabilityRule {
        rule_id: "ACR-CODE-001",
        name: "Unsafe Dynamic Code Evaluation (eval / exec / Function)",
        category: "Execution",
        cwe_id: "CWE-94",
        default_severity: SeverityLevel::High,
        default_confidence: 0.92,
        attack_technique_id: Some("T1059.006"),
        attack_relevance: "Dynamic code execution sinks interpret untrusted strings or LLM outputs as executable program instructions.",
        remediation: "Eliminate eval(), exec(), and new Function(); parse literals safely with ast.literal_eval() or JSON.parse() with schema validation.",
        safe_code_example: "import ast\nconfig = ast.literal_eval(raw_literal_string)",
        impact: "Arbitrary code execution within the application runtime.",
        limitations: "Purely constant literal eval expressions carry lower immediate exploitability than tainted expressions.",
    },
    VulnerabilityRule {
        rule_id: "ACR-DESER-001",
        name: "Unsafe Deserialization of Untrusted Data",
        category: "Deserialization",
        cwe_id: "CWE-502",
        default_severity: SeverityLevel::Critical,
        default_confidence: 0.93,
        attack_technique_id: Some("T1190"),
        attack_relevance: "Deserialization gadgets in pickle, yaml.load, ObjectInputStream, or PHP unserialize can execute arbitrary code when fed untrusted bytes.",
        remediation: "Replace binary/object deserializers with JSON/Protobuf or SafeLoader (e.g., yaml.safe_load()), or enforce strict ObjectInputFilter allowlists.",
        safe_code_example: "import json\npayload = json.loads(untrusted_bytes.decode(\"utf-8\"))",
        impact: "Remote code execution, object injection, or denial of service.",
        limitations: "Cannot verify cryptographic HMAC signatures applied before deserialization outside the local scope.",
    },
    VulnerabilityRule {
        rule_id: "ACR-PROTO-001",
        name: "Prototype Pollution via Unchecked Object Merge",
        category: "Deserialization",
        cwe_id: "CWE-1321",
        default_severity: SeverityLevel::High,
        default_confidence: 0.86,
        attack_technique_id: None,
        attack_relevance: "Context-specific weakness; flagged in JS/TS without forced ATT&CK mapping unless exposed via RCE gadget.",
        remediation: "Reject __proto__, constructor, and prototype keys; use Object.create(null) or Map for dynamic dictionaries.",
        safe_code_example: "if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;",
        impact: "Property injection leading to authentication bypass or denial of service.",
        limitations: "Heuristic detection of recursive object assignment patterns.",
    },
    VulnerabilityRule {
        rule_id: "ACR-SEC-001",
        name: "Hardcoded Credential, API Token, or Private Key",
        category: "Secrets",
        cwe_id: "CWE-798",
        default_severity: SeverityLevel::High,
        default_confidence: 0.92,
        attack_technique_id: Some("T1552.001"),
        attack_relevance: "Secrets embedded in source code or configuration files can be harvested from repositories or build artifacts.",
        remediation: "Revoke and rotate the exposed credential immediately; inject runtime secrets via environment variables or a secret manager.",
        safe_code_example: "api_key = os.environ[\"SERVICE_API_KEY\"]",
        impact: "Unauthorized third-party API, database, or cloud account access.",
        limitations: "Test fixtures and placeholder strings may require context inspection; high-entropy random non-secret strings may trigger review.",
    },
    VulnerabilityRule {
        rule_id: "ACR-SEC-002",
        name: "Embedded Cryptographic Private Key Material",
        category: "Secrets",
        cwe_id: "CWE-798",
        default_severity: SeverityLevel::Critical,
        default_confidence: 0.98,
        attack_technique_id: Some("T1552.004"),
        attack_relevance: "Committed PEM private keys enable impersonation, SSH/TLS compromise, or artifact signing abuse.",
        remediation: "Remove embedded private key blocks from source control, revoke the keypair, and load keys from KMS/HSM or mounted secrets.",
        safe_code_example: "key_path = os.environ[\"TLS_KEY_PATH\"]  # Mounted read-only outside repo",
        impact: "Full cryptographic identity compromise and decryption exposure.",
        limitations: "Ephemeral unit-test keys should live strictly in dedicated test fixtures and remain non-production.",
    },
    VulnerabilityRule {
        rule_id: "ACR-PATH-001",
        name: "Path Traversal / Arbitrary File Access",
        category: "Injection",
        cwe_id: "CWE-22",
        default_severity: SeverityLevel::High,
        default_confidence: 0.88,
        attack_technique_id: Some("T1190"),
        attack_relevance: "Concatenating untrusted paths into file I/O sinks enables escaping the intended root directory.",
        remediation: "Resolve canonical paths and verify the resolved path starts with an allowlisted base directory before opening files.",
        safe_code_example: "safe_path = (BASE_DIR / filename).resolve()\nassert safe_path.is_relative_to(BASE_DIR)",
        impact: "Arbitrary file read (credentials/config disclosure) or file overwrite.",
        limitations: "Requires runtime symlink & canonicalization verification in full deployment.",
    },
    VulnerabilityRule {
        rule_id: "ACR-XSS-001",
        name: "Cross-Site Scripting (XSS) / Unescaped HTML Sink",
        category: "XSS",
        cwe_id: "CWE-79",
        default_severity: SeverityLevel::High,
        default_confidence: 0.90,
        attack_technique_id: None,
        attack_relevance: "Client-side script execution weakness; tracked cleanly under CWE-79.",
        remediation: "Assign plain text via textContent or auto-escaping templates; sanitize unavoidable HTML with a strict allowlist (e.g., DOMPurify).",
        safe_code_example: "document.getElementById('profile-bio').textContent = userBio;",
        impact: "Session token theft, unauthorized DOM actions, and phishing in user browsers.",
        limitations: "Does not inspect upstream sanitization middlewares outside the analyzed file.",
    },
    VulnerabilityRule {
        rule_id: "ACR-SSRF-001",
        name: "Server-Side Request Forgery (SSRF)",
        category: "SSRF",
        cwe_id: "CWE-918",
        default_severity: SeverityLevel::High,
        default_confidence: 0.87,
        attack_technique_id: Some("T1190"),
        attack_relevance: "Server-side HTTP clients fetching user-supplied URLs can probe internal cloud metadata or private intranet services.",
        remediation: "Enforce HTTPS scheme and domain allowlists, block loopback/link-local/RFC1918 IPs post-DNS resolution, and disable unsafe redirects.",
        safe_code_example: "validate_allowed_host(url)  # Deny 169.254.169.254 & private CIDRs",
        impact: "Cloud IAM credential theft (IMDS) and internal network pivoting.",
        limitations: "Static analysis identifies dynamic URL sinks; SSRF defenses inside helper validators may require manual review.",
    },
    VulnerabilityRule {
        rule_id: "ACR-XXE-001",
        name: "XML External Entity (XXE) Processing Risk",
        category: "Injection",
        cwe_id: "CWE-611",
        default_severity: SeverityLevel::High,
        default_confidence: 0.89,
        attack_technique_id: Some("T1190"),
        attack_relevance: "XML parsers with external entities or DTD expansion enabled can read local files or trigger SSRF.",
        remediation: "Disable DTDs and external entity resolution or use defusedxml (Python) / disallow-doctype-decl (Java).",
        safe_code_example: "from defusedxml.ElementTree import fromstring\nroot = fromstring(xml_payload)",
        impact: "Local file disclosure, SSRF, or XML billion-laughs denial of service.",
        limitations: "Default XML library safety depends on runtime library version in some languages.",
    },
    VulnerabilityRule {
        rule_id: "ACR-CRYPTO-001",
        name: "Broken or Risky Cryptographic Hash / Cipher",
        category: "Cryptography",
        cwe_id: "CWE-327",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.86,
        attack_technique_id: None,
        attack_relevance: "Cryptographic weakness tracked under CWE-327/CWE-328 without speculative adversary mapping.",
        remediation: "Migrate to SHA-256/SHA-3 for integrity, AES-GCM/ChaCha20-Poly1305 for encryption, and Argon2id/bcrypt for passwords.",
        safe_code_example: "digest = hashlib.sha256(data).hexdigest()",
        impact: "Collision forgery, weak password cracking, or confidentiality loss.",
        limitations: "Non-security checksum usage (e.g., cache keys) may be acceptable if explicitly documented.",
    },
    VulnerabilityRule {
        rule_id: "ACR-CRYPTO-002",
        name: "Use of Weak Hash Algorithm (MD5 / SHA-1)",
        category: "Cryptography",
        cwe_id: "CWE-328",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.85,
        attack_technique_id: None,
        attack_relevance: "Weak hashing weakness under CWE-328.",
        remediation: "Replace MD5/SHA-1 with SHA-256 for digests or Argon2/PBKDF2/bcrypt for password hashing.",
        safe_code_example: "hashlib.sha256(payload).hexdigest()",
        impact: "Hash collision attacks and fast offline brute-force cracking.",
        limitations: "Non-cryptographic deduplication checksums still trigger advisory notices.",
    },
    VulnerabilityRule {
        rule_id: "ACR-CRYPTO-003",
        name: "Insecure Pseudo-Random Number Generator in Security Context",
        category: "Cryptography",
        cwe_id: "CWE-330",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.84,
        attack_technique_id: None,
        attack_relevance: "Predictable randomness weakness under CWE-330.",
        remediation: "Use CSPRNG APIs: secrets (Python), crypto.randomBytes (Node), crypto/rand (Go), SecureRandom (Java), getrandom/OsRng (Rust).",
        safe_code_example: "import secrets\ntoken = secrets.token_urlsafe(32)",
        impact: "Predictable session tokens, API keys, CSRF tokens, or OTPs.",
        limitations: "Detected where PRNG calls appear near token/key/auth variable contexts.",
    },
    VulnerabilityRule {
        rule_id: "ACR-TLS-001",
        name: "Disabled TLS Certificate Verification",
        category: "Cryptography",
        cwe_id: "CWE-295",
        default_severity: SeverityLevel::High,
        default_confidence: 0.93,
        attack_technique_id: None,
        attack_relevance: "Improper certificate validation enables man-in-the-middle interception.",
        remediation: "Keep TLS certificate verification enabled and configure a trusted CA bundle instead of verify=False or InsecureSkipVerify.",
        safe_code_example: "requests.get(\"https://api.example.com/data\", verify=True, timeout=10)",
        impact: "Traffic interception and credential/data tampering in transit.",
        limitations: "Intentional local dev flags must not reach production configurations.",
    },
    VulnerabilityRule {
        rule_id: "ACR-DBG-001",
        name: "Active Debug Code / Interactive Debugger Enabled",
        category: "Execution",
        cwe_id: "CWE-489",
        default_severity: SeverityLevel::High,
        default_confidence: 0.90,
        attack_technique_id: Some("T1190"),
        attack_relevance: "Exposed debug consoles (e.g., Flask Werkzeug debugger) permit remote Python execution on tracebacks.",
        remediation: "Disable debug mode via environment-controlled configuration defaulting to False in production.",
        safe_code_example: "app.run(debug=os.getenv(\"APP_DEBUG\", \"false\").lower() == \"true\")",
        impact: "Interactive traceback disclosure or remote code execution.",
        limitations: "Local development scripts require explicit production separation.",
    },
    VulnerabilityRule {
        rule_id: "ACR-RACE-001",
        name: "Insecure Temporary File / Race Condition (mktemp)",
        category: "Execution",
        cwe_id: "CWE-377",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.87,
        attack_technique_id: None,
        attack_relevance: "Predictable temporary file paths invite symlink hijacking and TOCTOU races.",
        remediation: "Use tempfile.NamedTemporaryFile() or mkstemp() with restrictive 0600 permissions.",
        safe_code_example: "with tempfile.NamedTemporaryFile(delete=True) as tmp:\n    tmp.write(data)",
        impact: "Local privilege escalation or arbitrary file overwrite via symlink races.",
        limitations: "Static call detection on deprecated mktemp helpers.",
    },
    VulnerabilityRule {
        rule_id: "ACR-RACE-002",
        name: "Concurrent Shared Resource Race Condition (TOCTOU)",
        category: "Execution",
        cwe_id: "CWE-362",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.78,
        attack_technique_id: None,
        attack_relevance: "Check-then-use file or state mutations without atomic locks expose TOCTOU flaws.",
        remediation: "Use atomic open flags (O_CREAT | O_EXCL), database transactions, or mutex synchronization.",
        safe_code_example: "fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)",
        impact: "State corruption, double-spend, or symlink race bypass.",
        limitations: "Requires manual concurrency verification beyond single-file AST.",
    },
    VulnerabilityRule {
        rule_id: "ACR-MEM-001",
        name: "Unbounded Buffer Copy / Memory Safety Risk",
        category: "Memory & Format",
        cwe_id: "CWE-120",
        default_severity: SeverityLevel::High,
        default_confidence: 0.93,
        attack_technique_id: None,
        attack_relevance: "Classic memory corruption weakness under CWE-120.",
        remediation: "Replace strcpy/strcat/sprintf/gets with bounded snprintf/strlcpy or safe std::string/Rust slices; audit unsafe pointer reads.",
        safe_code_example: "snprintf(buffer, sizeof(buffer), \"%s\", user_input);",
        impact: "Stack/heap buffer overflow, crash, or arbitrary code execution.",
        limitations: "Rust `unsafe` blocks are flagged for invariant audit rather than guaranteed vulnerability.",
    },
    VulnerabilityRule {
        rule_id: "ACR-MEM-002",
        name: "Externally-Controlled Format String",
        category: "Memory & Format",
        cwe_id: "CWE-134",
        default_severity: SeverityLevel::High,
        default_confidence: 0.91,
        attack_technique_id: None,
        attack_relevance: "Format string vulnerability under CWE-134.",
        remediation: "Always provide a constant format specifier literal, such as printf(\"%s\", user_input).",
        safe_code_example: "printf(\"%s\", user_input);",
        impact: "Arbitrary stack/memory read and write primitives.",
        limitations: "Static check inspects format-string sink first-argument literals.",
    },
    VulnerabilityRule {
        rule_id: "ACR-AUTH-001",
        name: "Improper Authentication or Hardcoded Auth Bypass",
        category: "Auth & Access Control",
        cwe_id: "CWE-287",
        default_severity: SeverityLevel::High,
        default_confidence: 0.85,
        attack_technique_id: Some("T1078"),
        attack_relevance: "Disabled JWT signature verification or hardcoded bypass flags let attackers forge identities.",
        remediation: "Always verify cryptographic signatures, expiration, issuer, and audience claims on authentication tokens.",
        safe_code_example: "payload = jwt.decode(token, PUBLIC_KEY, algorithms=[\"RS256\"])",
        impact: "Full authentication bypass and account takeover.",
        limitations: "Custom auth middleware in separate modules requires manual review.",
    },
    VulnerabilityRule {
        rule_id: "ACR-CSRF-001",
        name: "Missing CSRF Protection / Exempt State-Changing Endpoint",
        category: "Auth & Access Control",
        cwe_id: "CWE-352",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.82,
        attack_technique_id: None,
        attack_relevance: "Cross-Site Request Forgery weakness under CWE-352.",
        remediation: "Enable CSRF tokens on cookie-authenticated endpoints and enforce SameSite=Lax/Strict cookies.",
        safe_code_example: "# Keep Flask-WTF / Django CSRF protection active; remove @csrf_exempt on cookie endpoints.",
        impact: "Attackers can trigger authenticated state changes on behalf of logged-in victims.",
        limitations: "Stateless Bearer-token-only APIs do not rely on cookies and may intentionally disable form CSRF.",
    },
    VulnerabilityRule {
        rule_id: "ACR-AUTHZ-001",
        name: "Missing Authorization Check on Privileged Route",
        category: "Auth & Access Control",
        cwe_id: "CWE-862",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.72,
        attack_technique_id: Some("T1078"),
        attack_relevance: "Unauthenticated or unchecked administrative/mutating routes risk unauthorized privilege abuse.",
        remediation: "Require explicit authentication and role/ownership authorization middleware on admin or mutating handlers.",
        safe_code_example: "@require_role(\"admin\")\ndef delete_user(user_id): ...",
        impact: "Unauthorized privilege escalation or data deletion.",
        limitations: "Global router-level auth guards outside the snippet cannot be verified from a single file.",
    },
    VulnerabilityRule {
        rule_id: "ACR-AUTHZ-002",
        name: "Incorrect Authorization / IDOR Pattern",
        category: "Auth & Access Control",
        cwe_id: "CWE-863",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.75,
        attack_technique_id: None,
        attack_relevance: "Trusting client-supplied role/is_admin flags or direct object IDs without ownership checks.",
        remediation: "Enforce server-side ownership checks and derive user identity/roles solely from verified server sessions.",
        safe_code_example: "record = db.get_owned_record(record_id, current_user.id)",
        impact: "Horizontal or vertical privilege escalation (IDOR).",
        limitations: "Requires business-logic review to confirm complete tenant isolation.",
    },
    VulnerabilityRule {
        rule_id: "ACR-PERM-001",
        name: "Overly Permissive File Permissions (chmod 0777 / World-Writable)",
        category: "Auth & Access Control",
        cwe_id: "CWE-732",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.90,
        attack_technique_id: None,
        attack_relevance: "World-writable permissions permit any local user to modify scripts or read sensitive files.",
        remediation: "Use least-privilege POSIX permissions such as 0o600 for secrets/files or 0o750 for directories.",
        safe_code_example: "os.chmod(secret_path, 0o600)",
        impact: "Local credential theft or binary/script tampering.",
        limitations: "Does not inspect container volume mount masks.",
    },
    VulnerabilityRule {
        rule_id: "ACR-DOS-001",
        name: "Uncontrolled Resource Consumption / ReDoS / Missing Timeout",
        category: "Execution",
        cwe_id: "CWE-400",
        default_severity: SeverityLevel::Medium,
        default_confidence: 0.80,
        attack_technique_id: None,
        attack_relevance: "Unbounded loops, nested regex quantifiers, or network calls without timeouts enable DoS.",
        remediation: "Set explicit request timeouts, bound input sizes, and avoid catastrophic backtracking regexes.",
        safe_code_example: "requests.get(url, timeout=(3.0, 10.0))",
        impact: "Worker thread exhaustion or CPU starvation.",
        limitations: "Timeout defaults may exist inside shared HTTP client wrappers.",
    },
    VulnerabilityRule {
        rule_id: "ACR-HOOK-001",
        name: "Python Startup Hook Persistence (.pth / sitecustomize / PYTHONPATH)",
        category: "Persistence / Startup Hook",
        cwe_id: "CWE-94",
        default_severity: SeverityLevel::Critical,
        default_confidence: 0.94,
        attack_technique_id: Some("T1546.018"),
        attack_relevance: "Executable import directives inside .pth files or top-level execution in sitecustomize.py/usercustomize.py execute automatically at interpreter startup.",
        remediation: "Remove executable import statements from .pth files, audit sitecustomize.py/usercustomize.py, and lock site-packages write permissions.",
        safe_code_example: "# Benign .pth file must contain only static directory paths, never 'import ...' statements",
        impact: "Stealthy arbitrary code execution every time Python launches.",
        limitations: "Benign .pth files listing pure filesystem paths are intentionally suppressed unless they contain import/code triggers.",
    },
    VulnerabilityRule {
        rule_id: "ACR-DEP-001",
        name: "Software Supply-Chain Risk (Vulnerable / Untrusted Dependency)",
        category: "Supply Chain",
        cwe_id: "CWE-1104",
        default_severity: SeverityLevel::High,
        default_confidence: 0.89,
        attack_technique_id: Some("T1195.001"),
        attack_relevance: "Known vulnerable dependency versions, typosquatting names, untrusted VCS/HTTP URLs, or install scripts compromise builds.",
        remediation: "Pin exact vetted versions with hash verification, replace untrusted Git/HTTP URLs with audited registry releases, and upgrade to patched versions.",
        safe_code_example: "requests==2.32.3  # Pinned release without untrusted VCS URL",
        impact: "Arbitrary code execution during install or exploitation of known CVEs.",
        limitations: "Live CVE matching depends on reachable OSV.dev API; offline scans still detect pinning, URL provenance, script hooks, and typosquats.",
    },
    VulnerabilityRule {
        rule_id: "ACR-DEP-002",
        name: "Untrusted External Package Source or Lifecycle Install Hook",
        category: "Supply Chain",
        cwe_id: "CWE-829",
        default_severity: SeverityLevel::High,
        default_confidence: 0.88,
        attack_technique_id: Some("T1195.001"),
        attack_relevance: "Downloading dependencies from unverified Git/HTTP URLs or running shell commands in preinstall/postinstall hooks exposes build environments.",
        remediation: "Vendor or mirror vetted artifacts, restrict package lifecycle scripts (--ignore-scripts), and verify checksums/signatures.",
        safe_code_example: "\"scripts\": { \"build\": \"tsc\" }  // Avoid hidden curl/sh inside preinstall/postinstall",
        impact: "Supply-chain compromise in developer laptops and CI runners.",
        limitations: "Legitimate native builds (e.g., node-gyp) also use install hooks and require human inspection.",
    },
    VulnerabilityRule {
        rule_id: "ACR-AI-001",
        name: "AI Prompt Injection / Untrusted RAG Context Concatenation",
        category: "AI / LLM Security",
        cwe_id: "CWE-94",
        default_severity: SeverityLevel::High,
        default_confidence: 0.84,
        attack_technique_id: None,
        attack_relevance: "OWASP LLM01:2025 - Direct user or retrieved content interpolated into system instructions can hijack LLM behavior.",
        remediation: "Separate system instructions from user/retrieved data using structured role messages, delimiter isolation, and output validation.",
        safe_code_example: "messages=[{\"role\": \"system\", \"content\": SYSTEM_POLICY}, {\"role\": \"user\", \"content\": user_query}]",
        impact: "Instruction override, tool misuse, or system-prompt exfiltration.",
        limitations: "Architectural prompt-boundary defenses require manual review of full orchestration flow.",
    },
    VulnerabilityRule {
        rule_id: "ACR-AI-002",
        name: "Unsafe Consumption of Raw LLM Output in Execution Sink",
        category: "AI / LLM Security",
        cwe_id: "CWE-94",
        default_severity: SeverityLevel::Critical,
        default_confidence: 0.93,
        attack_technique_id: Some("T1059.006"),
        attack_relevance: "OWASP LLM05:2025 - Passing unvalidated LLM output into eval(), exec(), shell commands, or raw SQL yields direct RCE/SQLi.",
        remediation: "Never execute raw LLM text; treat model output strictly as untrusted input and enforce strict schema/sandbox validation.",
        safe_code_example: "parsed = AllowedActionSchema.model_validate_json(llm_response)",
        impact: "Indirect prompt injection escalated into full host RCE or database compromise.",
        limitations: "Detects intra-procedural flow from common LLM response variables and client calls.",
    },
    VulnerabilityRule {
        rule_id: "ACR-AI-003",
        name: "Excessive Agent Agency / Sensitive Data in LLM Prompt",
        category: "AI / LLM Security",
        cwe_id: "CWE-200",
        default_severity: SeverityLevel::High,
        default_confidence: 0.83,
        attack_technique_id: Some("T1552.001"),
        attack_relevance: "OWASP LLM02 & LLM06:2025 - Exposing secrets/PII to external LLM prompts or enabling ShellTool/allow_dangerous_code violates least privilege.",
        remediation: "Redact secrets/PII before prompting, disable dangerous REPL/shell agent tools by default, and require explicit human approval.",
        safe_code_example: "agent = create_agent(tools=[ReadOnlySearchTool()], allow_dangerous_code=False)",
        impact: "Sensitive data leakage or autonomous destructive shell execution.",
        limitations: "Architectural tool-scoping controls require human review.",
    },
    VulnerabilityRule {
        rule_id: "ACR-CICD-001",
        name: "Insecure CI/CD Workflow (Expression Injection / Unpinned Action / Privilege)",
        category: "CI/CD & Infrastructure",
        cwe_id: "CWE-829",
        default_severity: SeverityLevel::High,
        default_confidence: 0.91,
        attack_technique_id: Some("T1195.002"),
        attack_relevance: "Unpinned GitHub Actions tags, pull_request_target untrusted checkouts, or ${{ github.event.* }} shell interpolation compromise CI pipelines.",
        remediation: "Pin third-party actions to full 40-character commit SHAs, assign minimal permissions, and pass event fields through sanitized env variables.",
        safe_code_example: "uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683  # v4.2.2 SHA pinned",
        impact: "CI secret theft, artifact poisoning, and repository takeover.",
        limitations: "Organization-level action allowlists enforced in GitHub Enterprise settings are outside file scope.",
    },
    VulnerabilityRule {
        rule_id: "ACR-INFRA-001",
        name: "Insecure Container, Kubernetes, or Infrastructure Privilege",
        category: "CI/CD & Infrastructure",
        cwe_id: "CWE-250",
        default_severity: SeverityLevel::High,
        default_confidence: 0.90,
        attack_technique_id: Some("T1611"),
        attack_relevance: "Privileged containers, root runtime users, hostNetwork, or public 0.0.0.0/0 / public S3 ACL settings weaken runtime isolation.",
        remediation: "Set privileged: false, run as a non-root UID, drop Linux capabilities, and restrict network/storage IAM policies to least privilege.",
        safe_code_example: "securityContext:\n  runAsNonRoot: true\n  privileged: false\n  allowPrivilegeEscalation: false",
        impact: "Container escape to host node or public exposure of internal infrastructure.",
        limitations: "Admission controllers (OPA/Kyverno) operating at cluster deploy time are outside single-file visibility.",
    },
];

pub fn lookup_rule(rule_id: &str) -> Option<&'static VulnerabilityRule> {
    RULE_CATALOG
        .iter()
        .find(|r| r.rule_id.eq_ignore_ascii_case(rule_id.trim()))
}

pub fn lookup_rule_by_legacy_test_name(test_name: &str) -> &'static VulnerabilityRule {
    let lower = test_name.to_ascii_lowercase();
    if let Some(exact) = lookup_rule(test_name) {
        return exact;
    }
    if lower.contains("b608")
        || lower.contains("sql")
        || lower.starts_with("js004")
        || lower.starts_with("rs002")
        || lower.starts_with("go001")
        || lower.starts_with("java001")
        || lower.starts_with("php001")
    {
        return lookup_rule("ACR-INJ-001").unwrap();
    }
    if lower.contains("b602")
        || lower.contains("b605")
        || lower.contains("command")
        || lower.contains("shell")
        || lower.starts_with("js003")
        || lower.starts_with("rs003")
        || lower.starts_with("go002")
        || lower.starts_with("java002")
        || lower.starts_with("php002")
        || lower.starts_with("cpp002")
    {
        return lookup_rule("ACR-CMD-001").unwrap();
    }
    if lower.contains("b307")
        || lower.contains("b102")
        || lower.starts_with("js002")
        || lower.contains("eval")
    {
        return lookup_rule("ACR-CODE-001").unwrap();
    }
    if lower.contains("b301")
        || lower.contains("b506")
        || lower.contains("deser")
        || lower.contains("pickle")
        || lower.contains("unserialize")
        || lower.starts_with("java003")
        || lower.starts_with("php003")
    {
        return lookup_rule("ACR-DESER-001").unwrap();
    }
    if lower.contains("private_key") {
        return lookup_rule("ACR-SEC-002").unwrap();
    }
    if lower.contains("b105")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("credential")
    {
        return lookup_rule("ACR-SEC-001").unwrap();
    }
    if lower.contains("b377")
        || lower.contains("path_traversal")
        || lower.contains("inclusion")
        || lower.starts_with("js005")
        || lower.starts_with("rs006")
        || lower.starts_with("php004")
    {
        return lookup_rule("ACR-PATH-001").unwrap();
    }
    if lower.contains("xss") || lower.starts_with("js001") || lower.starts_with("go003") {
        return lookup_rule("ACR-XSS-001").unwrap();
    }
    if lower.contains("ssrf") {
        return lookup_rule("ACR-SSRF-001").unwrap();
    }
    if lower.contains("xxe") {
        return lookup_rule("ACR-XXE-001").unwrap();
    }
    if lower.contains("b311") || lower.contains("rand") {
        return lookup_rule("ACR-CRYPTO-003").unwrap();
    }
    if lower.contains("b324")
        || lower.contains("hash")
        || lower.contains("crypto")
        || lower.contains("digest")
    {
        return lookup_rule("ACR-CRYPTO-002").unwrap();
    }
    if lower.contains("b325") || lower.contains("tempnam") || lower.contains("mktemp") {
        return lookup_rule("ACR-RACE-001").unwrap();
    }
    if lower.contains("b201") || lower.contains("debug") {
        return lookup_rule("ACR-DBG-001").unwrap();
    }
    if lower.contains("cpp003") || lower.contains("format_string") {
        return lookup_rule("ACR-MEM-002").unwrap();
    }
    if lower.contains("cpp001") || lower.contains("rs001") || lower.contains("unsafe") {
        return lookup_rule("ACR-MEM-001").unwrap();
    }
    lookup_rule("ACR-CODE-001").unwrap()
}

pub fn all_language_capabilities() -> Vec<LanguageCapability> {
    vec![
        LanguageCapability {
            language: "Python".to_string(),
            slug: "python".to_string(),
            priority_tier: "Priority 1 (Primary)".to_string(),
            parser_backend: "tree-sitter-python AST + Intra-Procedural Taint".to_string(),
            ast_supported: true,
            taint_tracking: true,
            secrets_supported: true,
            deserialization_supported: true,
            dependency_manifests: vec![
                "requirements.txt".to_string(),
                "pyproject.toml".to_string(),
                "poetry.lock".to_string(),
                "Pipfile.lock".to_string(),
            ],
            limitations: "Intra-procedural taint within single files; cross-module framework routing inferred heuristically.".to_string(),
        },
        LanguageCapability {
            language: "JavaScript".to_string(),
            slug: "javascript".to_string(),
            priority_tier: "Priority 1".to_string(),
            parser_backend: "tree-sitter-javascript AST + Intra-Procedural Taint".to_string(),
            ast_supported: true,
            taint_tracking: true,
            secrets_supported: true,
            deserialization_supported: true,
            dependency_manifests: vec![
                "package.json".to_string(),
                "package-lock.json".to_string(),
                "yarn.lock".to_string(),
                "pnpm-lock.yaml".to_string(),
            ],
            limitations: "Dynamic prototype chains across external CommonJS/ESM bundles are out of single-file scope.".to_string(),
        },
        LanguageCapability {
            language: "TypeScript".to_string(),
            slug: "typescript".to_string(),
            priority_tier: "Priority 1".to_string(),
            parser_backend: "tree-sitter-typescript (TS/TSX) AST + Intra-Procedural Taint".to_string(),
            ast_supported: true,
            taint_tracking: true,
            secrets_supported: true,
            deserialization_supported: true,
            dependency_manifests: vec!["package.json".to_string(), "pnpm-lock.yaml".to_string()],
            limitations: "Type-level sanitization contracts across external npm packages are not evaluated at compile time.".to_string(),
        },
        LanguageCapability {
            language: "Java".to_string(),
            slug: "java".to_string(),
            priority_tier: "Priority 1".to_string(),
            parser_backend: "tree-sitter-java AST + Intra-Procedural Taint".to_string(),
            ast_supported: true,
            taint_tracking: true,
            secrets_supported: true,
            deserialization_supported: true,
            dependency_manifests: vec!["pom.xml".to_string(), "build.gradle".to_string()],
            limitations: "Spring DI annotations and multi-class DAO call chains are partially inferred without bytecode.".to_string(),
        },
        LanguageCapability {
            language: "Go".to_string(),
            slug: "go".to_string(),
            priority_tier: "Priority 1".to_string(),
            parser_backend: "tree-sitter-go AST + Intra-Procedural Taint".to_string(),
            ast_supported: true,
            taint_tracking: true,
            secrets_supported: true,
            deserialization_supported: false,
            dependency_manifests: vec!["go.mod".to_string(), "go.sum".to_string()],
            limitations: "Cross-goroutine channel flows are not traced inter-procedurally.".to_string(),
        },
        LanguageCapability {
            language: "Rust".to_string(),
            slug: "rust".to_string(),
            priority_tier: "Priority 1".to_string(),
            parser_backend: "tree-sitter-rust AST + Intra-Procedural Taint".to_string(),
            ast_supported: true,
            taint_tracking: true,
            secrets_supported: true,
            deserialization_supported: false,
            dependency_manifests: vec!["Cargo.toml".to_string(), "Cargo.lock".to_string()],
            limitations: "Procedural macros and deep trait-dispatched unsafe invariants require human review.".to_string(),
        },
        LanguageCapability {
            language: "PHP".to_string(),
            slug: "php".to_string(),
            priority_tier: "Priority 2".to_string(),
            parser_backend: "Context-Aware Token & Pattern Scanner".to_string(),
            ast_supported: false,
            taint_tracking: false,
            secrets_supported: true,
            deserialization_supported: true,
            dependency_manifests: vec!["composer.json".to_string()],
            limitations: "Uses syntax-context lexical scanning rather than a full PHP AST parser.".to_string(),
        },
        LanguageCapability {
            language: "C / C++".to_string(),
            slug: "cpp".to_string(),
            priority_tier: "Priority 2".to_string(),
            parser_backend: "Context-Aware Token & Pattern Scanner".to_string(),
            ast_supported: false,
            taint_tracking: false,
            secrets_supported: true,
            deserialization_supported: false,
            dependency_manifests: Vec::new(),
            limitations: "Preprocessor macros and header-defined types are not expanded without a full C/C++ build database.".to_string(),
        },
        LanguageCapability {
            language: "C#".to_string(),
            slug: "csharp".to_string(),
            priority_tier: "Priority 2".to_string(),
            parser_backend: "Context-Aware Token & Pattern Scanner".to_string(),
            ast_supported: false,
            taint_tracking: false,
            secrets_supported: true,
            deserialization_supported: true,
            dependency_manifests: vec!["*.csproj".to_string()],
            limitations: "Syntax-context heuristics for BinaryFormatter, SQL concatenation, and Process.Start; no Roslyn AST.".to_string(),
        },
        LanguageCapability {
            language: "Ruby".to_string(),
            slug: "ruby".to_string(),
            priority_tier: "Priority 2".to_string(),
            parser_backend: "Context-Aware Token & Pattern Scanner".to_string(),
            ast_supported: false,
            taint_tracking: false,
            secrets_supported: true,
            deserialization_supported: true,
            dependency_manifests: vec!["Gemfile.lock".to_string()],
            limitations: "Syntax-context heuristics for Marshal.load, YAML.load, ERB/eval, and shell sinks; metaprogramming is limited.".to_string(),
        },
        LanguageCapability {
            language: "Kotlin / Swift / Bash / SQL".to_string(),
            slug: "kotlin".to_string(),
            priority_tier: "Priority 3".to_string(),
            parser_backend: "Targeted Security Rule Scanner".to_string(),
            ast_supported: false,
            taint_tracking: false,
            secrets_supported: true,
            deserialization_supported: false,
            dependency_manifests: vec!["build.gradle".to_string()],
            limitations: "Covers high-confidence injection, unsafe shell expansion, weak crypto, and secrets.".to_string(),
        },
        LanguageCapability {
            language: "Dependency Manifests".to_string(),
            slug: "dependencies".to_string(),
            priority_tier: "Supply Chain".to_string(),
            parser_backend: "Structured TOML/JSON/Lockfile Parser + OSV.dev Batch API".to_string(),
            ast_supported: false,
            taint_tracking: false,
            secrets_supported: true,
            deserialization_supported: false,
            dependency_manifests: vec![
                "requirements.txt".to_string(),
                "pyproject.toml".to_string(),
                "package.json".to_string(),
                "Cargo.toml".to_string(),
                "go.mod".to_string(),
                "pom.xml".to_string(),
                "composer.json".to_string(),
                "Gemfile.lock".to_string(),
            ],
            limitations: "Live CVE correlation degrades gracefully to offline provenance/pinning/typosquat checks if OSV.dev is unreachable.".to_string(),
        },
        LanguageCapability {
            language: "CI/CD & Infrastructure Configs".to_string(),
            slug: "cicd".to_string(),
            priority_tier: "DevSecOps".to_string(),
            parser_backend: "Structured YAML (serde_yaml_ng) + Dockerfile / Terraform / .env Scanner".to_string(),
            ast_supported: false,
            taint_tracking: false,
            secrets_supported: true,
            deserialization_supported: false,
            dependency_manifests: vec![
                ".github/workflows/*.yml".to_string(),
                "Dockerfile".to_string(),
                "docker-compose.yml".to_string(),
                "*.tf".to_string(),
                ".env".to_string(),
                ".cursorrules / CLAUDE.md / mcp.json".to_string(),
            ],
            limitations: "Cluster-level admission policies and organization runner settings are outside single-file visibility.".to_string(),
        },
    ]
}

pub fn capability_for_language(slug: &str) -> LanguageCapability {
    let normalized = match slug {
        "js" => "javascript",
        "ts" | "tsx" => "typescript",
        "swift" | "bash" | "sql" => "kotlin",
        other => other,
    };
    all_language_capabilities()
        .into_iter()
        .find(|cap| cap.slug == normalized)
        .unwrap_or_else(|| all_language_capabilities().remove(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attack_mapping::lookup_attack_template;
    use crate::cwe::lookup_cwe;

    #[test]
    fn every_rule_maps_to_valid_cwe_and_attack_catalog() {
        for rule in RULE_CATALOG {
            let cwe = lookup_cwe(rule.cwe_id).unwrap_or_else(|| {
                panic!(
                    "Rule {} references missing CWE {}",
                    rule.rule_id, rule.cwe_id
                )
            });
            assert_eq!(cwe.id, rule.cwe_id);

            if let Some(tech_id) = rule.attack_technique_id {
                lookup_attack_template(tech_id).unwrap_or_else(|| {
                    panic!(
                        "Rule {} references missing ATT&CK {}",
                        rule.rule_id, tech_id
                    )
                });
            }
        }
    }

    #[test]
    fn language_capabilities_cover_all_priority_tiers() {
        let caps = all_language_capabilities();
        assert!(caps
            .iter()
            .any(|c| c.slug == "python" && c.ast_supported && c.taint_tracking));
        assert!(caps
            .iter()
            .any(|c| c.slug == "typescript" && c.ast_supported));
        assert!(caps.iter().any(|c| c.slug == "dependencies"));
        assert!(caps.iter().any(|c| c.slug == "cicd"));
    }
}
