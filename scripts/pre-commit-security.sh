#!/usr/bin/env bash
set -euo pipefail

# Pre-commit security hook: validates staged changes against .gitleaks.toml
# and blocks sensitive files, credential patterns, and placeholder configs.

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$REPO_ROOT"

GITLEAKS_CONFIG=".gitleaks.toml"
if [ ! -f "$GITLEAKS_CONFIG" ]; then
  echo "ERROR [pre-commit-security]: Missing $GITLEAKS_CONFIG in $REPO_ROOT" >&2
  exit 1
fi

staged_files="$(git diff --cached --name-only --diff-filter=ACM)"
if [ -z "$staged_files" ]; then
  exit 0
fi

# 1. Block forbidden runtime secret files, private keys, bundles, and binaries
forbidden_files="$(printf '%s\n' "$staged_files" | grep -E '(^|/)(firebase-applet-config\.json|\.env(\..+)?|bin/|target/|.*\.(bundle|patch|pem|key|p12|pfx)$|.*(service-account|firebase-adminsdk).*\.json$)' | grep -vE '(^|/)\.env\.example$|(^|/)firebase-applet-config\.example\.json$' || true)"
if [ -n "$forbidden_files" ]; then
  echo "ERROR [pre-commit-security]: Blocked commit containing forbidden secret config, key file, or compiled binary:" >&2
  printf '%s\n' "$forbidden_files" | sed 's/^/  - /' >&2
  echo "Unstage with: git reset HEAD <file>" >&2
  exit 1
fi

# 2. Validate staged file contents for sensitive patterns and unreplaced placeholders
secret_regex='(AIza[0-9A-Za-z_-]{35}|ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|(AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}|sk_live_[0-9A-Za-z]{16,}|sk-proj-[0-9A-Za-z_-]{16,}|sk-ant-api03-[0-9A-Za-z_-]{16,}|-----BEGIN (RSA|EC|DSA|OPENSSH|PGP|PRIVATE) PRIVATE KEY-----)'
gemini_assign_regex='(AICODERISK_GEMINI_API_KEY|AICODERISK_FIREBASE_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|FIREBASE_API_KEY)[[:space:]]*[:=][[:space:]]*["'\'']?[A-Za-z0-9_-]{24,}["'\'']?'
placeholder_regex='(YOUR_FIREBASE_[A-Z0-9_]+|YOUR_GEMINI_[A-Z0-9_]+|YOUR_MESSAGING_SENDER_ID|YOUR_OAUTH_CLIENT_ID|YOUR_FIRESTORE_DATABASE_ID|MY_GEMINI_API_KEY|MY_FIREBASE_API_KEY|remixed-project-id)'

while IFS= read -r file; do
  [ -z "$file" ] && continue

  # Respect .gitleaks.toml fixture path allowlist
  case "$file" in
    src/presets.rs|src/secrets/mod.rs|src/regression_tests.rs|src/handlers.rs|src/view_models.rs|.agents/*)
      continue
      ;;
  esac

  staged_content="$(git show ":$file" 2>/dev/null || true)"
  [ -z "$staged_content" ] && continue

  if printf '%s' "$staged_content" | grep -qE "$secret_regex"; then
    echo "ERROR [pre-commit-security]: Sensitive credential pattern detected in staged file: $file" >&2
    exit 1
  fi

  non_placeholder_assigns="$(printf '%s\n' "$staged_content" | grep -E "$gemini_assign_regex" | grep -viE '(YOUR_|MY_|your_gemini_api_key|your_api_key_here|PLACEHOLDER|example|test|dummy|<valid_value>)' || true)"
  if [ -n "$non_placeholder_assigns" ]; then
    echo "ERROR [pre-commit-security]: Potential hardcoded API key assignment detected in staged file: $file" >&2
    exit 1
  fi

  case "$file" in
    .env.example|firebase-applet-config.example.json|.gitleaks.toml|.githooks/*|.github/*|scripts/*|docs/*|src/*|templates/*|README.md|CHANGELOG.md|PROJECT_STRUCTURE.md)
      ;;
    *.env|*.env.*|*.json|*.toml|*.yaml|*.yml)
      if printf '%s' "$staged_content" | grep -qE "$placeholder_regex"; then
        echo "ERROR [pre-commit-security]: Unreplaced placeholder configuration detected in staged file: $file" >&2
        echo "Keep template placeholders strictly inside .env.example or firebase-applet-config.example.json." >&2
        exit 1
      fi
      ;;
  esac
done < <(printf '%s\n' "$staged_files")

# 3. Validate staged changes directly against .gitleaks.toml when gitleaks is installed
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks protect --staged --redact --config "$GITLEAKS_CONFIG"
else
  echo "NOTE [pre-commit-security]: 'gitleaks' CLI not found; enforced built-in .gitleaks.toml rules, placeholder checks, and path blocks." >&2
fi
