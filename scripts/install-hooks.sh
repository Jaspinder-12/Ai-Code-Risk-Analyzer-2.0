#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

chmod +x .githooks/pre-commit scripts/pre-commit-security.sh
git config core.hooksPath .githooks

echo "Installed git pre-commit hook via core.hooksPath=.githooks (-> scripts/pre-commit-security.sh)"
if command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks detected: $(gitleaks version 2>/dev/null || echo 'available')"
else
  echo "Optional: install gitleaks (e.g. 'brew install gitleaks') for full .gitleaks.toml rule scanning."
fi
