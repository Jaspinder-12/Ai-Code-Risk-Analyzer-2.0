#!/usr/bin/env bash
set -euo pipefail

# Non-secret server startup, port binding, and runtime environment diagnostics
# Never prints raw API key or credential values.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="/opt/rust/cargo/bin:$HOME/.cargo/bin:$PATH"
if [ -d /opt/rust/rustup ]; then
  export RUSTUP_HOME=/opt/rust/rustup
  export CARGO_HOME=/opt/rust/cargo
fi

echo "=== AI Code Risk Analyzer (ai-code-risk-analyzer-api) Server Diagnostics ==="
echo "Workspace: $ROOT_DIR"

echo ""
echo "[1/5] Toolchain & Binary"
if command -v cargo >/dev/null 2>&1; then
  echo "  cargo:  $(command -v cargo) ($(cargo --version 2>/dev/null || echo 'unknown'))"
else
  echo "  cargo:  MISSING (npm run dev will install Rust into /opt/rust)"
fi

if [ -x "./bin/ai_code_risk_analyzer" ]; then
  echo "  binary: ./bin/ai_code_risk_analyzer (executable)"
  if [ -n "$(find src templates static Cargo.toml -newer ./bin/ai_code_risk_analyzer 2>/dev/null)" ]; then
    echo "  status: STALE (source files newer than binary; rebuild needed)"
  else
    echo "  status: up-to-date"
  fi
elif [ -f "./bin/ai_code_risk_analyzer" ]; then
  echo "  binary: ./bin/ai_code_risk_analyzer (NOT executable - run chmod +x)"
else
  echo "  binary: MISSING (will be built on npm run dev / npm run build)"
fi

echo ""
echo "[2/5] .env File & Quote Hygiene"
if [ -f ".env" ]; then
  echo "  .env:   present"
else
  echo "  .env:   absent (relying on process environment / platform secrets)"
fi

read_env_or_dotenv() {
  local key="$1"
  local val="${!key-}"
  if [ -z "$val" ] && [ -f ".env" ]; then
    val="$(awk -F= -v k="$key" '$0 ~ "^[[:space:]]*" k "=" { sub(/^[^=]*=/, "", $0); print $0; exit }' .env 2>/dev/null || true)"
  fi
  printf '%s' "$val"
}

check_var_pair() {
  local primary="$1"
  local fallback="$2"
  local required_note="$3"
  local used_key="$primary"
  local raw
  raw="$(read_env_or_dotenv "$primary")"
  if [ -z "$raw" ] && [ -n "$fallback" ]; then
    raw="$(read_env_or_dotenv "$fallback")"
    if [ -n "$raw" ]; then
      used_key="$fallback (legacy fallback)"
    fi
  fi
  local trimmed
  trimmed="$(printf '%s' "$raw" | sed -E 's/^[[:space:]"\x27]+//; s/[[:space:]"\x27]+$//')"

  if [ -z "$trimmed" ]; then
    printf "  %-34s MISSING (%s)\n" "$primary / $fallback" "$required_note"
    return 1
  fi

  case "$trimmed" in
    YOUR_*|MY_GEMINI_API_KEY|MY_FIREBASE_API_KEY|remixed-project-id|PLACEHOLDER)
      printf "  %-34s PLACEHOLDER (%s)\n" "$used_key" "$required_note"
      return 1
      ;;
  esac

  local quote_warn=""
  if [ "$raw" != "$trimmed" ]; then
    quote_warn=" [contains stray quotes/whitespace; sanitized at runtime]"
  fi
  printf "  %-34s SET (len=%d)%s\n" "$used_key" "${#trimmed}" "$quote_warn"
  return 0
}

echo ""
echo "[3/5] Runtime Environment Variables (Secret Values Redacted)"
RAW_PORT="$(read_env_or_dotenv "AICODERISK_PORT")"
PORT_SOURCE="AICODERISK_PORT"
if [ -z "$RAW_PORT" ]; then
  RAW_PORT="$(read_env_or_dotenv "PORT")"
  PORT_SOURCE="PORT (legacy fallback)"
fi
EFFECTIVE_PORT="${RAW_PORT:-3000}"
if [[ "$EFFECTIVE_PORT" =~ ^[0-9]+$ ]] && [ "$EFFECTIVE_PORT" -ge 1 ] && [ "$EFFECTIVE_PORT" -le 65535 ]; then
  if [ -n "$RAW_PORT" ]; then
    echo "  PORT                               SET ($EFFECTIVE_PORT via $PORT_SOURCE)"
  else
    echo "  PORT                               UNSET (defaults to 3000)"
  fi
else
  echo "  PORT                               INVALID ('$EFFECTIVE_PORT', fallback 3000)"
  EFFECTIVE_PORT=3000
fi

echo "  APP_NAME                           $(v=$(read_env_or_dotenv AICODERISK_APP_NAME); echo "${v:-AI Code Risk Analyzer (default)}")"
echo "  PROJECT_SLUG                       $(v=$(read_env_or_dotenv AICODERISK_PROJECT_SLUG); echo "${v:-ai-code-risk-analyzer (default)}")"
echo "  SERVICE_NAME                       $(v=$(read_env_or_dotenv AICODERISK_SERVICE_NAME); echo "${v:-ai-code-risk-analyzer-api (default)}")"
echo "  DATABASE_NAME                      $(v=$(read_env_or_dotenv AICODERISK_DATABASE_NAME); echo "${v:-ai_code_risk_analyzer (default)}")"
echo "  GEMINI_MODEL                       $(v=$(read_env_or_dotenv AICODERISK_GEMINI_MODEL); echo "${v:-gemini-4-hydrogen (default)}")"
check_var_pair "AICODERISK_APP_URL" "APP_URL" "optional canonical origin URL" || true
check_var_pair "AICODERISK_LOG" "RUST_LOG" "optional tracing log filter" || true
check_var_pair "AICODERISK_GEMINI_API_KEY" "GEMINI_API_KEY" "optional; enables Gemini AI pass" || true
check_var_pair "AICODERISK_FIREBASE_PROJECT_ID" "FIREBASE_PROJECT_ID" "required for Firebase config" || true
check_var_pair "AICODERISK_FIREBASE_API_KEY" "FIREBASE_API_KEY" "required for Firebase config" || true
check_var_pair "AICODERISK_FIREBASE_APP_ID" "FIREBASE_APP_ID" "optional Firebase web field" || true
check_var_pair "AICODERISK_FIREBASE_AUTH_DOMAIN" "FIREBASE_AUTH_DOMAIN" "optional Firebase auth domain" || true
check_var_pair "AICODERISK_FIREBASE_FIRESTORE_DATABASE_ID" "FIREBASE_FIRESTORE_DATABASE_ID" "optional Firestore DB ID" || true
check_var_pair "AICODERISK_FIREBASE_STORAGE_BUCKET" "FIREBASE_STORAGE_BUCKET" "optional Firebase storage bucket" || true
check_var_pair "AICODERISK_FIREBASE_MESSAGING_SENDER_ID" "FIREBASE_MESSAGING_SENDER_ID" "optional Firebase field" || true
check_var_pair "AICODERISK_FIREBASE_OAUTH_CLIENT_ID" "FIREBASE_OAUTH_CLIENT_ID" "optional Firebase field" || true
check_var_pair "AICODERISK_FIREBASE_MEASUREMENT_ID" "FIREBASE_MEASUREMENT_ID" "optional Firebase analytics ID" || true
check_var_pair "AICODERISK_FIREBASE_RECAPTCHA_SITE_KEY" "FIREBASE_RECAPTCHA_SITE_KEY" "optional App Check reCAPTCHA key" || true

if [ -f "firebase-applet-config.json" ]; then
  echo "  firebase-applet-config.json      present (disk fallback)"
else
  echo "  firebase-applet-config.json      absent (using env vars)"
fi

echo ""
echo "[4/5] TCP Port Bind Inspection (checking target PORT=$EFFECTIVE_PORT and 3000)"
inspect_port() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    local out
    out="$(ss -ltnp "sport = :$p" 2>/dev/null | tail -n +2 || true)"
    if [ -n "$out" ]; then
      echo "  port $p: BOUND -> $out"
    else
      echo "  port $p: FREE"
    fi
  elif command -v lsof >/dev/null 2>&1; then
    local out
    out="$(lsof -iTCP:"$p" -sTCP:LISTEN -Pn 2>/dev/null || true)"
    if [ -n "$out" ]; then
      echo "  port $p: BOUND"
    else
      echo "  port $p: FREE"
    fi
  else
    echo "  port $p: unable to inspect (neither ss nor lsof found)"
  fi
}

inspect_port "$EFFECTIVE_PORT"
if [ "$EFFECTIVE_PORT" != "3000" ]; then
  inspect_port "3000"
fi

echo ""
echo "[5/5] Live Server Probe"
probe_port="$EFFECTIVE_PORT"
if ! curl -fsS "http://127.0.0.1:${probe_port}/api/health" >/dev/null 2>&1 && [ "$probe_port" != "3000" ]; then
  if curl -fsS "http://127.0.0.1:3000/api/health" >/dev/null 2>&1; then
    probe_port="3000"
  fi
fi

if health_json="$(curl -fsS "http://127.0.0.1:${probe_port}/api/health" 2>/dev/null)"; then
  echo "  /api/health (port $probe_port): 200 OK -> $health_json"
  if curl -fsS "http://127.0.0.1:${probe_port}/manifest.webmanifest" >/dev/null 2>&1; then
    echo "  /manifest.webmanifest:           200 OK"
  else
    echo "  /manifest.webmanifest:           UNREACHABLE"
  fi
  if cfg_json="$(curl -fsS "http://127.0.0.1:${probe_port}/firebase-applet-config.json" 2>/dev/null)"; then
    if command -v node >/dev/null 2>&1; then
      node -e '
        const d = JSON.parse(process.argv[1]);
        console.log("  /firebase-applet-config.json: 200 OK ->", JSON.stringify({
          hasProjectId: Boolean(d.projectId),
          hasApiKey: Boolean(d.apiKey),
          hasAppId: Boolean(d.appId),
          hasFirestoreDbId: Boolean(d.firestoreDatabaseId),
          hasMessagingSenderId: Boolean(d.messagingSenderId),
          hasOAuthClientId: Boolean(d.oAuthClientId),
        }));
      ' "$cfg_json"
    else
      echo "  /firebase-applet-config.json: 200 OK"
    fi
  else
    echo "  /firebase-applet-config.json: 404 or unreachable"
  fi
else
  echo "  /api/health (port $probe_port): NOT RESPONDING"
fi
