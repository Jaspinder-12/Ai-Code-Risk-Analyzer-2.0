# Firebase, Firestore & Infrastructure Migration Guide

This guide documents how to safely migrate **AI Code Risk Analyzer** (`ai-code-risk-analyzer`) away from legacy or generated Firebase/GCP project identifiers (such as `dependable-circle-9cxst`) **without losing any user profiles, scan histories, Firestore indexes, or authentication access**.

---

## 1. Resource Mutability Assessment

| Resource | In-Place Rename Supported? | Safe Migration Strategy |
|---|---|---|
| **Application Display Name** | Yes (Firebase Console) | Renamed to `AI Code Risk Analyzer` across web manifest, HTML metadata, exports, and UI. |
| **Web App / Service Slug** | Yes (`ai-code-risk-analyzer-api`) | Updated in `docker-compose.yml`, `/api/health`, startup logs, and `AICODERISK_SERVICE_NAME`. |
| **Logical Database Label** | Yes (`ai_code_risk_analyzer`) | Exposed via `/api/health` (`AICODERISK_DATABASE_NAME`) while preserving Firestore document paths. |
| **Firebase `projectId` (`dependable-circle-9cxst`)** | **No (Immutable)** | Provision target project `ai-code-risk-analyzer` and migrate data via `gcloud firestore export/import`. |
| **Firebase Storage Bucket** | **No (Immutable)** | Provision target bucket on target project and copy objects non-destructively via `gsutil -m cp -r`. |
| **Firestore Subcollections** (`/users/{uid}`, `/users/{uid}/private/info`, `/users/{uid}/scans/{scanId}`) | **Preserved** | Keep identical paths and `firestore.rules` schema during export/import to avoid breaking client sync. |
| **Browser `localStorage` Keys** | Yes (Non-Destructive) | Frontend auto-migrates legacy `aicoderisk_scan_history_v1`, `aicoderisk_risk_trend_v1`, and `aicode_theme` on first load. |

---

## 2. Backward-Compatible Environment Resolution

The Rust backend prioritizes `AICODERISK_*` environment variables and falls back cleanly to legacy keys so existing deployments continue working with zero downtime:

| Primary (`AICODERISK_*`) | Legacy Fallbacks | Purpose | Default |
|---|---|---|---|
| `AICODERISK_APP_NAME` | — | Application display name across manifest, `/api/health`, & errors | `AI Code Risk Analyzer` |
| `AICODERISK_PROJECT_SLUG` | — | Canonical project slug exposed in `/api/health` | `ai-code-risk-analyzer` |
| `AICODERISK_APP_DESCRIPTION` | — | Platform description in Web App Manifest | Official platform description |
| `AICODERISK_PORT` | `PORT` | HTTP listen port (skips colliding `NGINX_PORT`) | `3000` |
| `AICODERISK_APP_URL` | `APP_URL` | Canonical origin for `<link rel="canonical">` & `og:url` | *(unset)* |
| `AICODERISK_LOG` | `RUST_LOG` | `tracing` log filter (validated safely) | `ai_code_risk_analyzer=info,tower_http=info` |
| `AICODERISK_SERVICE_NAME` | — | Backend service name in `/api/health` & logs | `ai-code-risk-analyzer-api` |
| `AICODERISK_DATABASE_NAME` | — | Logical DB name in `/api/health` & logs | `ai_code_risk_analyzer` |
| `AICODERISK_GEMINI_MODEL` | `GEMINI_MODEL` | Google Gemini model ID used by `src/analyzer.rs` | `gemini-4-hydrogen` |
| `AICODERISK_GEMINI_API_KEY` | `GEMINI_API_KEY`, `GOOGLE_API_KEY` | Server-side Gemini contextual audit key | *(optional)* |
| `AICODERISK_FIREBASE_*` | `FIREBASE_*`, `firebase-applet-config.json` | All 10 runtime Firebase web fields (`PROJECT_ID`, `API_KEY`, `APP_ID`, `AUTH_DOMAIN`, `FIRESTORE_DATABASE_ID`, `STORAGE_BUCKET`, `MESSAGING_SENDER_ID`, `OAUTH_CLIENT_ID`, `MEASUREMENT_ID`, `RECAPTCHA_SITE_KEY`) | *(local-only if unset)* |

---

## 3. Non-Destructive Firestore Data Migration (`dependable-circle-9cxst` -> New Project)

> **Never delete the source database (`dependable-circle-9cxst`) before verifying record counts, authentication, and security rules in the target project.**

### Step 1: Export Existing Firestore Documents (Read-Only Snapshot)
```bash
SOURCE_PROJECT="dependable-circle-9cxst"
TARGET_PROJECT="ai-code-risk-analyzer" # or your new GCP/Firebase project ID
BACKUP_BUCKET="gs://${SOURCE_PROJECT}-firestore-backup-$(date +%Y%m%d)"

gcloud config set project "${SOURCE_PROJECT}"
gcloud storage buckets create "${BACKUP_BUCKET}" --location=asia-southeast1

# Export all collections (/users, /users/*/private, /users/*/scans) without modifying source data
gcloud firestore export "${BACKUP_BUCKET}/snapshot"
```

### Step 2: Provision Target Firebase Project & Security Rules
1. Create or select the target Firebase project (`${TARGET_PROJECT}`) and enable **Firestore** and **Firebase Authentication (Google Sign-In provider)**.
2. Deploy `firestore.rules` and `firebase-blueprint.json` schema constraints to the target project:
   ```bash
   firebase use "${TARGET_PROJECT}"
   firebase deploy --only firestore:rules
   ```
3. Grant the target project's Firestore service agent read access to `${BACKUP_BUCKET}`:
   ```bash
   TARGET_NUMBER="$(gcloud projects describe "${TARGET_PROJECT}" --format='value(projectNumber)')"
   gcloud storage buckets add-iam-policy-binding "${BACKUP_BUCKET}" \
     --member="serviceAccount:service-${TARGET_NUMBER}@gcp-sa-firestore.iam.gserviceaccount.com" \
     --role="roles/storage.objectViewer"
   ```

### Step 3: Import Snapshot Into Target Firestore
```bash
gcloud config set project "${TARGET_PROJECT}"
gcloud firestore import "${BACKUP_BUCKET}/snapshot"
```
If using a named Firestore database (`AICODERISK_FIREBASE_FIRESTORE_DATABASE_ID=ai_code_risk_analyzer`), pass `--database="${TARGET_DB_ID}"` to `gcloud firestore import`.

### Step 4: Configure OAuth Redirect URIs & Authorized Domains
1. In **Firebase Console -> Authentication -> Settings -> Authorized domains**, add `localhost` and your active Cloud Run development/shared hostnames:
   - `ais-dev-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app`
   - `ais-pre-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app`
2. In **Google Cloud Console -> APIs & Services -> Credentials -> OAuth 2.0 Client IDs**:
   - Update **Authorized JavaScript origins** (`https://ais-dev-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app`, `https://ais-pre-vpii5ntwxci5uiptqt6z26-158633187933.asia-southeast1.run.app`).
   - Update **Authorized redirect URIs** (`https://${TARGET_PROJECT}.firebaseapp.com/__/auth/handler` and `https://<your-domain>/__/auth/handler`).
3. Restrict the Web API Key (`AICODERISK_FIREBASE_API_KEY`) by HTTP referrer to your approved domains.

### Step 5: Cut Over Runtime Configuration & Verify
1. Update deployment secrets / `.env` to set `AICODERISK_FIREBASE_*` (or update gitignored `firebase-applet-config.json`) to the target project values.
2. Restart the service and verify:
   ```bash
   ./scripts/diagnose_server.sh
   curl -fsS http://127.0.0.1:3000/api/health
   curl -fsS http://127.0.0.1:3000/manifest.webmanifest
   ```
3. Sign in with an existing Google account in the browser and verify `/users/{uid}/scans` history and Security Risk Trendline entries appear intact.
4. Keep `dependable-circle-9cxst` in read-only standby until all active users have migrated cleanly.
