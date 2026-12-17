mod ai_security;
mod analyzer;
mod attack_mapping;
mod bundle;
mod config;
mod configuration_scanner;
mod cwe;
mod dependencies;
mod detectors;
mod diagnostics;
mod errors;
mod exporter;
mod handlers;
mod models;
mod parsers;
mod presets;
#[cfg(test)]
mod regression_tests;
mod remediation;
mod rules;
mod scoring;
mod secrets;
mod static_scanner;
mod view_models;

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use tower_http::trace::TraceLayer;

use crate::diagnostics::{
    evaluate_runtime_env_audit, log_startup_diagnostics, resolve_server_port,
};
use crate::handlers::{
    api_analyze_bundle_handler, api_analyze_handler, api_batch_remediate_handler,
    api_preset_handler, capabilities_handler, export_handler, fallback_handler,
    favicon_ico_handler, firebase_config_json_handler, health_handler, htmx_analyze_handler,
    htmx_classic_analyze_handler, htmx_classic_filter_handler, htmx_classic_restore_handler,
    htmx_filter_handler, htmx_preset_handler, htmx_restore_handler, index_handler,
    manifest_handler, solar_shield_icon_handler, static_app_css, static_apple_touch_icon_handler,
    static_favicon_32_handler, static_firebase_client_js, static_htmx_js, static_logo_png_handler,
    static_pwa_192_handler, static_pwa_512_handler, static_pwa_maskable_512_handler,
    static_risk_heatmap_3d_js, static_risk_trendline_js, AppState,
};

const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
script-src 'self' 'unsafe-inline' https://www.gstatic.com https://www.googletagmanager.com; \
style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
font-src 'self' https://fonts.gstatic.com; \
img-src 'self' data: https:; \
connect-src 'self' https://www.gstatic.com https://www.googletagmanager.com https://*.googleapis.com https://*.google-analytics.com https://*.analytics.google.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com; \
frame-src 'self' https://*.firebaseapp.com https://accounts.google.com; \
object-src 'none'; \
base-uri 'self'; \
frame-ancestors 'self' https://aistudio.google.com https://*.usercontent.goog https://*.googleusercontent.com";

pub fn build_http_client() -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::limited(2));

    if let Ok(cert_path) = std::env::var("SSL_CERT_FILE") {
        let trimmed = cert_path.trim();
        if !trimmed.is_empty() {
            if let Ok(pem_bytes) = std::fs::read(trimmed) {
                match reqwest::Certificate::from_pem_bundle(&pem_bytes) {
                    Ok(certs) => {
                        for cert in certs {
                            builder = builder.add_root_certificate(cert);
                        }
                    }
                    Err(_) => {
                        if let Ok(cert) = reqwest::Certificate::from_pem(&pem_bytes) {
                            builder = builder.add_root_certificate(cert);
                        }
                    }
                }
            }
        }
    }

    builder.build().expect("reqwest HTTP client builds cleanly")
}

async fn security_headers_middleware(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    resp
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/favicon.ico", get(favicon_ico_handler))
        .route("/static/app.css", get(static_app_css))
        .route("/static/htmx.min.js", get(static_htmx_js))
        .route("/static/firebase-client.js", get(static_firebase_client_js))
        .route("/static/risk-heatmap-3d.js", get(static_risk_heatmap_3d_js))
        .route("/static/risk-trendline.js", get(static_risk_trendline_js))
        .route("/static/logo.png", get(static_logo_png_handler))
        .route("/static/favicon-32.png", get(static_favicon_32_handler))
        .route(
            "/static/apple-touch-icon.png",
            get(static_apple_touch_icon_handler),
        )
        .route("/static/pwa-192x192.png", get(static_pwa_192_handler))
        .route("/static/pwa-512x512.png", get(static_pwa_512_handler))
        .route(
            "/static/pwa-maskable-512x512.png",
            get(static_pwa_maskable_512_handler),
        )
        .route("/manifest.webmanifest", get(manifest_handler))
        .route("/manifest.json", get(manifest_handler))
        .route(
            "/assets/aistudio/icon_old_efbc8d2f.png",
            get(solar_shield_icon_handler),
        )
        .route(
            "/firebase-applet-config.json",
            get(firebase_config_json_handler),
        )
        .route("/api/health", get(health_handler))
        .route("/api/capabilities", get(capabilities_handler))
        .route("/api/analyze", post(api_analyze_handler))
        .route("/api/analyze-bundle", post(api_analyze_bundle_handler))
        .route("/analyze", post(api_analyze_handler))
        .route("/htmx/analyze", post(htmx_analyze_handler))
        .route("/htmx/restore", post(htmx_restore_handler))
        .route("/htmx/classic-analyze", post(htmx_classic_analyze_handler))
        .route("/htmx/classic-filter", get(htmx_classic_filter_handler))
        .route("/htmx/classic-restore", post(htmx_classic_restore_handler))
        .route("/htmx/preset/:id", get(htmx_preset_handler))
        .route("/api/preset/:id", get(api_preset_handler))
        .route("/htmx/filter", get(htmx_filter_handler))
        .route("/api/export/:format", get(export_handler))
        .route("/api/batch-remediate", post(api_batch_remediate_handler))
        .fallback(fallback_handler)
        .layer(DefaultBodyLimit::max(150 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let dotenv_status = match dotenvy::dotenv() {
        Ok(path) => format!("loaded ({})", path.display()),
        Err(dotenvy::Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            "not found (using process environment)".to_string()
        }
        Err(err) => format!("failed to parse ({})", err),
    };

    let log_spec = std::env::var("AICODERISK_LOG")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("RUST_LOG")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| "ai_code_risk_analyzer=info,tower_http=info".to_string());

    let env_filter = tracing_subscriber::EnvFilter::try_new(&log_spec).unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("ai_code_risk_analyzer=info,tower_http=info")
    });

    tracing_subscriber::fmt().with_env_filter(env_filter).init();

    let port_res = resolve_server_port();
    let env_audit = evaluate_runtime_env_audit();
    log_startup_diagnostics(&dotenv_status, &port_res, &env_audit);

    let state = AppState::new(build_http_client());
    let app = build_router(state);

    match config::validate_firebase_config() {
        Ok(validated_firebase) => {
            tracing::info!(
                source = %validated_firebase.source.label(),
                project_id = %validated_firebase.project_id,
                firestore_database_id = %validated_firebase.firestore_database_id,
                "Firebase boot configuration validated successfully"
            );
            for warn in &validated_firebase.warnings {
                tracing::warn!("{}", warn);
            }
        }
        Err(err) => {
            let all_missing = err.fallback_checked
                && !err.fallback_found
                && err
                    .issues
                    .iter()
                    .all(|i| matches!(i.kind, config::ConfigIssueKind::Missing));
            if all_missing {
                tracing::warn!(
                    "Firebase configuration is not provisioned (no AICODERISK_FIREBASE_* / FIREBASE_* env vars or {}); starting in local workbench mode without cloud sync",
                    config::FIREBASE_RUNTIME_CONFIG_FILE
                );
            } else {
                tracing::warn!(
                    "Firebase configuration is incomplete or invalid (cloud sync disabled until fixed):\n{}",
                    err
                );
            }
        }
    }

    let addr = SocketAddr::from(([0, 0, 0, 0], port_res.port));
    tracing::info!(bind_addr = %addr, "Attempting to bind Axum TCP listener");

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            let hint = match err.kind() {
                std::io::ErrorKind::AddrInUse => format!(
                    "Port {} is already in use by another process (for example, PORT=8080 occupied by nginx/proxy or an existing server). Retry with PORT=3000 or run ./scripts/diagnose_server.sh.",
                    port_res.port
                ),
                std::io::ErrorKind::PermissionDenied => format!(
                    "Permission denied binding to port {} (ports < 1024 or sandboxed network restrictions). Use PORT=3000 or another unprivileged port.",
                    port_res.port
                ),
                std::io::ErrorKind::AddrNotAvailable => {
                    "Local bind address 0.0.0.0 is unavailable in this network namespace.".to_string()
                }
                _ => "Unexpected OS socket bind failure.".to_string(),
            };
            tracing::error!(
                bind_addr = %addr,
                error = %err,
                error_kind = ?err.kind(),
                os_code = ?err.raw_os_error(),
                hint = %hint,
                "Axum server failed to bind TCP listener"
            );
            std::process::exit(1);
        }
    };

    let bound_addr = listener.local_addr().unwrap_or(addr);
    let app_name = config::resolve_app_name();
    let service_name = config::resolve_service_name();
    let database_name = config::resolve_database_name();
    tracing::info!(
        app = %app_name,
        service = %service_name,
        database = %database_name,
        "{} ({}) listening on http://{}",
        app_name,
        service_name,
        bound_addr
    );

    if let Err(err) = axum::serve(listener, app).await {
        tracing::error!(error = %err, "Axum server exited unexpectedly");
        std::process::exit(1);
    }
}
