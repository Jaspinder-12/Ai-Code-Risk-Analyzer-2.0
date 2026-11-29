# ==============================================================================
# Production Dockerfile for AI Code Risk Analyzer (Full-Stack Rust)
# Multi-stage build for minimal image size, memory safety, and performance.
# ==============================================================================

# ------------------------------------------------------------------------------
# Stage 1: Rust Release Builder
# ------------------------------------------------------------------------------
FROM rust:1.85-bookworm AS builder

WORKDIR /app

# Cache dependencies first
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src

# Copy full Rust codebase, Askama templates, and static assets
COPY src/ ./src/
COPY templates/ ./templates/
COPY static/ ./static/

# Touch main.rs so Cargo rebuilds with actual source
RUN touch src/main.rs && cargo build --release

# ------------------------------------------------------------------------------
# Stage 2: Minimal Debian Slim Runner
# ------------------------------------------------------------------------------
FROM debian:bookworm-slim AS runner

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --create-home --shell /bin/bash appuser

ENV RUST_LOG=ai_code_risk_analyzer=info,tower_http=info
ENV PORT=3000

COPY --from=builder /app/target/release/ai_code_risk_analyzer /usr/local/bin/ai_code_risk_analyzer

USER appuser

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:3000/api/health || exit 1

CMD ["ai_code_risk_analyzer"]
