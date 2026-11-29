# route-rs

Lean, cross-platform Rust AI gateway & inference proxy with an embedded **Dark Holo Web UI**, OAuth2 PKCE subscription login, Gateway API key protection, per-model catalog controls, local `llama.cpp` support, per-account HTTP/SOCKS5 proxies, automatic fallback chains, and SQLite + JSONL logging.

## Features

- **8 Focused Providers**:
  - **Claude** (OAuth2 PKCE subscription login, `claude setup-token`, or Anthropic API key)
  - **Codex / OpenAI** (OAuth2 PKCE with loopback `:1455` + paste-URL fallback, Responses API)
  - **Antigravity / Google** (Google OAuth2 PKCE + `loadCodeAssist` project discovery)
  - **Command Code** (`api.commandcode.ai/provider/v1/chat/completions`)
  - **OpenCode Go** (`opencode.ai/zen/go/v1`, auto-routing OpenAI & Claude target models)
  - **OpenCode Free** (zero-setup built-in provider, enabled by default with a settings toggle)
  - **OpenRouter** (`openrouter.ai/api/v1`)
  - **`llama.cpp` / Local LLM** (proxies `llama-server`, Ollama, or LM Studio + optional managed `llama-server` launcher)
- **Web UI Admin Login**:
  - Auto-generates an initial admin password (`rr-adm-...`) on first boot (printed in the startup banner) or accepts `--admin-token` / `ROUTE_ADMIN_TOKEN`.
  - Protects the Dark Holo Web UI, every `/api/*` endpoint, and `/api/logs/stream` SSE using salted SHA-256 password hashing + `HttpOnly; SameSite=Lax` SQLite session cookies, with in-UI password change & logout-all-devices controls (and `--reset-admin-password` CLI recovery).
- **Gateway API Key Protection**:
  - Auto-generates a secure `rr-sk-...` default key on first boot so `/v1/*` inference endpoints are protected out of the box (`Authorization: Bearer <key>`, `x-api-key: <key>`, or `x-goog-api-key: <key>`).
  - Manage multiple keys (create, copy, reveal, disable/enable, delete, usage counts) or toggle protection in the **API Keys** tab.
- **Model Catalog & Visibility Control**:
  - Dedicated **Models** tab to search, filter, and enable/disable individual models or whole providers exposed in `/v1/models` and accepted by inference (disabled models return `HTTP 403`).
  - **Live Provider Model Sync**: Auto-fetches fresh model lists from connected providers (startup, on account login, and every 30 minutes) plus one-click manual **Fetch from Providers** (all or per-provider) cached in SQLite.
  - Add custom models to any provider and test any active model directly from the **Quick Inference Test** dropdown.
- **Universal Inference Endpoints**:
  - `POST /v1/chat/completions` (OpenAI Chat — Cursor, Cline, OpenCode, SDKs)
  - `POST /v1/messages` (Anthropic Messages — Claude Code)
  - `POST /v1/responses` (OpenAI Responses — Codex CLI)
  - `GET /v1/models`
- **Bidirectional Format Translation**: OpenAI Chat ↔ Anthropic Messages ↔ OpenAI Responses ↔ Gemini/Antigravity (both JSON and live SSE streaming).
- **Proxy & Fallback Engine**: Per-account HTTP/HTTPS/SOCKS5 upstream proxy, priority rotation, automatic 429/5xx cooldowns, and named fallback chains (`smart` → `claude/...` → `antigravity/...` → `local-llm/...`).
- **Dual Logging**: Bundled SQLite (`route.db`) + rotating `requests.jsonl` + real-time SSE log viewer with request/response payload inspection.
- **Single Static Binary**: Pure-Rust `rustls` TLS + bundled SQLite + embedded HTML/CSS/JS Dark Holo Web UI (no Node.js, no OpenSSL, no external assets).

## Quick Start

```bash
cargo run --release
# Opens on http://127.0.0.1:20128/
```

### CLI Options & Environment Variables

```bash
route-rs \
  --host 127.0.0.1 \
  --port 20128 \
  --data-dir ~/.route-rs \
  --api-key my-local-key \
  --proxy socks5h://127.0.0.1:1080
```

## Deploy to Cloudflare Workers Free (Rust WASM + D1)

The [`worker/`](worker/) crate compiles `route-rs` directly to **Cloudflare Workers** (`workers-rs` + **Cloudflare D1** SQLite), sharing `src/models.rs`, `src/translator.rs`, and the embedded Dark Holo Web UI (`src/webui/index.html`) with the native binary.

```bash
# 1. Install the Rust WASM target once
rustup target add wasm32-unknown-unknown

# 2. Create a free Cloudflare D1 database
cd worker
npx wrangler d1 create route-rs-db
# -> Copy the printed `database_id` into worker/wrangler.toml

# 3. Initialize the D1 schema
npx wrangler d1 execute route-rs-db --remote --file=./schema.sql

# 4. (Recommended) Set your Web UI admin password as a Worker secret
npx wrangler secret put ROUTE_ADMIN_TOKEN

# 5. Build & deploy to Cloudflare Workers Free!
npx wrangler deploy
```

> **Tip:** If you skip step 4, opening your deployed `https://route-rs.<subdomain>.workers.dev/` URL shows a **First-Time Setup** screen to create your Web UI admin password in D1. For OAuth login on Workers: Antigravity redirects directly to your Worker HTTPS callback; Claude & Codex use the manual paste-URL/code flow built into the UI.

## Cross-Platform Builds

Because `route-rs` uses pure-Rust `rustls` and `rusqlite` (`bundled`), it compiles cleanly everywhere:

- **Windows**: `cargo build --release`
- **Linux (static musl for VPS/Docker/ARM64)**: `cargo build --release --target x86_64-unknown-linux-musl`
- **macOS (Apple Silicon / Intel)**: `cargo build --release --target aarch64-apple-darwin`
- **Android (Termux)**: `pkg install rust clang && cargo build --release`
