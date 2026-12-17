# route-rs

Lean, cross-platform Rust AI gateway & inference proxy with an embedded **Dark Holo Web UI**, OAuth2 PKCE subscription login, Gateway API key protection, per-model catalog controls, your own OpenAI- and Anthropic-compatible servers, per-account HTTP/SOCKS5 proxies, automatic fallback chains, and SQLite + JSONL logging.

## Features

- **7 Built-in Providers, plus Your Own Servers**:
  - **Claude** (OAuth2 PKCE subscription login, `claude setup-token`, or Anthropic API key)
  - **Codex / OpenAI** (OAuth2 PKCE with loopback `:1455` + paste-URL fallback, Responses API)
  - **Antigravity / Google** (Google OAuth2 PKCE + `loadCodeAssist` project discovery)
  - **Command Code** (`api.commandcode.ai/provider/v1/chat/completions`)
  - **OpenCode Go** (`opencode.ai/zen/go/v1`, auto-routing OpenAI & Claude target models)
  - **OpenCode Free** (zero-setup built-in provider, enabled by default with a settings toggle)
  - **OpenRouter** (`openrouter.ai/api/v1`)
  - **OpenAI-compatible servers** you add yourself (llama.cpp, vLLM, Ollama, LM Studio, Strata, any `/v1/chat/completions` API)
  - **Anthropic-compatible servers** you add yourself (any `/v1/messages` API)

  Each server you add gets a short name, and its models are called `<name>/<model>`, e.g. `strata/qwen3.8` or
  `llamacpp/gemma4-31b`. Its model list is read from the server's `/models`. A bare model name with no prefix goes to
  whichever OpenAI-compatible server lists it. Names of built-in providers (`claude`, `openrouter`, ...) can't be used.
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
- **Proxy & Fallback Engine**: Per-account HTTP/HTTPS/SOCKS5 upstream proxy, priority rotation, automatic 429/5xx cooldowns, and named fallback chains (`smart` → `claude/...` → `antigravity/...` → `<your server>/...`).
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

## OpenCode Free Tier (the 429 "Free models work in OpenCode" error)

The `opencode.ai` free models gate hard on **two independent things** (measured 2026-11-30,
mirrored from the OmniRoute free-tier contract):

1. **Request shape** — `messages[0]` must be the genuine OpenCode CLI system prompt and the
   body must declare the full CLI tool set (`bash`/`edit`/`read`/`write`/`task`/...). A
   lone placeholder tool answers 429 `FreeUsageLimitError` even from a served client.
2. **Client fingerprint** — the upstream serves the identical request from **Bun's native
   fetch** (the OpenCode CLI is a Bun app) and answers 429 to every other HTTP stack,
   including Rust `reqwest`, Node `fetch` and curl.

Because 2 can't be fixed from a Rust process, run the bundled Bun relay
(`relay/opencode-free-relay.js`, a ~90-line pass-through) and point the provider at it:

```bash
bun relay/opencode-free-relay.js                 # listens on 127.0.0.1:20199
OPENCODE_FREE_RELAY_URL=http://127.0.0.1:20199 route-rs
```

With `OPENCODE_FREE_RELAY_URL` set, OpenCode Free dispatch routes to the relay (path
preserved) and automatically sends the canonical CLI body (prompt + tool set from
`assets/opencode-cli-prompt.txt` / `assets/opencode-cli-tools.json`). Optional shared
secret: `OPENCODE_FREE_RELAY_TOKEN` (relay checks the `x-opencode-relay-auth` header;
required when the relay binds to a non-loopback host). Without the env var the old
placeholder contract is kept byte-for-byte (used when route-rs itself runs under Bun).

**Cloudflare Workers build:** the WASM runtime cannot run the relay locally — set the
OpenCode Free account's `base_url` to a relay you run elsewhere, e.g.
`https://your-relay.example.com/inference/v1` (bind that relay with
`OPENCODE_FREE_RELAY_TOKEN` when non-loopback; the worker currently sends no auth header,
so keep it reachable only to trusted callers, e.g. a private tunnel).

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

## One-Click Interactive Install

Works on **Linux**, **macOS**, **Android (Termux)**, and **OpenWrt routers** (`mipsel_24kc`, `aarch64`, `x86_64`):

```bash
curl -fsSL https://raw.githubusercontent.com/adiirfan/route-rs/main/install.sh | sh
```

The installer walks you through:
1. Choosing access mode: **LAN only** (`-lan`), **Private anywhere via Tailscale** (`-full`), **Public HTTPS via Cloudflare Tunnel** (`-full`), or **Full build (configure later in Web UI)** (`-full`).
2. Setting the port, LAN exposure, Gateway `/v1` API key, and Web UI admin password.
3. Installing and enabling the native background service (`systemd`, `launchd`, Termux boot, or OpenWrt `procd`).

To uninstall (keeps your SQLite database):

```bash
curl -fsSL https://raw.githubusercontent.com/adiirfan/route-rs/main/install.sh | sh -s -- --uninstall
```

## Embedded Cloudflare Tunnel & Tailscale Mesh (Web UI + CLI)

With the **`-full`** build (`--features full`, combining `cloudflare-tunnel` and `tailscale-mesh`), both remote transports can be configured, started, stopped, and monitored **live from the Web UI → Remote Access tab** (persisted in SQLite `route.db`, zero CLI restarts needed):

- **Cloudflare Tunnel** (`libcfd`): supports instant Quick Tunnels (`*.trycloudflare.com`) and Named Zero Trust tunnels (token/credentials), with `auto|quic|h2` transport. Can also be pre-configured via `--cf-quick` / `--cf-token` / `ROUTE_CF_*`.
- **Tailscale Mesh** (`arkitekt-mesh`): joins your tailnet directly in userspace without `tailscaled`, showing the clickable Tailscale login link and tailnet IP URLs (`http://100.x.y.z:20128`) directly in the Web UI. Can also be pre-configured via `--ts-enabled` / `--ts-hostname` / `--ts-auth-key` / `--ts-control-url` / `ROUTE_TS_*`.
- Set `--host none` (`ROUTE_HOST=none`) to disable LAN listening and serve solely over Cloudflare Tunnel or Tailscale.

## OpenWrt Router (`ramips/mt7621` / `mipsel_24kc`)

Cross-compile both lean router variants (`-lan` and `-full`) from Linux x86_64:

```bash
bash scripts/build-openwrt-mipsel.sh
```

Router-friendly flags (configured automatically in [`openwrt/route-rs.config`](openwrt/route-rs.config)):
- `--low-ram` (`ROUTE_LOW_RAM=1`): compact multi-thread pool, SQLite `TRUNCATE` journal, 1 MB cache, and batched log writer.
- `--no-log-payloads` (`ROUTE_LOG_PAYLOADS=0`), `--no-jsonl` (`ROUTE_LOG_JSONL=0`), `--max-log-rows 500` (`ROUTE_MAX_LOG_ROWS=500`): minimizes NAND flash writes.

## Cross-Platform Builds

Because `route-rs` uses pure-Rust `rustls` and `rusqlite` (`bundled`), it compiles cleanly everywhere:

- **Windows**: `cargo build --release`
- **Linux (static musl for VPS/Docker/ARM64)**: `cargo build --release --target x86_64-unknown-linux-musl`
- **macOS (Apple Silicon / Intel)**: `cargo build --release --target aarch64-apple-darwin`
- **Android (Termux)**: `pkg install rust clang && cargo build --release`
