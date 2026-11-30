/**
 * OpenCode free-tier relay — run with Bun: `bun relay/opencode-free-relay.js`.
 *
 * The OpenCode free models answer 429 FreeUsageLimitError to every HTTP client except Bun's
 * native fetch (the OpenCode CLI is a Bun app, and the upstream fingerprints the client
 * stack itself: the identical request from reqwest/Node fetch/curl is refused, from Bun it
 * is served). route-rs therefore sends gated free-tier requests here
 * (OPENCODE_FREE_RELAY_URL) and this process re-sends them with Bun's fetch.
 *
 *   POST <path>  -> POST https://opencode.ai<path>, headers and body forwarded unchanged,
 *                   response (status, headers, SSE body) streamed back.
 *   GET /health  -> {"ok":true,...}
 *
 * Env: OPENCODE_FREE_RELAY_PORT (default 20199), OPENCODE_FREE_RELAY_HOST (default 127.0.0.1),
 *      OPENCODE_FREE_RELAY_UPSTREAM (default https://opencode.ai),
 *      OPENCODE_FREE_RELAY_TOKEN (optional shared secret, checked against the
 *      `x-opencode-relay-auth` header; required when the bind host is not loopback).
 */

const PORT = Number(process.env.OPENCODE_FREE_RELAY_PORT || 20199);
const HOST = process.env.OPENCODE_FREE_RELAY_HOST || "127.0.0.1";
const UPSTREAM = (process.env.OPENCODE_FREE_RELAY_UPSTREAM || "https://opencode.ai").replace(/\/+$/, "");
const TOKEN = (process.env.OPENCODE_FREE_RELAY_TOKEN || "").trim();
// Optional path prefix: OPENCODE_FREE_RELAY_STRIP_PREFIX="/zen" makes the relay serve
// /zen/inference/v1/... and forward /inference/v1/... upstream. Lets an internet-facing
// deployment hide behind an unguessable path when headers can't be sent (Workers).
const STRIP_PREFIX = (process.env.OPENCODE_FREE_RELAY_STRIP_PREFIX || "").replace(/\/+$/, "");
const AUTH_HEADER = "x-opencode-relay-auth";
const HOP_BY_HOP = new Set(["host", "connection", "content-length", "accept-encoding", "transfer-encoding", AUTH_HEADER]);
const STRIP_RESPONSE = new Set(["content-encoding", "content-length", "transfer-encoding"]);

function isLoopbackHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "localhost" || host === "::1") return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  return !!m && m.slice(1).every((n) => Number(n) <= 255) && m[1] === "127";
}

function sameSecret(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function json(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

if (TOKEN === "" && !isLoopbackHost(HOST)) {
  throw new Error("OPENCODE_FREE_RELAY_HOST is not loopback: set OPENCODE_FREE_RELAY_TOKEN");
}

Bun.serve({
  port: PORT,
  hostname: HOST,
  idleTimeout: 255,
  async fetch(req) {
    const url = new URL(req.url);
    if (req.method === "GET" && url.pathname === "/health") {
      return json(200, { ok: true, upstream: UPSTREAM, runtime: `bun ${process.versions.bun ?? ""}` });
    }
    if (req.method !== "POST") return json(405, { error: "method not allowed" });
    let path = url.pathname;
    if (STRIP_PREFIX) {
      if (!path.startsWith(STRIP_PREFIX + "/")) return json(404, { error: "not found" });
      path = path.slice(STRIP_PREFIX.length);
    }
    if (TOKEN && !sameSecret(req.headers.get(AUTH_HEADER) || "", TOKEN)) {
      return json(401, { error: "relay authentication required" });
    }
    const headers = {};
    for (const [name, value] of req.headers) {
      if (!HOP_BY_HOP.has(name.toLowerCase())) headers[name] = value;
    }
    let upstream;
    try {
      upstream = await fetch(`${UPSTREAM}${path}${url.search}`, {
        method: "POST",
        headers,
        body: await req.arrayBuffer(),
        signal: req.signal,
        proxy: false, // direct egress, ignore inherited HTTP(S)_PROXY
      });
    } catch (err) {
      console.warn(`[opencode-free-relay] upstream failure: ${err instanceof Error ? err.message : err}`);
      return json(502, { error: "relay upstream failure" });
    }
    const out = {};
    for (const [name, value] of upstream.headers) {
      if (!STRIP_RESPONSE.has(name.toLowerCase())) out[name] = value;
    }
    return new Response(upstream.body, { status: upstream.status, headers: out });
  },
});

console.log(`[opencode-free-relay] listening on http://${HOST}:${PORT} -> ${UPSTREAM}`);
