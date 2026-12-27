// ScrubGate Cloudflare Worker — main entrypoint.

import { authorizeFreeTier, verifyStripeSessionAndMintKey, referralInfo, apiKeyOf, incrementStat, getStats, CORS_HEADERS, site } from "./payments.js";
import { buildAgentCard, buildMcpServerCard, buildLlmsTxt, buildOpenApiSpec } from "./protocols.js";
import { authorizePaidOnly, buildWellKnownX402, handlePaidMcpRequest, handleA2ARequest, handleMcpRequest } from "./discovery.js";
import { doScrub, doAudit, doRestore, loadCertificate } from "./service.js";
import { PATTERN_COUNTS } from "./engine.js";
import { renderHomeHtml, renderCertHtml, renderNotFoundHtml, renderBadgeSvg, LOGO_SVG } from "./ui.js";

function jsonRes(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders },
  });
}

function payRes(pr) {
  return new Response(JSON.stringify(pr.body, null, 2), { status: 402, headers: pr.headers });
}

async function readBody(request, url) {
  if (request.method === "GET") {
    const t = url.searchParams.get("text");
    if (t === null) return {};
    const o = { text: t };
    for (const k of ["preset", "reversible", "certificate", "restore_token", "restore_key"]) if (url.searchParams.has(k)) o[k] = url.searchParams.get(k);
    return o;
  }
  const ct = request.headers.get("content-type") || "";
  const raw = await request.text();
  if (!raw.trim()) return {};
  if (ct.includes("application/x-www-form-urlencoded")) return Object.fromEntries(new URLSearchParams(raw));
  if (ct.startsWith("text/plain")) return { text: raw };
  try { return JSON.parse(raw); } catch { return null; }
}

async function runOp(request, url, env, op) {
  const body = await readBody(request, url);
  if (body === null) return jsonRes({ ok: false, error: "Invalid JSON body." }, 400);
  return { body };
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const m = request.method;

    try {
      if (path === "/" && m === "GET") {
        ctx.waitUntil(incrementStat(env, "visits", 1));
        const stats = await getStats(env);
        return new Response(renderHomeHtml(env, stats), { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
      }

      if (path === "/favicon.ico" || path === "/favicon.svg" || path === "/apple-touch-icon.png") {
        return new Response(LOGO_SVG, { status: 200, headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=86400" } });
      }

      if (path === "/robots.txt") {
        return new Response("User-agent: *\nAllow: /\nSitemap: " + site(env) + "/\n", { headers: { "Content-Type": "text/plain; charset=utf-8" } });
      }

      if (path === "/api/health" || path === "/health") {
        return jsonRes({
          ok: true,
          service: "scrubgate",
          version: "1.0.0",
          zero_retention: true,
          secret_patterns: PATTERN_COUNTS.secrets,
          pii_patterns: PATTERN_COUNTS.pii,
          stripe_configured: Boolean(env.STRIPE_SECRET_KEY),
          kv_configured: Boolean(env.SCRUBGATE_KV),
          x402_enabled: true,
          x402_price_usdc: 0.005,
          solana_pay_to: env.SOLANA_PAY_TO,
          free_daily_limit: parseInt(env.FREE_DAILY_LIMIT || "5", 10),
          referral_bonus_percent: 20,
          timestamp: new Date().toISOString(),
        });
      }

      if (path === "/api/stats") return jsonRes({ ok: true, stats: await getStats(env) });

      if (path === "/.well-known/agent.json" || path === "/.well-known/agent-card.json") return jsonRes(buildAgentCard(env), 200, { "Cache-Control": "public, max-age=300" });
      if (path === "/.well-known/mcp.json" || path === "/.well-known/mcp/server-card.json") return jsonRes(buildMcpServerCard(env), 200, { "Cache-Control": "public, max-age=300" });
      if (path === "/llms.txt") return new Response(buildLlmsTxt(env), { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS, "Cache-Control": "public, max-age=300" } });
      if (path === "/openapi.json") return jsonRes(buildOpenApiSpec(env), 200, { "Cache-Control": "public, max-age=300" });
      if (path === "/.well-known/x402" || path === "/.well-known/x402.json") return jsonRes(buildWellKnownX402(env), 200, { "Cache-Control": "public, max-age=300" });

      // Free-tier operations
      const freeOps = { "/api/scrub": ["scrub", doScrub], "/api/audit": ["audit", doAudit], "/api/restore": ["restore", doRestore] };
      if (freeOps[path] && (m === "POST" || m === "GET")) {
        const r = await runOp(request, url, env, freeOps[path][0]);
        if (r instanceof Response) return r;
        const auth = await authorizeFreeTier(request, env, path);
        if (!auth.authorized) return payRes(auth.paymentRequired);
        const out = await freeOps[path][1](env, r.body);
        if (!out.ok) return jsonRes({ ok: false, error: out.error }, out.status || 400);
        return jsonRes({ ...out.response, billing: auth.billing });
      }

      // Direct-402 x402 operations
      const paidOps = { "/api/x402/scrub": ["scrub", doScrub], "/api/x402/audit": ["audit", doAudit], "/api/x402/restore": ["restore", doRestore] };
      if (paidOps[path]) {
        if (m !== "POST" && m !== "GET") return jsonRes({ ok: false, error: "Method not allowed" }, 405);
        const auth = await authorizePaidOnly(request, env, paidOps[path][0], m);
        if (!auth.authorized) return payRes(auth.paymentRequired);
        const r = await runOp(request, url, env, paidOps[path][0]);
        if (r instanceof Response) return r;
        const out = await paidOps[path][1](env, r.body);
        if (!out.ok) return jsonRes({ ok: false, error: out.error }, out.status || 400);
        return jsonRes({ ...out.response, billing: auth.billing });
      }

      // Certificates
      if (path.startsWith("/cert/") && m === "GET") {
        const id = path.slice(6);
        const cert = await loadCertificate(env, id);
        if (!cert) {
          if (url.searchParams.get("format") === "json") return jsonRes({ ok: false, error: "Certificate not found" }, 404);
          return new Response(renderNotFoundHtml(env, id), { status: 404, headers: { "Content-Type": "text/html; charset=utf-8" } });
        }
        if (url.searchParams.get("format") === "json") return jsonRes({ ok: true, certificate: cert }, 200, { "Cache-Control": "public, max-age=300" });
        return new Response(renderCertHtml(env, cert), { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300" } });
      }

      if (path === "/api/badge.svg" && m === "GET") {
        const cert = await loadCertificate(env, url.searchParams.get("id") || "");
        return new Response(renderBadgeSvg(cert), { status: 200, headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=600", ...CORS_HEADERS } });
      }

      // Stripe session -> API key (+ referral bonus)
      if (path === "/api/verify-session" && (m === "GET" || m === "POST")) {
        let sid = url.searchParams.get("session_id") || "";
        let ref = url.searchParams.get("ref") || "";
        if (m === "POST" && !sid) {
          const b = await readBody(request, url);
          sid = b?.session_id || "";
          ref = ref || b?.ref || "";
        }
        const out = await verifyStripeSessionAndMintKey(env, sid, ref);
        return jsonRes(out, out.ok ? 200 : 400);
      }

      // Referral info
      if (path === "/api/referral" && (m === "GET" || m === "POST")) {
        const key = apiKeyOf(request, url);
        const out = await referralInfo(env, key);
        return jsonRes(out, out.ok ? 200 : (out.error === "Invalid API key." ? 404 : 400));
      }

      // MCP
      if (path === "/mcp") {
        if (m === "GET") return jsonRes(buildMcpServerCard(env), 200);
        if (m === "POST") return handleMcpRequest(request, env);
        return jsonRes({ ok: false, error: "Method not allowed" }, 405);
      }
      if (path === "/paid/mcp" || path === "/mcp/paid" || path === "/paid") {
        if (m === "GET") return jsonRes({ ...buildMcpServerCard(env), name: "scrubgate-paid", endpoint: site(env) + path, pricing: { free_daily_limit: 0, x402_usdc_per_call: 0.005 } }, 200);
        if (m === "POST") return handlePaidMcpRequest(request, env);
        return jsonRes({ ok: false, error: "Method not allowed" }, 405);
      }

      // A2A
      if (path === "/a2a") {
        if (m === "GET") return jsonRes(buildAgentCard(env), 200);
        if (m === "POST") return handleA2ARequest(request, env, buildAgentCard);
        return jsonRes({ ok: false, error: "Method not allowed" }, 405);
      }

      return jsonRes({ ok: false, error: "Not found", docs: site(env) + "/llms.txt" }, 404);
    } catch (err) {
      return jsonRes({ ok: false, error: "Internal error: " + (err?.message || String(err)) }, 500);
    }
  },
};
