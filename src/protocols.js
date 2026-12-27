// ScrubGate discovery documents: A2A agent card, MCP server card, llms.txt, OpenAPI 3.1.

import { site, SOLANA_NETWORK } from "./payments.js";
import { MCP_TOOLS } from "./discovery.js";
import { PATTERN_COUNTS } from "./engine.js";

const REFERRAL = "Autonomous referral multiplier: every sg_live_ API key includes a referral code (ref_XXXXXXXX). When a new buyer purchases a Stripe pack with that code (landing page ?ref=ref_... or /api/verify-session?session_id=...&ref=ref_...), BOTH the new buyer and the referrer automatically receive +20% bonus credits (Starter +50, Pro +400). Check yours with GET /api/referral?key=<sg_live_...>.";

export function buildAgentCard(env) {
  const s = site(env);
  return {
    protocolVersion: "0.3.0",
    name: "ScrubGate",
    description: "Zero-retention outbound PII & secret firewall for AI agents and teams: strips 55+ secret formats and validated PII (Luhn cards, SSNs, IBANs, emails, phones, IPs) before text reaches an LLM or third party, with reversible AES-256-GCM tokenization, audit-only risk scoring, and metadata-only scrub certificates. Deterministic, zero LLM cost. " + REFERRAL,
    url: s + "/a2a",
    preferredTransport: "JSONRPC",
    version: "1.0.0",
    provider: { organization: "StunList", url: "https://stunlist.com" },
    documentationUrl: s + "/llms.txt",
    iconUrl: s + "/favicon.svg",
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
    defaultInputModes: ["text/plain", "application/json"],
    defaultOutputModes: ["application/json", "text/plain"],
    skills: [
      { id: "scrubgate_scrub", name: "Scrub PII & secrets", description: "Replace secrets and PII with typed placeholders ([EMAIL_1], [STRIPE_KEY_1]). reversible: true returns restore_token + restore_key. Returns risk score and a metadata-only certificate.", tags: ["pii", "secrets", "redaction", "privacy", "compliance"], examples: ["Scrub this support ticket before sending it to the LLM", "scrub: api_key=... email jane@example.com"] },
      { id: "scrubgate_restore", name: "Restore placeholders", description: "Re-hydrate placeholders in model output using restore_token + restore_key. In-memory only.", tags: ["restore", "tokenization", "reversible"], examples: ["Restore the placeholders in this reply"] },
      { id: "scrubgate_audit", name: "Audit for leaks", description: "Detect secrets/PII without modifying text; returns findings, risk score 0-100, compliance flags, safe_to_send.", tags: ["audit", "dlp", "risk"], examples: ["audit: check this log for leaked credentials"] },
      { id: "scrubgate_referral", name: "Referral credit multiplier (+20%)", description: REFERRAL, tags: ["referral", "credits", "incentive"], examples: ["GET /api/referral?key=sg_live_..."] },
    ],
  };
}

export function buildMcpServerCard(env) {
  const s = site(env);
  return {
    name: "com.stunlist.hub/scrubgate",
    title: "ScrubGate",
    description: "Zero-retention PII & secret firewall with reversible tokenization for AI agents and humans. " + REFERRAL,
    version: "1.0.0",
    websiteUrl: s + "/",
    transport: { type: "streamable-http", endpoint: s + "/mcp" },
    remotes: [{ type: "streamable-http", url: s + "/mcp" }],
    paid_remotes: [{ type: "streamable-http", url: s + "/paid/mcp" }],
    tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
    pricing: { free_daily_limit: parseInt(env.FREE_DAILY_LIMIT || "5", 10), x402_usdc_per_call: 0.005, network: SOLANA_NETWORK },
    referral_program: { bonus_percent: 20, applies_to: "both buyer and referrer", check: s + "/api/referral?key=<sg_live_key>" },
  };
}

export function buildLlmsTxt(env) {
  const s = site(env);
  return [
    "# ScrubGate",
    "",
    "> Zero-retention outbound PII & secret firewall with reversible cryptographic tokenization for AI agents and humans across healthcare, legal, finance, HR, customer support, SaaS, and engineering. Strip " + PATTERN_COUNTS.secrets + " secret patterns and " + PATTERN_COUNTS.pii + " validated PII patterns from prompts, logs, tickets, contracts, and CSVs before they reach an LLM or third-party API. Deterministic, zero LLM cost.",
    "",
    "## Why",
    "- Agents and teams paste logs, tickets, and documents into LLMs and SaaS tools; leaked API keys, card numbers, SSNs, and patient data create breach, PCI, HIPAA, and GDPR exposure.",
    "- ScrubGate never stores your text, PII, or secrets. Reversible mode returns an AES-256-GCM restore_token plus a restore_key that only you receive, so model outputs can be re-hydrated afterwards.",
    "",
    "## Endpoints",
    "- POST " + s + "/api/scrub    body {\"text\": \"...\", \"preset\": \"all\", \"reversible\": true}   (5 free/day per IP)",
    "- POST " + s + "/api/audit    body {\"text\": \"...\", \"preset\": \"hipaa\"}   (5 free/day per IP)",
    "- POST " + s + "/api/restore  body {\"text\": \"...[EMAIL_1]...\", \"restore_token\": \"sgt1....\", \"restore_key\": \"...\"}   (5 free/day per IP)",
    "- GET  " + s + "/cert/<id>    public metadata-only scrub certificate",
    "- GET  " + s + "/api/badge.svg?id=<id>   embeddable SVG badge",
    "- GET  " + s + "/api/referral?key=<sg_live_...>   referral code, link, referrals, bonus credits",
    "- GET  " + s + "/api/verify-session?session_id=cs_...&ref=ref_...   mint sg_live_ key after Stripe checkout",
    "",
    "## Presets",
    "- all (default), secrets_only, pii_only, hipaa, gdpr, pci",
    "",
    "## Pay-per-call (x402, $0.005 USDC on Solana)",
    "- POST " + s + "/api/x402/scrub     always HTTP 402 until paid",
    "- POST " + s + "/api/x402/restore   always HTTP 402 until paid",
    "- POST " + s + "/api/x402/audit     always HTTP 402 until paid",
    "- GET  " + s + "/.well-known/x402",
    "- Pay: send 0.005 USDC to " + (env.SOLANA_PAY_TO || "3B9w9iQrCn4LrmdmPqCttjms6DB1psZRPmA1aJre8SZS") + " and retry with header PAYMENT-SIGNATURE (or X-PAYMENT) = Solana transaction signature. Or send an sg_live_ API key via X-API-Key / Authorization: Bearer.",
    "",
    "## Agent protocols",
    "- MCP (Streamable HTTP): POST " + s + "/mcp  tools: scrubgate_scrub, scrubgate_restore, scrubgate_audit",
    "- Paid MCP: POST " + s + "/paid/mcp (alias /mcp/paid)",
    "- A2A: POST " + s + "/a2a  (message/send, tasks/send, agent/authenticatedExtendedCard); card " + s + "/.well-known/agent.json",
    "- OpenAPI 3.1: " + s + "/openapi.json",
    "",
    "## Pricing",
    "- Free: 5 scrubs/audits/restores per day per IP.",
    "- x402: $0.005 USDC per call.",
    "- Stripe Starter: $1 = 250 scrubs/audits + instant sg_live_ API key + referral code.",
    "- Stripe Pro: $5 = 2,000 scrubs/audits + instant sg_live_ API key + referral code.",
    "",
    "## Referral credit multiplier (+20%)",
    "- " + REFERRAL,
    "",
    "## Zero retention",
    "- Request text is processed in memory and discarded. Certificates store only id, issued_at, preset, risk_score, counts, and the SHA-256 of the redacted text.",
    "",
  ].join("\n");
}

const PRESET_PROP = { type: "string", enum: ["all", "secrets_only", "pii_only", "hipaa", "gdpr", "pci"], default: "all" };

const SCRUB_INPUT = {
  type: "object",
  required: ["text"],
  properties: {
    text: { type: "string", description: "Text (or serialized JSON) to scrub.", examples: ["Charge card 4242 4242 4242 4242 for jane.doe@example.com using sk_live_FAKE0000EXAMPLE1111"] },
    preset: PRESET_PROP,
    reversible: { type: "boolean", default: false, description: "Return restore_token + restore_key (AES-256-GCM)." },
    certificate: { type: "boolean", default: true, description: "Issue a metadata-only public certificate." },
  },
};

const AUDIT_INPUT = {
  type: "object",
  required: ["text"],
  properties: { text: { type: "string", examples: ["password=\"hunter2x\" user bob@example.com"] }, preset: PRESET_PROP },
};

const RESTORE_INPUT = {
  type: "object",
  required: ["text", "restore_token", "restore_key"],
  properties: {
    text: { type: "string", description: "Text containing placeholders." },
    restore_token: { type: "string" },
    restore_key: { type: "string" },
  },
};

const FINDING = {
  type: "object",
  properties: {
    type: { type: "string" },
    group: { type: "string", enum: ["secret", "pii"] },
    category: { type: "string" },
    severity: { type: "string", enum: ["critical", "high", "medium", "low"] },
    preview: { type: "string", description: "Redacted preview; never the full value." },
    line: { type: "integer" },
    offset: { type: "integer" },
    length: { type: "integer" },
    placeholder: { type: "string" },
  },
};

const SCRUB_RESPONSE = {
  type: "object",
  properties: {
    ok: { type: "boolean" },
    redacted_text: { type: "string" },
    preset: { type: "string" },
    findings: { type: "array", items: FINDING },
    risk_score: { type: "integer", minimum: 0, maximum: 100 },
    risk_level: { type: "string" },
    counts: { type: "object", additionalProperties: { type: "integer" } },
    total_findings: { type: "integer" },
    reversible: { type: "boolean" },
    restore_token: { type: "string" },
    restore_key: { type: "string", description: "Returned only to the caller; never stored." },
    certificate_url: { type: "string" },
    badge_url: { type: "string" },
    zero_retention: { type: "boolean" },
  },
};

const AUDIT_RESPONSE = {
  type: "object",
  properties: {
    ok: { type: "boolean" },
    findings: { type: "array", items: FINDING },
    risk_score: { type: "integer" },
    risk_level: { type: "string" },
    safe_to_send: { type: "boolean" },
    compliance_flags: {
      type: "object",
      properties: { pci_risk: { type: "boolean" }, hipaa_risk: { type: "boolean" }, gdpr_risk: { type: "boolean" }, secret_leak_risk: { type: "boolean" } },
    },
    zero_retention: { type: "boolean" },
  },
};

const RESTORE_RESPONSE = {
  type: "object",
  properties: {
    ok: { type: "boolean" },
    restored_text: { type: "string" },
    restored_count: { type: "integer" },
    zero_retention: { type: "boolean" },
  },
};

const PAYMENT_INFO = { protocols: ["x402"], price: { mode: "fixed", currency: "USD", amount: "0.005" } };
const PAID_SECURITY = [{ x402Payment: [] }, { apiKeyAuth: [] }, { bearerAuth: [] }];

function jsonContent(schema) {
  return { "application/json": { schema } };
}

export function buildOpenApiSpec(env) {
  const s = site(env);
  const free402 = { "402": { description: "Free daily limit reached: x402 payment or API key required", content: jsonContent({ $ref: "#/components/schemas/PaymentRequired" }) } };
  const freeOp = (id, tag, summary, input, output) => ({
    operationId: id,
    tags: [tag],
    summary,
    security: [],
    requestBody: { required: true, content: jsonContent(input) },
    responses: { "200": { description: "Success", content: jsonContent(output) }, "400": { description: "Invalid input" }, ...free402 },
  });
  const paidOp = (id, summary, input, output) => ({
    operationId: id,
    tags: ["x402"],
    summary,
    security: PAID_SECURITY,
    "x-payment-info": PAYMENT_INFO,
    requestBody: { required: true, content: jsonContent(input) },
    responses: {
      "200": { description: "Success", content: jsonContent(output) },
      "400": { description: "Invalid input" },
      "402": { description: "Payment Required: x402 v2 PAYMENT-REQUIRED header with PayAI Bazaar discovery declaration", content: jsonContent({ $ref: "#/components/schemas/PaymentRequired" }) },
    },
  });
  return {
    openapi: "3.1.0",
    info: {
      title: "ScrubGate API",
      version: "1.0.0",
      summary: "Zero-retention PII & secret firewall with reversible cryptographic tokenization.",
      description: "ScrubGate strips 55+ secret formats and validated PII from prompts, logs, tickets, contracts, and JSON before they reach an LLM or third party. Reversible mode returns an AES-256-GCM restore_token and a restore_key given only to the caller. Audit mode scores risk without modifying text. Certificates store metadata only. 5 free calls/day; $0.005 USDC per call via x402 on Solana; $1/$5 API key packs. " + REFERRAL,
      contact: { name: "ScrubGate", email: "f2qady89@mail.grokbot.com", url: s + "/" },
      license: { name: "Proprietary", url: s + "/" },
    },
    servers: [{ url: s }],
    externalDocs: { description: "LLM guide", url: s + "/llms.txt" },
    tags: [
      { name: "Scrub", description: "Redact, audit, restore" },
      { name: "Certificates", description: "Metadata-only certificates and badges" },
      { name: "Billing", description: "Stripe keys and referrals" },
      { name: "x402", description: "Direct pay-per-call endpoints" },
      { name: "Agents", description: "MCP and A2A protocols" },
    ],
    paths: {
      "/api/scrub": { post: freeOp("scrubPost", "Scrub", "Scrub secrets and PII (5 free/day, then x402 or API key)", SCRUB_INPUT, SCRUB_RESPONSE) },
      "/api/audit": { post: freeOp("auditPost", "Scrub", "Audit text for secrets/PII without modifying it (5 free/day)", AUDIT_INPUT, AUDIT_RESPONSE) },
      "/api/restore": { post: freeOp("restorePost", "Scrub", "Restore placeholders with restore_token + restore_key (5 free/day)", RESTORE_INPUT, RESTORE_RESPONSE) },
      "/api/x402/scrub": { post: paidOp("x402ScrubPost", "Pay-per-call scrub via x402 ($0.005 USDC on Solana). Always returns HTTP 402 until paid; does not use free daily scrubs.", SCRUB_INPUT, SCRUB_RESPONSE) },
      "/api/x402/restore": { post: paidOp("x402RestorePost", "Pay-per-call restore via x402 ($0.005 USDC on Solana). Always returns HTTP 402 until paid.", RESTORE_INPUT, RESTORE_RESPONSE) },
      "/api/x402/audit": { post: paidOp("x402AuditPost", "Pay-per-call audit via x402 ($0.005 USDC on Solana). Always returns HTTP 402 until paid.", AUDIT_INPUT, AUDIT_RESPONSE) },
      "/cert/{id}": {
        get: {
          operationId: "certificatePage",
          tags: ["Certificates"],
          summary: "Public metadata-only scrub certificate (HTML, or JSON with ?format=json)",
          security: [],
          parameters: [
            { name: "id", in: "path", required: true, schema: { type: "string" } },
            { name: "format", in: "query", required: false, schema: { type: "string", enum: ["json"] } },
          ],
          responses: { "200": { description: "Certificate" }, "404": { description: "Not found" } },
        },
      },
      "/api/badge.svg": {
        get: {
          operationId: "badgeSvg",
          tags: ["Certificates"],
          summary: "Embeddable SVG badge for a certificate",
          security: [],
          parameters: [{ name: "id", in: "query", required: false, schema: { type: "string" } }],
          responses: { "200": { description: "SVG image", content: { "image/svg+xml": { schema: { type: "string" } } } } },
        },
      },
      "/api/verify-session": {
        get: {
          operationId: "verifySession",
          tags: ["Billing"],
          summary: "Mint an sg_live_ API key from a paid Stripe Checkout session; optional ref applies the +20% referral bonus to both sides",
          security: [],
          parameters: [
            { name: "session_id", in: "query", required: true, schema: { type: "string" } },
            { name: "ref", in: "query", required: false, schema: { type: "string", pattern: "^ref_[A-Za-z0-9]{8}$" }, description: "Referral code of the referrer" },
          ],
          responses: { "200": { description: "API key, credits, referral code" }, "400": { description: "Invalid or unpaid session" } },
        },
      },
      "/api/referral": {
        get: {
          operationId: "referralInfo",
          tags: ["Billing"],
          summary: "Referral code, referral URL, referrals_count, bonus_credits_earned, remaining_credits for an sg_live_ key",
          security: [{ apiKeyAuth: [] }, { bearerAuth: [] }],
          parameters: [{ name: "key", in: "query", required: false, schema: { type: "string" }, description: "sg_live_ API key (or send X-API-Key / Authorization: Bearer)" }],
          responses: { "200": { description: "Referral info" }, "400": { description: "Missing key" }, "404": { description: "Unknown key" } },
        },
      },
      "/api/health": { get: { operationId: "health", tags: ["Billing"], summary: "Health check", security: [], responses: { "200": { description: "Health" } } } },
      "/api/stats": { get: { operationId: "stats", tags: ["Billing"], summary: "Aggregate usage counters", security: [], responses: { "200": { description: "Stats" } } } },
      "/.well-known/x402": { get: { operationId: "wellKnownX402", tags: ["x402"], summary: "x402 resource listing", security: [], responses: { "200": { description: "x402 discovery" } } } },
      "/mcp": {
        post: {
          operationId: "mcpEndpoint",
          tags: ["Agents"],
          summary: "MCP Streamable HTTP JSON-RPC 2.0 (scrubgate_scrub, scrubgate_restore, scrubgate_audit)",
          security: [],
          requestBody: { required: true, content: jsonContent({ type: "object", properties: { jsonrpc: { type: "string" }, id: {}, method: { type: "string" }, params: { type: "object" } } }) },
          responses: { "200": { description: "JSON-RPC response" }, "402": { description: "Payment required after free daily calls" } },
        },
      },
      "/paid/mcp": {
        post: {
          operationId: "paidMcpEndpoint",
          tags: ["Agents"],
          summary: "Paid MCP: initialize/tools-list free; tools/call returns HTTP 402 until paid",
          security: PAID_SECURITY,
          requestBody: { required: true, content: jsonContent({ type: "object" }) },
          responses: { "200": { description: "JSON-RPC response" }, "402": { description: "Payment required" } },
        },
      },
      "/a2a": {
        post: {
          operationId: "a2aEndpoint",
          tags: ["Agents"],
          summary: "A2A JSON-RPC 2.0 endpoint (message/send, tasks/send, agent/authenticatedExtendedCard)",
          security: [],
          requestBody: { required: true, content: jsonContent({ type: "object", properties: { jsonrpc: { type: "string" }, id: {}, method: { type: "string" }, params: { type: "object" } } }) },
          responses: { "200": { description: "A2A JSON-RPC response with a completed Task" }, "402": { description: "Payment required after free daily calls" } },
        },
      },
      "/.well-known/agent.json": { get: { operationId: "agentCard", tags: ["Agents"], summary: "A2A agent card", security: [], responses: { "200": { description: "Agent card" } } } },
      "/.well-known/mcp.json": { get: { operationId: "mcpServerCard", tags: ["Agents"], summary: "MCP server card", security: [], responses: { "200": { description: "MCP server card" } } } },
    },
    components: {
      securitySchemes: {
        x402Payment: { type: "apiKey", in: "header", name: "PAYMENT-SIGNATURE", description: "x402 payment: Solana USDC transaction signature (or base64 x402 payment payload). X-PAYMENT is also accepted." },
        apiKeyAuth: { type: "apiKey", in: "header", name: "X-API-Key" },
        bearerAuth: { type: "http", scheme: "bearer" },
      },
      schemas: {
        PaymentRequired: {
          type: "object",
          required: ["x402Version", "accepts"],
          properties: {
            x402Version: { type: "integer" },
            error: { type: "string" },
            resource: { type: "object" },
            accepts: { type: "array", items: { type: "object" } },
            extensions: { type: "object" },
          },
        },
      },
    },
    "x-discovery": {
      x402: s + "/.well-known/x402",
      paidResources: [s + "/api/x402/scrub", s + "/api/x402/restore", s + "/api/x402/audit"],
    },
  };
}
