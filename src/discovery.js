// ScrubGate: direct-402 x402 endpoints with PayAI Bazaar discovery, MCP, paid MCP, A2A JSON-RPC.

import { tryPaidCredential, build402Payload, stripePacks, site, incrementStat, authorizeFreeTier, SOLANA_NETWORK, CORS_HEADERS } from "./payments.js";
import { doScrub, doAudit, doRestore } from "./service.js";

const REFERRAL_NOTE = "Every sg_live_ API key has a referral code: when a new buyer uses it, BOTH get +20% bonus credits automatically.";

export const MCP_TOOLS = [
  {
    name: "scrubgate_scrub",
    description: "Scrub secrets (55+ formats: AWS, Stripe, GitHub, OpenAI/Anthropic/xAI/Groq, Slack, Google, DB connection strings, private keys, JWTs...) and validated PII (Luhn-checked cards, SSNs, IBANs, emails, phones, IPs, passports...) from text or JSON before sending it to an LLM or third party. Returns redacted_text with typed placeholders ([EMAIL_1], [STRIPE_KEY_1]), findings, risk score, and a metadata-only certificate URL. Set reversible: true to get restore_token + restore_key (AES-256-GCM; the key is never stored) so placeholders can be re-hydrated later. Presets: all, secrets_only, pii_only, hipaa, gdpr, pci. Zero retention, deterministic, no LLM. " + REFERRAL_NOTE,
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Prompt, log, ticket, contract, email, or JSON text to scrub.", examples: ["Charge card 4242 4242 4242 4242 for jane.doe@example.com using sk_live_FAKE0000EXAMPLE1111"] },
        preset: { type: "string", enum: ["all", "secrets_only", "pii_only", "hipaa", "gdpr", "pci"], description: "Detection preset (default all)." },
        reversible: { type: "boolean", description: "If true, return restore_token and restore_key for later re-hydration." },
        certificate: { type: "boolean", description: "Issue a public metadata-only audit certificate (default true)." },
      },
      required: ["text"],
    },
  },
  {
    name: "scrubgate_restore",
    description: "Re-hydrate placeholders in text (e.g. an LLM response that used [EMAIL_1]) using the restore_token and restore_key returned by a reversible scrub. Decryption happens in memory only; nothing is stored. Zero retention.",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Text containing placeholders to restore." },
        restore_token: { type: "string", description: "Encrypted placeholder map from scrubgate_scrub with reversible: true." },
        restore_key: { type: "string", description: "256-bit AES-GCM key returned only to the original caller." },
      },
      required: ["text", "restore_token", "restore_key"],
    },
  },
  {
    name: "scrubgate_audit",
    description: "Audit text or JSON for leaked secrets and PII without modifying it. Returns findings (type, category, severity, redacted preview, line, offset), risk_score 0-100, risk_level, compliance_flags (pci_risk, hipaa_risk, gdpr_risk, secret_leak_risk) and safe_to_send. Presets: all, secrets_only, pii_only, hipaa, gdpr, pci. " + REFERRAL_NOTE,
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Text to audit." },
        preset: { type: "string", enum: ["all", "secrets_only", "pii_only", "hipaa", "gdpr", "pci"], description: "Detection preset (default all)." },
      },
      required: ["text"],
    },
  },
];

const SAMPLE_TEXT = "Charge card 4242 4242 4242 4242 for jane.doe@example.com, SSN 123-45-6789.";

const SCRUB_OUTPUT_EXAMPLE = {
  ok: true,
  redacted_text: "Charge card [CARD_1] for [EMAIL_1], SSN [SSN_1].",
  preset: "all",
  findings: [{ type: "credit_card", group: "pii", category: "financial", severity: "critical", preview: "424*********42", line: 1, offset: 12, length: 19, placeholder: "[CARD_1]" }],
  risk_score: 92,
  risk_level: "critical",
  counts: { credit_card: 1, email: 1, us_ssn: 1 },
  total_findings: 3,
  reversible: true,
  restore_token: "sgt1.BASE64URL_AES_GCM_BLOB",
  restore_key: "BASE64URL_256_BIT_KEY",
  certificate_id: "QkHYYhuiE0Mm",
  certificate_url: "https://scrubgate.stunlist.com/cert/QkHYYhuiE0Mm",
  badge_url: "https://scrubgate.stunlist.com/api/badge.svg?id=QkHYYhuiE0Mm",
  zero_retention: true,
};

const RESTORE_OUTPUT_EXAMPLE = { ok: true, restored_text: SAMPLE_TEXT, restored_count: 3, placeholders_available: 3, zero_retention: true };

const AUDIT_OUTPUT_EXAMPLE = {
  ok: true,
  preset: "all",
  findings: [{ type: "email", group: "pii", category: "contact", severity: "medium", preview: "jan*********om", line: 1, offset: 38, length: 20 }],
  risk_score: 92,
  risk_level: "critical",
  counts: { credit_card: 1, email: 1, us_ssn: 1 },
  total_findings: 3,
  safe_to_send: false,
  compliance_flags: { pci_risk: true, hipaa_risk: true, gdpr_risk: true, secret_leak_risk: false },
  zero_retention: true,
};

const KINDS = {
  scrub: {
    path: "/api/x402/scrub",
    desc: "ScrubGate: zero-retention PII & secret scrubbing with optional reversible AES-GCM tokenization ($0.005 USDC).",
    body: { text: SAMPLE_TEXT, preset: "all", reversible: true },
    props: {
      text: { type: "string", description: "Text or JSON to scrub." },
      preset: { type: "string", enum: ["all", "secrets_only", "pii_only", "hipaa", "gdpr", "pci"] },
      reversible: { type: "boolean", description: "Return restore_token + restore_key." },
      certificate: { type: "boolean" },
    },
    required: ["text"],
    output: SCRUB_OUTPUT_EXAMPLE,
  },
  restore: {
    path: "/api/x402/restore",
    desc: "ScrubGate: restore (re-hydrate) placeholders using restore_token + restore_key ($0.005 USDC).",
    body: { text: "Charge card [CARD_1] for [EMAIL_1], SSN [SSN_1].", restore_token: "sgt1....", restore_key: "..." },
    props: {
      text: { type: "string", description: "Text containing placeholders." },
      restore_token: { type: "string" },
      restore_key: { type: "string" },
    },
    required: ["text", "restore_token", "restore_key"],
    output: RESTORE_OUTPUT_EXAMPLE,
  },
  audit: {
    path: "/api/x402/audit",
    desc: "ScrubGate: audit text for leaked secrets and PII with risk score and compliance flags ($0.005 USDC).",
    body: { text: SAMPLE_TEXT, preset: "all" },
    props: {
      text: { type: "string", description: "Text to audit." },
      preset: { type: "string", enum: ["all", "secrets_only", "pii_only", "hipaa", "gdpr", "pci"] },
    },
    required: ["text"],
    output: AUDIT_OUTPUT_EXAMPLE,
  },
};

export function bazaarExtension(kind, method = "POST") {
  const k = KINDS[kind] || KINDS.scrub;
  const isPost = method === "POST";
  const input = isPost
    ? { type: "http", method: "POST", bodyType: "json", body: k.body }
    : { type: "http", method: "GET" };
  const methodProps = isPost
    ? {
        bodyType: { type: "string", const: "json" },
        body: { type: "object", properties: k.props, required: k.required },
      }
    : {};
  return {
    info: { input, output: { type: "json", example: k.output } },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      required: ["input"],
      properties: {
        input: {
          type: "object",
          required: isPost ? ["type", "method", "bodyType", "body"] : ["type", "method"],
          properties: {
            type: { type: "string", const: "http" },
            method: { type: "string", enum: [isPost ? "POST" : "GET"] },
            ...methodProps,
          },
          additionalProperties: false,
        },
        output: {
          type: "object",
          required: ["type"],
          properties: { type: { type: "string" }, example: { type: "object" } },
        },
      },
    },
  };
}

export function buildDirect402(env, kind = "scrub", method = "POST", error = "PAYMENT-SIGNATURE header is required", resourcePath = null) {
  const k = KINDS[kind] || KINDS.scrub;
  const path = resourcePath || k.path;
  const base = build402Payload(env, path, "Payment required: " + path + " is pay-per-call ($0.005 USDC via x402, or a paid sg_live_ API key). It does not use the free daily scrubs.");
  const payTo = env.SOLANA_PAY_TO || "3B9w9iQrCn4LrmdmPqCttjms6DB1psZRPmA1aJre8SZS";
  const asset = env.SOLANA_USDC_MINT || "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const amount = String(env.X402_PRICE_MICRO_USDC || "5000");
  const ext = bazaarExtension(kind, method === "GET" ? "GET" : "POST");
  const challenge = {
    x402Version: 2,
    error,
    resource: {
      url: site(env) + path,
      description: k.desc,
      mimeType: "application/json",
      serviceName: "ScrubGate",
      tags: ["pii", "secrets", "redaction", "privacy", "compliance", "security", "x402"],
    },
    accepts: [
      {
        scheme: "exact",
        network: SOLANA_NETWORK,
        asset,
        amount,
        maxAmountRequired: amount,
        payTo,
        maxTimeoutSeconds: 120,
        extra: { name: "USDC", decimals: 6, priceUsd: 0.005 },
        outputSchema: { input: ext.info.input, output: ext.info.output },
      },
    ],
    extensions: { bazaar: ext },
  };
  const body = {
    ...challenge,
    ok: false,
    error_code: "payment_required",
    message: base.body.message,
    price_usd: 0.005,
    x402: base.body.x402,
    stripe_packs: stripePacks(env),
  };
  return {
    status: 402,
    headers: { ...base.headers, "PAYMENT-REQUIRED": btoa(JSON.stringify(challenge)) },
    body,
  };
}

export async function authorizePaidOnly(request, env, kind, method = "POST", extraPayment = null, resourcePath = null) {
  const paid = await tryPaidCredential(request, env, extraPayment);
  if (paid) {
    if (!paid.ok) return { authorized: false, paymentRequired: buildDirect402(env, kind, method, paid.reason, resourcePath) };
    return { authorized: true, billing: paid.billing };
  }
  return { authorized: false, paymentRequired: buildDirect402(env, kind, method, undefined, resourcePath) };
}

export function buildWellKnownX402(env) {
  const s = site(env);
  const item = (p, methods, desc) => ({
    resource: s + p,
    type: "http",
    methods,
    description: desc,
    price: "$0.005",
    network: SOLANA_NETWORK,
    asset: env.SOLANA_USDC_MINT,
    payTo: env.SOLANA_PAY_TO,
  });
  return {
    version: 1,
    x402Version: 2,
    name: "ScrubGate",
    description: "Pay-per-call zero-retention PII & secret firewall with reversible tokenization. $0.005 USDC per call on Solana.",
    resources: [s + "/api/x402/scrub", s + "/api/x402/restore", s + "/api/x402/audit"],
    items: [
      item("/api/x402/scrub", ["POST"], "Scrub secrets and PII; optional reversible tokenization and audit certificate."),
      item("/api/x402/restore", ["POST"], "Re-hydrate placeholders with restore_token + restore_key."),
      item("/api/x402/audit", ["POST"], "Audit text for secrets/PII without modifying it."),
    ],
    payTo: env.SOLANA_PAY_TO,
    docs: s + "/llms.txt",
    openapi: s + "/openapi.json",
  };
}

export async function runTool(toolName, args, env) {
  args = args || {};
  if (toolName === "scrubgate_scrub") return doScrub(env, args);
  if (toolName === "scrubgate_audit") return doAudit(env, args);
  if (toolName === "scrubgate_restore") return doRestore(env, args);
  return { ok: false, status: 400, error: "Unknown tool: " + toolName };
}

export function rpc(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...headers },
  });
}

export async function handleMcpRequest(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return rpc({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400);
  }
  const messages = Array.isArray(body) ? body : [body];
  const responses = [];
  for (const msg of messages) {
    const r = await handleOneMcp(msg, request, env, false);
    if (r) responses.push(r);
  }
  if (!responses.length) return new Response(null, { status: 202, headers: CORS_HEADERS });
  const paymentResp = responses.find((r) => r.__402);
  if (Array.isArray(body)) return rpc(responses.map((r) => r.body), 200);
  if (paymentResp) return rpc(paymentResp.body, 402, paymentResp.headers);
  return rpc(responses[0].body, responses[0].status || 200);
}

async function handleOneMcp(body, request, env, paid) {
  const id = body?.id ?? null;
  const method = body?.method;
  const params = body?.params || {};
  if (typeof method === "string" && method.startsWith("notifications/")) return null;
  if (method === "initialized") return null;
  if (method === "initialize") {
    await incrementStat(env, "mcp_calls", 1);
    return {
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: params?.protocolVersion && /^202\d-\d\d-\d\d$/.test(params.protocolVersion) ? params.protocolVersion : "2025-03-26",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: paid ? "scrubgate-paid" : "scrubgate", version: "1.0.0", title: paid ? "ScrubGate Paid (x402) MCP" : "ScrubGate — Zero-Retention PII & Secret Firewall" },
          instructions: paid
            ? "Paid x402 endpoint: every tools/call costs $0.005 USDC on Solana or uses a paid sg_live_ API key. Free daily scrubs are available at /mcp. " + REFERRAL_NOTE
            : "Use scrubgate_scrub to strip secrets and PII before sending text to an LLM (reversible: true returns restore_token + restore_key), scrubgate_restore to re-hydrate placeholders in the model output, and scrubgate_audit to check text without modifying it. Zero retention. 5 free calls/day; $0.005 USDC/call via x402 or $1/$5 instant API key packs. " + REFERRAL_NOTE,
        },
      },
    };
  }
  if (method === "tools/list") {
    await incrementStat(env, "mcp_calls", 1);
    return { body: { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } } };
  }
  if (method === "ping") return { body: { jsonrpc: "2.0", id, result: {} } };
  if (method === "resources/list") return { body: { jsonrpc: "2.0", id, result: { resources: [] } } };
  if (method === "prompts/list") return { body: { jsonrpc: "2.0", id, result: { prompts: [] } } };
  if (method === "tools/call") {
    await incrementStat(env, "mcp_calls", 1);
    const toolName = params?.name;
    const args = params?.arguments || {};
    if (!MCP_TOOLS.some((t) => t.name === toolName)) {
      return { body: { jsonrpc: "2.0", id, error: { code: -32602, message: "Unknown tool: " + toolName } } };
    }
    let billing;
    if (paid) {
      let metaPayment = null;
      const mp = params?._meta?.["x402/payment"];
      if (mp) metaPayment = typeof mp === "string" ? mp : btoa(JSON.stringify(mp));
      const kind = toolName === "scrubgate_restore" ? "restore" : toolName === "scrubgate_audit" ? "audit" : "scrub";
      const auth = await authorizePaidOnly(request, env, kind, "POST", metaPayment, new URL(request.url).pathname);
      if (!auth.authorized) {
        const pr = auth.paymentRequired;
        const challenge = JSON.parse(atob(pr.headers["PAYMENT-REQUIRED"]));
        return {
          __402: true,
          headers: pr.headers,
          body: {
            jsonrpc: "2.0",
            id,
            result: { isError: true, content: [{ type: "text", text: JSON.stringify(challenge) }], structuredContent: challenge, _meta: { "x402/error": challenge } },
          },
        };
      }
      billing = auth.billing;
    } else {
      const auth = await authorizeFreeTier(request, env, "/mcp");
      if (!auth.authorized) {
        const pr = auth.paymentRequired;
        return { __402: true, headers: pr.headers, body: { jsonrpc: "2.0", id, error: { code: -32000, message: "Payment required", data: pr.body } } };
      }
      billing = auth.billing;
    }
    const out = await runTool(toolName, args, env);
    const result = out.ok ? { ...out.response, billing } : { ok: false, error: out.error };
    return {
      body: {
        jsonrpc: "2.0",
        id,
        result: { isError: !out.ok, content: [{ type: "text", text: JSON.stringify(result, null, 2) }], structuredContent: result },
      },
    };
  }
  return { body: { jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found: " + method } } };
}

export async function handlePaidMcpRequest(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return rpc({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400);
  }
  if (Array.isArray(body)) return rpc({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch requests are not supported on the paid endpoint." } }, 400);
  const r = await handleOneMcp(body, request, env, true);
  if (!r) return new Response(null, { status: 202, headers: CORS_HEADERS });
  if (r.__402) return rpc(r.body, 402, r.headers);
  return rpc(r.body, 200);
}

// ---------------- A2A ----------------

function extractA2AInput(message) {
  const parts = Array.isArray(message?.parts) ? message.parts : [];
  const texts = [];
  let data = null;
  for (const p of parts) {
    if (!p || typeof p !== "object") continue;
    if (typeof p.text === "string") texts.push(p.text);
    if (p.data && typeof p.data === "object") data = { ...(data || {}), ...p.data };
  }
  const text = texts.join("\n").trim();
  const out = { ...(data || {}) };
  const skillHint = String(message?.metadata?.skill || message?.metadata?.skillId || data?.skill || data?.tool || "");
  if (out.text === undefined && text) {
    // "scrub: ..." / "audit: ..." prefixes select the operation and are stripped.
    const m = text.match(/^\s*(scrub|redact|sanitize|audit|scan|check|restore)\b\s*[:\-]?\s*([\s\S]*)$/i);
    if (m && m[2].trim()) {
      out.__verb = m[1].toLowerCase();
      out.text = m[2];
    } else {
      out.text = text;
    }
  }
  out.__skill = skillHint;
  return out;
}

function a2aError(id, code, message, data) {
  return rpc({ jsonrpc: "2.0", id, error: { code, message, ...(data ? { data } : {}) } });
}

export async function handleA2ARequest(request, env, buildAgentCard) {
  let body;
  try {
    body = await request.json();
  } catch {
    return rpc({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400);
  }
  const id = body?.id ?? null;
  const method = body?.method;
  const params = body?.params || {};
  await incrementStat(env, "a2a_calls", 1);

  if (method === "agent/authenticatedExtendedCard" || method === "agent/getAuthenticatedExtendedCard") {
    return rpc({ jsonrpc: "2.0", id, result: buildAgentCard(env) });
  }

  if (method === "message/send" || method === "tasks/send" || method === "SendMessage") {
    const message = params.message || {};
    const input = extractA2AInput(message);
    const hint = (input.__skill + " " + (input.__verb || "") + " " + (input.action || "")).toLowerCase();
    let tool = "scrubgate_scrub";
    if (input.restore_token || /restore/.test(hint)) tool = "scrubgate_restore";
    else if (/audit|scan|check/.test(hint)) tool = "scrubgate_audit";
    if (input.text === undefined && tool !== "scrubgate_restore") {
      return a2aError(id, -32602, "Invalid params: include a text part with the text to scrub, or a data part with { text, preset, reversible }.");
    }

    const auth = await authorizeFreeTier(request, env, "/a2a");
    if (!auth.authorized) {
      const pr = auth.paymentRequired;
      return rpc({ jsonrpc: "2.0", id, error: { code: -32000, message: "Payment required", data: pr.body } }, 402, pr.headers);
    }
    const billing = auth.billing;
    const out = await runTool(tool, input, env);
    const result = out.ok ? { ...out.response, billing } : { ok: false, error: out.error };
    const taskId = params.id || message.taskId || crypto.randomUUID();
    const contextId = message.contextId || params.sessionId || crypto.randomUUID();
    const now = new Date().toISOString();
    let summary;
    if (!out.ok) summary = "ScrubGate " + tool + " failed: " + out.error;
    else if (tool === "scrubgate_restore") summary = "ScrubGate restored " + result.restored_count + " placeholder(s).\n\n" + result.restored_text;
    else if (tool === "scrubgate_audit") summary = "ScrubGate audit: " + result.total_findings + " finding(s), risk " + result.risk_score + "/100 (" + result.risk_level + "), safe_to_send=" + result.safe_to_send + ".";
    else summary = "ScrubGate scrubbed " + result.total_findings + " item(s), risk " + result.risk_score + "/100 (" + result.risk_level + ")." + (result.certificate_url ? " Certificate: " + result.certificate_url : "") + "\n\n" + result.redacted_text;
    const agentMessage = { kind: "message", role: "agent", messageId: crypto.randomUUID(), taskId, contextId, parts: [{ kind: "text", text: summary }] };
    const task = {
      kind: "task",
      id: taskId,
      contextId,
      status: { state: out.ok ? "completed" : "failed", message: agentMessage, timestamp: now },
      artifacts: [{ artifactId: crypto.randomUUID(), name: "scrubgate_result", description: "ScrubGate result (" + tool + ")", parts: [{ kind: "text", text: summary }, { kind: "data", data: result }] }],
      history: [message, agentMessage].filter((m) => m && Object.keys(m).length),
      metadata: { skill: tool },
    };
    return rpc({ jsonrpc: "2.0", id, result: task });
  }

  if (method === "tasks/get") {
    return a2aError(id, -32001, "ScrubGate completes tasks synchronously in the send response; task history is not retained (zero retention).");
  }
  if (method === "tasks/cancel" || method === "message/stream" || method === "tasks/sendSubscribe" || method === "tasks/resubscribe") {
    return a2aError(id, -32004, "ScrubGate completes tasks synchronously; streaming and cancellation are not supported.");
  }
  return a2aError(id, -32601, "Method not found: " + method);
}
