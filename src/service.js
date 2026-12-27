// ScrubGate service layer: scrub, audit, restore, and metadata-only certificates.

import { scrub, restore, detect, summarize, sha256Hex, PRESETS, MAX_TEXT_CHARS } from "./engine.js";
import { site, incrementStat } from "./payments.js";

function randomId(len = 12) {
  const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < len; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

// Normalize request input: accepts { text } (string or JSON), { content }, { json }, or raw text.
export function extractText(body) {
  if (body === null || body === undefined) return { error: "Missing body." };
  if (typeof body === "string") return { text: body };
  if (typeof body !== "object") return { error: "Body must be a JSON object or text." };
  let t = body.text;
  if (t === undefined) t = body.content;
  if (t === undefined) t = body.input;
  if (t === undefined && body.json !== undefined) t = body.json;
  if (t === undefined) return { error: "Provide { text: \"...\" } (a string, or a JSON object/array which will be serialized)." };
  if (typeof t !== "string") {
    try { t = JSON.stringify(t, null, 2); } catch { return { error: "Could not serialize text." }; }
  }
  if (!t.length) return { error: "text is empty." };
  if (t.length > MAX_TEXT_CHARS) return { error: "text exceeds " + MAX_TEXT_CHARS + " characters. Split it into smaller chunks." };
  return { text: t };
}

export function normalizePreset(p) {
  const v = String(p || "all").toLowerCase().trim();
  return PRESETS.includes(v) ? v : "all";
}

export async function issueCertificate(env, { preset, summary, redactedText }) {
  const id = randomId(12);
  const record = {
    id,
    issued_at: new Date().toISOString(),
    preset,
    risk_score: summary.risk_score,
    risk_level: summary.risk_level,
    total_scrubbed: summary.total_findings,
    category_counts: summary.category_counts,
    redacted_sha256: await sha256Hex(redactedText),
    zero_retention: true,
  };
  if (env.SCRUBGATE_KV) await env.SCRUBGATE_KV.put("cert:" + id, JSON.stringify(record));
  await incrementStat(env, "certificates", 1);
  return record;
}

export async function loadCertificate(env, id) {
  if (!id || !/^[A-Za-z0-9]{6,32}$/.test(id) || !env.SCRUBGATE_KV) return null;
  const raw = await env.SCRUBGATE_KV.get("cert:" + id);
  return raw ? JSON.parse(raw) : null;
}

export async function doScrub(env, body, opts = {}) {
  const ex = extractText(body);
  if (ex.error) return { ok: false, status: 400, error: ex.error };
  const preset = normalizePreset(typeof body === "object" && body ? body.preset : opts.preset);
  const reversible = typeof body === "object" && body ? body.reversible : false;
  const issueCert = !(typeof body === "object" && body && (body.certificate === false || body.certificate === "false"));
  const t0 = Date.now();
  const r = await scrub(ex.text, { preset, reversible });
  const out = { ok: true, ...r, processing_ms: Date.now() - t0 };
  if (issueCert) {
    const cert = await issueCertificate(env, { preset, summary: r, redactedText: r.redacted_text });
    out.certificate_id = cert.id;
    out.certificate_url = site(env) + "/cert/" + cert.id;
    out.badge_url = site(env) + "/api/badge.svg?id=" + cert.id;
    out.certificate = { id: cert.id, issued_at: cert.issued_at, redacted_sha256: cert.redacted_sha256, note: "The certificate stores only non-sensitive metadata (counts, risk score, SHA-256 of the redacted text). No raw text, PII, or secrets are stored." };
  }
  await incrementStat(env, "scrubs", 1);
  if (r.total_findings) await incrementStat(env, "items_scrubbed", r.total_findings);
  return { ok: true, response: out };
}

export async function doAudit(env, body) {
  const ex = extractText(body);
  if (ex.error) return { ok: false, status: 400, error: ex.error };
  const preset = normalizePreset(typeof body === "object" && body ? body.preset : "all");
  const t0 = Date.now();
  const matches = detect(ex.text, preset);
  const s = summarize(ex.text, matches);
  await incrementStat(env, "audits", 1);
  return {
    ok: true,
    response: {
      ok: true,
      preset,
      ...s,
      text_sha256: await sha256Hex(ex.text),
      chars: ex.text.length,
      recommendation: s.safe_to_send ? "No secrets or PII detected for this preset. Safe to send." : "Scrub this text with /api/scrub (reversible: true if you need to restore values later) before sending it to an LLM or third party.",
      processing_ms: Date.now() - t0,
      zero_retention: true,
    },
  };
}

export async function doRestore(env, body) {
  if (!body || typeof body !== "object") return { ok: false, status: 400, error: "Provide JSON { text, restore_token, restore_key }." };
  let text = body.text;
  if (text === undefined) text = body.redacted_text;
  if (text !== undefined && typeof text !== "string") {
    try { text = JSON.stringify(text, null, 2); } catch { text = undefined; }
  }
  if (typeof text !== "string") return { ok: false, status: 400, error: "Provide { text } (the redacted or model-processed text containing placeholders)." };
  if (text.length > MAX_TEXT_CHARS * 2) return { ok: false, status: 400, error: "text too large." };
  if (!body.restore_token || !body.restore_key) return { ok: false, status: 400, error: "Provide restore_token and restore_key from the reversible scrub response." };
  try {
    const r = await restore(text, body.restore_token, body.restore_key);
    await incrementStat(env, "restores", 1);
    return { ok: true, response: { ok: true, ...r } };
  } catch (e) {
    return { ok: false, status: 400, error: e?.message || "Restore failed." };
  }
}
