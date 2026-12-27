// ScrubGate HTML UI, certificate pages, badges, favicon.

export function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const STYLE = `
:root{--bg:#070d1a;--card:#0f1830;--line:#22304f;--txt:#e8ecf8;--mut:#9aa6c7;--acc:#34d399;--acc2:#38bdf8;--bad:#f87171;--warn:#fbbf24}
*{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:radial-gradient(1100px 600px at 80% -10%,#12304a 0,transparent 60%),var(--bg);color:var(--txt);line-height:1.5}
a{color:var(--acc2)}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.wrap{max-width:1080px;margin:0 auto;padding:20px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:22px;text-decoration:none;color:var(--txt)}
.brand svg{width:34px;height:34px}
nav a{margin-left:14px;text-decoration:none;color:var(--mut);font-size:14px}
.hero{padding:30px 0 6px}.hero h1{font-size:clamp(28px,5vw,46px);line-height:1.1;margin:0 0 12px}
.hero p{color:var(--mut);font-size:18px;max-width:800px;margin:0}
.badges{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}
.badge{border:1px solid var(--line);background:#0b1428;border-radius:999px;padding:4px 12px;font-size:13px;color:var(--mut)}
.badge b{color:var(--acc)}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:20px;margin:18px 0}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input,textarea,select{background:#070d1c;border:1px solid var(--line);color:var(--txt);border-radius:10px;padding:10px 12px;font-size:15px}
input{flex:1;min-width:220px}
textarea{min-height:150px;width:100%;font-family:ui-monospace,Menlo,monospace;font-size:14px}
button.primary{background:var(--acc);color:#03150d;border:0;border-radius:10px;padding:11px 18px;font-weight:800;font-size:15px;cursor:pointer}
button.secondary{background:var(--acc2);color:#041526;border:0;border-radius:10px;padding:11px 18px;font-weight:800;font-size:15px;cursor:pointer}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--txt);border-radius:8px;padding:7px 12px;cursor:pointer;font-size:13px}
label.chk{display:flex;gap:8px;align-items:center;font-size:14px;color:var(--mut)}
.muted{color:var(--mut);font-size:14px}
pre.out{background:#050914;border:1px solid var(--line);border-radius:12px;padding:14px;overflow:auto;max-height:420px;font-size:13px;white-space:pre-wrap;word-break:break-word;margin:8px 0}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.kv{display:grid;grid-template-columns:200px 1fr;gap:8px 14px;font-size:15px}.kv div:nth-child(odd){color:var(--mut)}
.kv div:nth-child(even){word-break:break-all}
.pill{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:800;font-size:14px}
.ok{background:#0d3b2a;color:var(--acc)}.no{background:#3b0d0d;color:var(--bad)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:14px}
.price{border:1px solid var(--line);border-radius:14px;padding:18px;background:#0b1428}
.price h3{margin:0 0 6px}.price .amt{font-size:30px;font-weight:800}
.btnlink{display:inline-block;margin-top:10px;background:var(--acc2);color:#041526;text-decoration:none;font-weight:800;padding:10px 16px;border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid var(--line);padding:6px;text-align:left}
footer{color:var(--mut);font-size:13px;padding:30px 0;text-align:center}
.notice{border:1px solid var(--acc);border-radius:12px;padding:12px 14px;background:#08261c;margin:12px 0}
@media(max-width:760px){.cols{grid-template-columns:1fr}.kv{grid-template-columns:1fr}}
`;

export const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#34d399"/><stop offset="1" stop-color="#38bdf8"/></linearGradient></defs><rect x="2" y="2" width="60" height="60" rx="14" fill="#070d1a" stroke="url(#g)" stroke-width="3"/><path d="M32 11l16 6v12c0 11.5-6.8 19.3-16 23-9.2-3.7-16-11.5-16-23V17z" fill="url(#g)"/><rect x="22" y="27" width="20" height="4" rx="2" fill="#070d1a"/><rect x="22" y="35" width="13" height="4" rx="2" fill="#070d1a"/></svg>`;

function head(title, desc) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><meta name="description" content="${esc(desc)}"><link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="alternate icon" href="/favicon.ico"><meta property="og:title" content="${esc(title)}"><meta property="og:description" content="${esc(desc)}"><style>${STYLE}</style></head>`;
}

function header() {
  return `<header><a class="brand" href="/">${LOGO_SVG}<span>ScrubGate</span></a><nav><a href="/#demo">Live demo</a><a href="/#referral">Referral +20%</a><a href="/#pricing">Pricing</a><a href="/llms.txt">Docs</a><a href="/openapi.json">API</a><a href="https://github.com/stunlist1/scrubgate">GitHub</a></nav></header>`;
}

export const SAMPLE_TEXT = `Support ticket #48213
Customer: Jane Doe <jane.doe@example.com>, phone (415) 555-0132
Card on file: 4242 4242 4242 4242, SSN 123-45-6789
Deploy failed. Log: STRIPE_SECRET=sk_live_FAKE0000EXAMPLE1111KEY db=postgres://app:S3cr3tPass@db.internal:5432/prod
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
Client IP 203.0.113.42`;

export function renderHomeHtml(env, stats) {
  const starter = env.STRIPE_STARTER_URL || "#pricing";
  const pro = env.STRIPE_PRO_URL || "#pricing";
  return `${head("ScrubGate — Zero-Retention PII & Secret Firewall for AI Agents", "Strip secrets and PII from prompts, logs, tickets, and JSON before they reach an LLM. Reversible AES-256-GCM tokenization, audit certificates, MCP, A2A, x402.")}
<body><div class="wrap">
${header()}
<section class="hero">
  <h1>Scrub secrets &amp; PII before they reach an LLM.</h1>
  <p>ScrubGate is a zero-retention outbound firewall for AI agents and teams in healthcare, legal, finance, HR, support, SaaS, and engineering. It strips 55+ secret formats and validated PII deterministically, and can hand you an encrypted restore token so placeholders can be put back after the model answers.</p>
  <div class="badges"><span class="badge"><b>Zero retention</b> · nothing stored</span><span class="badge"><b>No LLM</b> · deterministic, &lt;5 ms</span><span class="badge"><b>Reversible</b> · AES-256-GCM</span><span class="badge"><b>Luhn-checked</b> cards</span><span class="badge"><b>+20%</b> referral credits</span></div>
</section>

<section class="card" id="demo">
  <h2 style="margin-top:0">Live demo</h2>
  <p class="muted">Paste any prompt, log, ticket, or JSON. Your text is processed in memory and discarded.</p>
  <textarea id="input" spellcheck="false" placeholder="Paste text here..."></textarea>
  <div class="row" style="margin-top:10px">
    <button class="ghost" id="sampleBtn">Try 1-click sample (fake Stripe key + SSN + card + email)</button>
    <label class="chk">Preset <select id="preset"><option>all</option><option>secrets_only</option><option>pii_only</option><option>hipaa</option><option>gdpr</option><option>pci</option></select></label>
    <label class="chk"><input type="checkbox" id="rev" checked style="flex:0;min-width:0"> Reversible tokenization</label>
    <button class="primary" id="scrubBtn">Scrub</button>
    <button class="ghost" id="auditBtn">Audit only</button>
  </div>
  <div id="status" class="muted" style="margin-top:8px"></div>
  <div class="cols" id="results" style="display:none;margin-top:12px">
    <div><b>Redacted output</b><pre class="out" id="redacted"></pre><div class="row"><button class="ghost" id="copyRedacted">Copy</button><button class="secondary" id="restoreBtn" style="display:none">Restore original</button></div></div>
    <div><b>Summary</b><div id="summary" class="muted"></div><div id="findings"></div><pre class="out" id="restored" style="display:none"></pre></div>
  </div>
</section>

<section class="card" id="unlock" style="display:none">
  <h2 style="margin-top:0">Your ScrubGate API key</h2>
  <div id="unlockOut" class="muted">Checking your checkout session…</div>
</section>

<section class="card" id="referral">
  <h2 style="margin-top:0">Autonomous +20% referral credit multiplier</h2>
  <p class="muted">Every <code>sg_live_</code> API key comes with a referral code. When a new buyer purchases a pack through your link, <b>both of you get +20% bonus credits</b> automatically: +50 on Starter, +400 on Pro. Agents can check and share their link with <code>GET /api/referral?key=sg_live_…</code>.</p>
  <div class="row"><input id="refKey" placeholder="Paste your sg_live_ API key" autocomplete="off"><button class="ghost" id="refBtn">Get my referral link</button></div>
  <div id="refOut" class="muted" style="margin-top:8px"></div>
  <div id="refNotice" class="notice" style="display:none"></div>
</section>

<section id="pricing">
  <h2>Instant API key packs</h2>
  <div class="grid">
    <div class="price"><h3>Free</h3><div class="amt">$0</div><div class="muted">5 scrubs, audits, or restores per day per IP. MCP and A2A included.</div></div>
    <div class="price"><h3>Starter Pack</h3><div class="amt">$1</div><div class="muted">250 scrubs/audits + instant <code>sg_live_</code> API key + referral code.</div><a class="btnlink buy" data-base="${esc(starter)}" href="${esc(starter)}">Buy Starter — $1</a></div>
    <div class="price"><h3>Pro Pack</h3><div class="amt">$5</div><div class="muted">2,000 scrubs/audits + instant <code>sg_live_</code> API key + referral code.</div><a class="btnlink buy" data-base="${esc(pro)}" href="${esc(pro)}">Buy Pro — $5</a></div>
    <div class="price"><h3>Pay per call</h3><div class="amt">$0.005</div><div class="muted">USDC on Solana via x402 at <code>/api/x402/scrub</code>, <code>/api/x402/restore</code>, <code>/api/x402/audit</code>.</div></div>
  </div>
</section>

<section class="card">
  <h2 style="margin-top:0">For AI agents</h2>
  <div class="kv">
    <div>MCP (Streamable HTTP)</div><div><code>https://scrubgate.stunlist.com/mcp</code> · tools <code>scrubgate_scrub</code>, <code>scrubgate_restore</code>, <code>scrubgate_audit</code></div>
    <div>Paid MCP (x402)</div><div><code>https://scrubgate.stunlist.com/paid/mcp</code></div>
    <div>A2A</div><div><code>POST https://scrubgate.stunlist.com/a2a</code> · <a href="/.well-known/agent.json">agent card</a></div>
    <div>x402 discovery</div><div><a href="/.well-known/x402">/.well-known/x402</a></div>
    <div>OpenAPI 3.1</div><div><a href="/openapi.json">/openapi.json</a></div>
    <div>LLM guide</div><div><a href="/llms.txt">/llms.txt</a></div>
  </div>
</section>
<footer>ScrubGate by StunList · ${esc(String(stats.scrubs || 0))} scrubs · ${esc(String(stats.items_scrubbed || 0))} sensitive items removed · Zero retention: we never store your text, PII, or secrets.</footer>
</div>
<script>
const SAMPLE = ${JSON.stringify(SAMPLE_TEXT)};
let last = null;
const $ = (id) => document.getElementById(id);
function refCode(){ try { const q = new URLSearchParams(location.search).get('ref'); if (q && /^ref_[A-Za-z0-9]{8}$/.test(q)) { localStorage.setItem('scrubgate_ref', q); return q; } return localStorage.getItem('scrubgate_ref'); } catch(e) { return null; } }
const REF = refCode();
if (REF) { $('refNotice').style.display='block'; $('refNotice').textContent = 'Referral code ' + REF + ' applied: you and your referrer each get +20% bonus credits when you buy a pack.'; document.querySelectorAll('a.buy').forEach(a => { const b = a.dataset.base; if (b && b.startsWith('http')) a.href = b + (b.includes('?') ? '&' : '?') + 'client_reference_id=' + encodeURIComponent(REF); }); }
$('sampleBtn').onclick = () => { $('input').value = SAMPLE; };
async function call(path, body){ const r = await fetch(path, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body) }); const j = await r.json().catch(() => ({ error: 'Bad response' })); return { status: r.status, j }; }
function renderFindings(list){ if (!list || !list.length) return '<p class="muted">No findings.</p>'; return '<table><tr><th>Type</th><th>Severity</th><th>Preview</th><th>Line</th></tr>' + list.map(f => '<tr><td>' + f.type + '</td><td>' + f.severity + '</td><td><code>' + String(f.preview).replace(/</g,'&lt;') + '</code></td><td>' + f.line + '</td></tr>').join('') + '</table>'; }
$('scrubBtn').onclick = async () => {
  const text = $('input').value; if (!text.trim()) { $('status').textContent = 'Paste some text first.'; return; }
  $('status').textContent = 'Scrubbing…';
  const { status, j } = await call('/api/scrub', { text, preset: $('preset').value, reversible: $('rev').checked });
  if (status !== 200) { $('status').innerHTML = status === 402 ? 'Free daily limit reached. <a href="#pricing">Get an API key</a> or pay per call via x402.' : ('Error: ' + (j.error || status)); return; }
  last = j; $('results').style.display='grid'; $('redacted').textContent = j.redacted_text; $('restored').style.display='none';
  $('restoreBtn').style.display = j.restore_token ? 'inline-block' : 'none';
  $('summary').innerHTML = 'Risk <b>' + j.risk_score + '/100</b> (' + j.risk_level + ') · ' + j.total_findings + ' item(s) removed · ' + j.processing_ms + ' ms' + (j.certificate_url ? ' · <a href="' + j.certificate_url + '" target="_blank" rel="noopener">Scrub certificate</a>' : '');
  $('findings').innerHTML = renderFindings(j.findings);
  $('status').textContent = 'Done. Zero retention: nothing was stored except certificate metadata.';
};
$('auditBtn').onclick = async () => {
  const text = $('input').value; if (!text.trim()) { $('status').textContent = 'Paste some text first.'; return; }
  $('status').textContent = 'Auditing…';
  const { status, j } = await call('/api/audit', { text, preset: $('preset').value });
  if (status !== 200) { $('status').textContent = status === 402 ? 'Free daily limit reached.' : ('Error: ' + (j.error || status)); return; }
  $('results').style.display='grid'; $('redacted').textContent = text; $('restoreBtn').style.display='none'; $('restored').style.display='none';
  const cf = j.compliance_flags || {};
  $('summary').innerHTML = 'Audit · Risk <b>' + j.risk_score + '/100</b> (' + j.risk_level + ') · safe_to_send: <b>' + j.safe_to_send + '</b><br>PCI risk: ' + cf.pci_risk + ' · HIPAA risk: ' + cf.hipaa_risk + ' · GDPR risk: ' + cf.gdpr_risk + ' · Secret leak: ' + cf.secret_leak_risk;
  $('findings').innerHTML = renderFindings(j.findings); $('status').textContent = 'Audit complete. Text was not modified or stored.';
};
$('restoreBtn').onclick = async () => {
  if (!last || !last.restore_token) return;
  const { status, j } = await call('/api/restore', { text: last.redacted_text, restore_token: last.restore_token, restore_key: last.restore_key });
  $('restored').style.display='block';
  $('restored').textContent = status === 200 ? ('Restored ' + j.restored_count + ' placeholder(s):\\n\\n' + j.restored_text + (j.restored_text === $('input').value ? '\\n\\n✓ Exact match with your original text.' : '')) : ('Restore failed: ' + (j.error || status));
};
$('copyRedacted').onclick = async () => { try { await navigator.clipboard.writeText($('redacted').textContent); $('copyRedacted').textContent='Copied!'; setTimeout(()=>$('copyRedacted').textContent='Copy',1200);} catch(e){} };
$('refBtn').onclick = async () => {
  const k = $('refKey').value.trim(); if (!k) return;
  const r = await fetch('/api/referral', { headers: { 'Authorization': 'Bearer ' + k } }); const j = await r.json();
  $('refOut').innerHTML = j.ok ? ('Your link: <a href="' + j.referral_url + '">' + j.referral_url + '</a><br>Code <code>' + j.ref_code + '</code> · Referrals: ' + j.referrals_count + ' · Bonus credits earned: ' + j.bonus_credits_earned + ' · Remaining credits: ' + j.remaining_credits) : ('Error: ' + (j.error || r.status));
};
(async () => {
  const q = new URLSearchParams(location.search); const sid = q.get('session_id');
  if (!sid) return;
  $('unlock').style.display='block';
  const r = await fetch('/api/verify-session?session_id=' + encodeURIComponent(sid) + (REF ? '&ref=' + encodeURIComponent(REF) : '')); const j = await r.json();
  if (!j.ok) { $('unlockOut').textContent = 'Could not unlock: ' + (j.error || r.status); return; }
  const rb = j.referral && j.referral.applied ? '<br>+20% referral bonus applied: +' + j.referral.bonus_credits + ' credits for you and your referrer.' : '';
  $('unlockOut').innerHTML = 'API key: <code>' + j.api_key + '</code><br>Pack: ' + j.pack + ' · Credits: ' + j.credits_remaining + rb + '<br>Your referral link: <a href="' + j.referral_url + '">' + j.referral_url + '</a><br>Send it as <code>Authorization: Bearer ' + j.api_key.slice(0, 10) + '…</code>. Save it now; it is shown only here.';
  $('unlock').scrollIntoView();
})();
</script>
</body></html>`;
}

export function renderCertHtml(env, cert) {
  const cats = Object.entries(cert.category_counts || {}).map(([k, v]) => esc(k) + ": " + esc(v)).join(", ") || "none";
  const s = env.SITE_URL || "https://scrubgate.stunlist.com";
  return `${head("ScrubGate Certificate " + cert.id, "Metadata-only proof that content was scrubbed of secrets and PII before sharing.")}
<body><div class="wrap">
${header()}
<section class="card">
  <div class="row" style="justify-content:space-between"><h1 style="margin:0">Scrub Certificate</h1><span class="pill ok">Zero retention</span></div>
  <p><img src="/api/badge.svg?id=${esc(cert.id)}" alt="ScrubGate badge" height="28"></p>
  <div class="kv">
    <div>Certificate ID</div><div><code>${esc(cert.id)}</code></div>
    <div>Issued at</div><div>${esc(cert.issued_at)}</div>
    <div>Preset</div><div>${esc(cert.preset)}</div>
    <div>Items scrubbed</div><div><b>${esc(cert.total_scrubbed)}</b></div>
    <div>Risk score (before scrub)</div><div>${esc(cert.risk_score)}/100 (${esc(cert.risk_level)})</div>
    <div>Categories</div><div>${cats}</div>
    <div>SHA-256 of redacted text</div><div><code>${esc(cert.redacted_sha256)}</code></div>
  </div>
  <p class="muted">This certificate stores only non-sensitive metadata. No raw text, PII, or secrets are stored by ScrubGate. Anyone holding the redacted text can confirm it matches by hashing it with SHA-256.</p>
  <p>Embed: <code>&lt;img src="${esc(s)}/api/badge.svg?id=${esc(cert.id)}" alt="Scrubbed with ScrubGate"&gt;</code></p>
</section>
<section class="card">
  <h2 style="margin-top:0">Scrub your own prompts, logs, and tickets</h2>
  <p class="muted">Free daily scrubs, $0.005 per call via x402, or instant $1 / $5 API key packs. Every key earns +20% referral bonus credits.</p>
  <a class="btnlink" href="/#demo">Scrub text now</a> <a class="btnlink" href="/#pricing">Get an sg_live_ key</a>
</section>
</div></body></html>`;
}

export function renderNotFoundHtml(env, id) {
  return `${head("Certificate not found — ScrubGate", "Certificate not found")}<body><div class="wrap">${header()}<section class="card"><h1>Certificate not found</h1><p class="muted">No scrub certificate with id <code>${esc(id)}</code>.</p><a class="btnlink" href="/">Go to ScrubGate</a></section></div></body></html>`;
}

export function renderBadgeSvg(cert) {
  const label = "scrubgate";
  let value = "unknown";
  let color = "#6b7280";
  if (cert) {
    value = cert.total_scrubbed > 0 ? cert.total_scrubbed + " scrubbed" : "clean";
    color = "#059669";
  }
  const lw = 70, vw = 14 + value.length * 7;
  const w = lw + vw;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${label}: ${esc(value)}"><linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient><clipPath id="r"><rect width="${w}" height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#0f1830"/><rect x="${lw}" width="${vw}" height="20" fill="${color}"/><rect width="${w}" height="20" fill="url(#s)"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="${lw / 2}" y="14">${label}</text><text x="${lw + vw / 2}" y="14">${esc(value)}</text></g></svg>`;
}
