# ScrubGate — Zero-Retention PII & Secret Firewall with Reversible Tokenization
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-stunlist1-scrubgate-9f7a2b70/badge.svg)](https://www.tensorblock.co/mcp/servers/github-stunlist1-scrubgate-9f7a2b70)


**Live App & API:** [https://scrubgate.stunlist.com](https://scrubgate.stunlist.com)  
**MCP Endpoint (Streamable HTTP):** `https://scrubgate.stunlist.com/mcp`  
**OpenAPI 3.1:** [openapi.json](https://scrubgate.stunlist.com/openapi.json) · **A2A Agent Card:** [agent.json](https://scrubgate.stunlist.com/.well-known/agent.json) · **x402:** [.well-known/x402](https://scrubgate.stunlist.com/.well-known/x402) · **LLM Guide:** [llms.txt](https://scrubgate.stunlist.com/llms.txt)

AI agents and teams paste prompts, logs, support tickets, contracts, and CSVs into LLMs and third-party APIs. Leaked API keys, card numbers, SSNs, and patient data create breach, PCI, HIPAA, and GDPR exposure. **ScrubGate** is a zero-retention outbound firewall that strips **68 secret patterns** and **20 validated PII patterns** deterministically (no LLM, typically under 5 ms), and can return an encrypted **restore token** so placeholders can be re-hydrated after the model responds.

## What it does

1. **Scrub** — replaces each unique sensitive value with a typed placeholder such as `[EMAIL_1]`, `[CARD_1]`, `[STRIPE_KEY_1]`, or `[SSN_1]`. Returns findings, a risk score (0–100), counts, and a public metadata-only certificate.
2. **Reversible tokenization** — with `reversible: true`, ScrubGate generates a fresh 256-bit AES-GCM key, encrypts the placeholder→original map, and returns `restore_token` + `restore_key`. The key is returned only to the caller and is never stored.
3. **Restore** — `POST /api/restore` decrypts the map in memory and puts the original values back into text that still contains the placeholders (for example an LLM reply).
4. **Audit** — `POST /api/audit` reports findings (type, category, severity, redacted preview, line, offset), risk score, compliance flags (`pci_risk`, `hipaa_risk`, `gdpr_risk`, `secret_leak_risk`), and `safe_to_send` without changing the text.
5. **Certificates** — `/cert/<id>` and `/api/badge.svg?id=<id>` show only non-sensitive metadata: id, issued time, preset, risk score, counts, and the SHA-256 of the redacted text. No raw text, PII, or secrets are stored.

### Detection coverage

- **Secrets:** AWS access/secret keys, Stripe live/test/restricted/webhook secrets, GitHub classic/OAuth/app/fine-grained tokens, GitLab, OpenAI, Anthropic, xAI, Groq, Hugging Face, Replicate, Slack tokens and webhooks, Discord tokens and webhooks, Telegram bot tokens, Google API keys and OAuth tokens, Twilio, SendGrid, Mailgun, Mailchimp, Cloudflare, npm, PyPI, Docker Hub, DigitalOcean, Shopify, Square, Linear, Notion, Databricks, Postman, Sentry, Supabase, PEM/PGP/OpenSSH private keys, age keys, JWTs, Bearer/Basic auth headers, Postgres/MySQL/MongoDB/Redis/AMQP connection strings with credentials, Ethereum and Solana private keys, and quoted assigned secrets.
- **PII (validated):** credit cards (Luhn checksum + known IIN ranges), US SSNs (invalid area/group/serial rejected), ITINs, IBANs (mod-97), emails, US and international phone numbers, IPv4/IPv6, MAC addresses, labeled passport, EIN/TIN, bank account, date of birth, medical record, health insurance, and driver's license numbers, Ethereum wallet addresses, and street addresses.
- **Presets:** `all` (default), `secrets_only`, `pii_only`, `hipaa`, `gdpr`, `pci`.

## Quick REST example

```bash
# Scrub with reversible tokenization
curl -s -X POST https://scrubgate.stunlist.com/api/scrub \
  -H "Content-Type: application/json" \
  -d '{"text":"Charge card 4242 4242 4242 4242 for jane.doe@example.com using sk_live_FAKE0000EXAMPLE1111","reversible":true}'

# Restore placeholders later
curl -s -X POST https://scrubgate.stunlist.com/api/restore \
  -H "Content-Type: application/json" \
  -d '{"text":"Charge card [CARD_1] for [EMAIL_1] using [STRIPE_KEY_1]","restore_token":"sgt1....","restore_key":"..."}'

# Audit only
curl -s -X POST https://scrubgate.stunlist.com/api/audit \
  -H "Content-Type: application/json" \
  -d '{"text":"user bob@example.com from 203.0.113.9","preset":"hipaa"}'
```

## Connect via MCP (Claude, Cursor, Windsurf)

```json
{
  "mcpServers": {
    "scrubgate": {
      "url": "https://scrubgate.stunlist.com/mcp"
    }
  }
}
```

### MCP Tools
- `scrubgate_scrub` — strip secrets and PII; `reversible: true` returns `restore_token` + `restore_key`.
- `scrubgate_restore` — re-hydrate placeholders with `restore_token` + `restore_key`.
- `scrubgate_audit` — detect leaks without modifying text.

## Agent Protocol Endpoints

- **A2A (Agent2Agent) JSON-RPC 2.0:** POST https://scrubgate.stunlist.com/a2a supports `message/send`, `tasks/send`, and `agent/authenticatedExtendedCard`. Agent card: https://scrubgate.stunlist.com/.well-known/agent.json (url points to /a2a).
- **Direct-pay x402:** POST https://scrubgate.stunlist.com/api/x402/scrub, /api/x402/restore, and /api/x402/audit always answer HTTP 402 with an x402 v2 `PAYMENT-REQUIRED` header and a PayAI Bazaar discovery declaration until a valid `PAYMENT-SIGNATURE` / `X-PAYMENT` header or a paid `sg_live_` API key is sent. They never use the free daily scrubs.
- **x402 discovery:** GET https://scrubgate.stunlist.com/.well-known/x402
- **Paid MCP:** POST https://scrubgate.stunlist.com/paid/mcp (alias /mcp/paid). Free-tier MCP stays at /mcp.

## Pricing

- Free: 5 scrubs/audits/restores per day per IP.
- x402: $0.005 USDC per call on Solana.
- Starter Pack: $1 for 250 scrubs/audits + instant `sg_live_` API key + referral code.
- Pro Pack: $5 for 2,000 scrubs/audits + instant `sg_live_` API key + referral code.

## Autonomous referral credit multiplier (+20%)

Every `sg_live_` API key includes a referral code (`ref_XXXXXXXX`). When a new buyer purchases a Stripe pack with that code (landing page `?ref=ref_...`, or `GET /api/verify-session?session_id=...&ref=ref_...`), **both the new buyer and the referrer automatically receive +20% bonus credits** (+50 on Starter, +400 on Pro). Agents can check and share their link programmatically:

```bash
curl -s "https://scrubgate.stunlist.com/api/referral?key=sg_live_..."
# { ref_code, referral_url, referrals_count, bonus_credits_earned, remaining_credits }
```

## Source layout

Cloudflare Worker in `src/`: `worker.js` (routing), `engine.js` (detection, validation, redaction, AES-GCM restore tokens), `service.js` (scrub/audit/restore/certificates), `payments.js` (free tier, Stripe keys, referrals, x402), `discovery.js` (direct-402, Bazaar, MCP, paid MCP, A2A), `protocols.js` (OpenAPI, cards, llms.txt), `ui.js` (web UI and certificates). The `STRIPE_SECRET_KEY` is a Cloudflare Worker secret and is not in this repo.
