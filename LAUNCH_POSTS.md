# Launch Posts — Domain Trust Verifier

## Show HN
**Title:** Show HN: Domain Trust Verifier – Pure-Python KYB email, typosquat, and SPF/DMARC scorer (API + MCP)

We built a deterministic, zero-LLM, pure-stdlib Python verifier for the three checks every B2B onboarding flow and AI agent ends up reimplementing:

1. **Email lead/KYB scoring (`assess_email_domain`)**: corporate vs free webmail vs 100+ curated disposable throwaway domains, role accounts (`info@`, `noreply@`, `admin@`), suspicious TLDs, punycode `xn--`, raw IP literals, and a transparent `0-100` `b2b_lead_score`.
2. **Typosquat & homoglyph detection (`detect_typosquat`)**: Levenshtein/Damerau-Levenshtein distance, Cyrillic/Greek/ASCII confusable skeleton folding, mixed-script alerts, QWERTY keyboard-adjacent swaps, TLD swaps, and brand-prefix/suffix combos like `paypal-login.com`.
3. **SPF / DMARC / MX / `security.txt` grading (`evaluate_dns_auth_records`)**: flags `+all`/`?all`/`~all`, RFC 7208 10-lookup limits, `p=none` vs `p=quarantine` vs `p=reject`, Null MX (`0 .`), expired `security.txt`, and returns a `0-100` spoofing score plus exact DNS remediation records.

Ships with a FastAPI service (OpenAPI + A2A v1.0/v0.3 agent cards + `llms.txt` + optional x402 middleware) and a zero-dependency stdio JSON-RPC 2.0 MCP server. MIT licensed.

## X / Twitter Thread
1/ Tired of paying per-lookup API fees or trusting an LLM to tell `pаypal.com` (Cyrillic `а`) apart from `paypal.com`?

Introducing **Domain Trust Verifier** — deterministic, pure-stdlib Python for B2B KYB, typosquat detection, and SPF/DMARC spoofing checks.

2/ Three tools, zero LLMs, zero external network calls:
- `assess_email_domain`: corporate vs free vs 100+ disposable domains, role accounts, suspicious TLDs, punycode `xn--`, `b2b_lead_score` (0-100)
- `detect_typosquat`: Damerau-Levenshtein, homoglyph/mixed-script, QWERTY swaps, `paypal-login.com` combos
- `evaluate_dns_auth_records`: SPF/DMARC/MX/security.txt grade (A+–F) + exact DNS fixes

3/ Plugs right into:
- FastAPI REST (`/v1/email`, `/v1/typosquat`, `/v1/dns-auth`)
- Zero-dep stdio MCP server (Claude Desktop, Cursor, Glama)
- A2A discovery (`/.well-known/agent-card.json`) & opt-in x402 USDC gating

MIT licensed.

## Reddit (r/cybersecurity / r/selfhosted / r/SaaS)
**Title:** Open-source pure-Python email trust, homoglyph typosquat, and SPF/DMARC grader (no LLMs, no paid APIs, includes MCP server)

I needed deterministic domain/email checks for B2B onboarding without shipping emails to third-party APIs or burning LLM tokens on string math. Released `domain-trust-verifier` under MIT:
- Scores B2B emails (free providers, 100+ disposable domains, role accounts, suspicious TLDs, punycode `xn--`).
- Catches homoglyphs, mixed-script IDNs, keyboard-adjacent typos, TLD swaps, and `brand-login.com` phishing combos.
- Evaluates SPF, DMARC, MX (including RFC 7505 Null MX), and optional RFC 9116 `security.txt` with exact copy-pasteable remediation records.
- Includes a FastAPI wrapper, Dockerfile, Render Free config, and a zero-dependency stdio MCP server.
