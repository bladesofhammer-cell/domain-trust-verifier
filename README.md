# Domain Trust Verifier

Deterministic pure-Python B2B KYB email/domain verifier, IDN/punycode/homoglyph typosquat detector, and SPF/DMARC/MX/`security.txt` spoofing-risk evaluator.

- **Zero LLM calls** — 100% deterministic, reproducible, auditable scoring.
- **Zero paid APIs** — runs entirely offline on the Python standard library.
- **REST API + zero-dependency MCP server** — works in FastAPI, Docker/Render, Claude Desktop, Cursor, Antigravity, Glama, and x402-enabled agents.

## Capabilities

### 1. `assess_email_domain(email)`
- Validates email syntax (rejects missing/multiple `@`, whitespace, invalid hostnames, leading/trailing/consecutive dots).
- Flags **free webmail providers** (`gmail.com`, `yahoo.com`, `outlook.com`, `icloud.com`, `proton.me`, etc.).
- Flags **100+ curated disposable / throwaway domains** (`mailinator.com`, `yopmail.com`, `guerrillamail.com`, `10minutemail.com`, `temp-mail.org`, etc.).
- Flags **role accounts** (`info@`, `noreply@`, `admin@`, `support@`, `sales@`, etc.).
- Flags **suspicious TLDs** (`.zip`, `.mov`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.top`, `.xyz`, `.click`, etc.).
- Detects **punycode (`xn--`)**, non-ASCII IDN characters, mixed scripts, raw **IP-literal domains**, plus-addressing, and digit-heavy bot-style local parts.
- Returns `b2b_lead_score` (`0-100`), full `score_breakdown`, `classification`, `flags`, `reasons`, and `recommendations`.

### 2. `detect_typosquat(domain, reference_domains)`
- Accepts raw domains, punycode labels, Unicode IDNs, or full URLs (stripped via `urllib.parse`).
- Computes **Levenshtein** and **Damerau-Levenshtein** distances against each reference domain.
- Detects **Unicode homoglyphs** (Cyrillic/Greek/Latin confusables), **ASCII homoglyphs** (`0`/`1`/`rn`/`vv`), and **mixed-script** spoofs.
- Detects **QWERTY keyboard-adjacent swaps**, **TLD swaps**, **subdomain brand spoofs**, and **brand-prefix/suffix combos** (e.g., `paypal-login.com`).
- Returns `risk_level` (`low` / `medium` / `high` / `critical`), `risk_score` (`0-100`), `top_match`, and ranked `matches`.

### 3. `evaluate_dns_auth_records(spf_txt=None, dmarc_txt=None, mx_hosts=None, security_txt=None)`
- **SPF (RFC 7208):** grades `-all` vs `~all` vs `?all` vs `+all`, counts DNS-querying mechanisms vs the 10-lookup limit, flags deprecated `ptr`, overly broad IPv4/IPv6 CIDRs, multiple `all` tokens, and trailing mechanisms.
- **DMARC (RFC 7489):** grades `p=reject` vs `p=quarantine` vs `p=none`, validates `sp=`, `pct=`, `adkim=`, `aspf=`, `rua=` (`mailto:`), and `ruf=`.
- **MX (RFC 7505):** detects Null MX (`0 .`), identifies major providers (Google Workspace, Microsoft 365, Proton, Mimecast, Proofpoint, Fastmail, Zoho, SES, Cloudflare, etc.), and flags IP-literal MX hosts or suspicious TLDs.
- **security.txt (RFC 9116, optional):** checks `Contact:` and ISO-8601 `Expires:` expiration status.
- Returns `grade` (`A+`–`F`), `spoofing_score` (`0-100`, higher = easier to spoof), `trust_score` (`100 - spoofing_score`), `spoofing_risk_level`, component evaluations, `findings`, and exact copy-pasteable `remediation` records.

## Quick Start

### Python Library (zero dependencies)
```python
from verifier import assess_email_domain, detect_typosquat, evaluate_dns_auth_records

email_res = assess_email_domain("alice@acme-industrial.example")
typo_res = detect_typosquat("paypal-login.com", ["paypal.com", "stripe.com"])
dns_res = evaluate_dns_auth_records(
    spf_txt="v=spf1 include:_spf.google.com -all",
    dmarc_txt="v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc@example.com",
    mx_hosts=["10 aspmx.l.google.com"],
)
```

### REST API
```bash
pip install -r requirements.txt
uvicorn api:app --host 0.0.0.0 --port 8000
```

Endpoints:
- `GET /health` & `GET /v1/health`
- `GET /v1/metrics`
- `POST /v1/email`
- `POST /v1/typosquat`
- `POST /v1/dns-auth`
- `GET /llms.txt`
- `GET /robots.txt`
- `GET /.well-known/agent-card.json` (A2A v1.0)
- `GET /.well-known/agent.json` (A2A v0.3)

### Zero-Dependency MCP Server (stdio JSON-RPC 2.0)
```json
{
  "mcpServers": {
    "domain-trust-verifier": {
      "command": "python",
      "args": ["mcp_server.py"]
    }
  }
}
```

### Opt-in x402 Payments
Disabled by default (`X402_ENABLED=false`). See `.env.example` for optional Base Sepolia/Mainnet USDC gating. Discovery and health routes always remain public.

## Tests
```bash
python -m unittest discover -s . -v
```

## License
MIT — Copyright (c) 2026 bladesofhammer-cell

---

## Discovery & Ecosystem Links

- **Unified Hub (19 deterministic tools):** https://bladesofhammer-cell.github.io/
- **Product Catalog:** https://bladesofhammer-cell.github.io/catalog/
- **Live Sample CDN JSON Feed:** https://bladesofhammer-cell.github.io/feeds/domain-trust-verifier.json
- **Source (MIT):** https://github.com/bladesofhammer-cell/domain-trust-verifier
- **Local MCP Entry:** `python mcp_server.py` (zero-dependency stdio)
