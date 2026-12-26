"""Zero-dependency pure-stdlib stdio MCP server for Domain Trust Verifier.

Speaks JSON-RPC 2.0 over stdin/stdout so Claude Desktop, Cursor, Antigravity,
Glama, and other MCP clients can assess email domains, detect typosquats, and
evaluate SPF/DMARC/MX/security.txt records with zero external dependencies and
zero LLM calls.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Optional

from verifier import (
    assess_email_domain,
    detect_typosquat,
    evaluate_dns_auth_records,
)

SERVER_NAME = "domain-trust-verifier"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "assess_email_domain",
        "description": (
            "Assess an email address for B2B KYB trust and lead quality: flags free providers, "
            "disposable throwaway domains (100+ list), role accounts, suspicious TLDs, punycode "
            "xn-- labels, and returns b2b_lead_score (0-100)."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["email"],
            "properties": {
                "email": {"type": "string", "description": "Email address to evaluate."},
            },
        },
    },
    {
        "name": "detect_typosquat",
        "description": (
            "Detect typosquat, homoglyph/mixed-script, keyboard-adjacent swap, TLD-swap, and "
            "brand-prefix/suffix combo domains against trusted reference domains."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["domain", "reference_domains"],
            "properties": {
                "domain": {"type": "string", "description": "Candidate domain or URL to check."},
                "reference_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Trusted reference domains to compare against.",
                },
            },
        },
    },
    {
        "name": "evaluate_dns_auth_records",
        "description": (
            "Deterministically grade SPF, DMARC, MX (including RFC 7505 Null MX), and optional "
            "RFC 9116 security.txt records with spoofing_score (0-100) and exact DNS remediation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "spf_txt": {"type": "string", "description": "SPF TXT record (v=spf1 ...)."},
                "dmarc_txt": {"type": "string", "description": "DMARC TXT record (v=DMARC1; ...)."},
                "mx_hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "MX host entries (e.g. '10 aspmx.l.google.com').",
                },
                "security_txt": {"type": "string", "description": "Optional /.well-known/security.txt contents."},
            },
        },
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "assess_email_domain":
        return assess_email_domain(args.get("email", ""))
    if name == "detect_typosquat":
        return detect_typosquat(
            domain=args.get("domain", ""),
            reference_domains=args.get("reference_domains") or [],
        )
    if name == "evaluate_dns_auth_records":
        return evaluate_dns_auth_records(
            spf_txt=args.get("spf_txt"),
            dmarc_txt=args.get("dmarc_txt"),
            mx_hosts=args.get("mx_hosts"),
            security_txt=args.get("security_txt"),
        )
    raise ValueError(f"Unknown tool: {name}")


def handle_message(msg: dict[str, Any]) -> Optional[dict[str, Any]]:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if msg_id is None:
        return None

    try:
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            args = params.get("arguments") or {}
            try:
                data = _call_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    except Exception as exc:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32603, "message": str(exc)},
        }


def main() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
