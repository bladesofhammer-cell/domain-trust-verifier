"""Comprehensive offline unit tests for Domain Trust Verifier."""

from __future__ import annotations

import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import mcp_server
from verifier import (
    DISPOSABLE_DOMAINS,
    FREE_EMAIL_PROVIDERS,
    ROLE_ACCOUNTS,
    SUSPICIOUS_TLDS,
    assess_email_domain,
    detect_typosquat,
    evaluate_dns_auth_records,
)

try:
    from fastapi.testclient import TestClient
    import api

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


class TestReferenceLists(unittest.TestCase):
    def test_curated_disposable_list_size(self) -> None:
        self.assertGreaterEqual(len(DISPOSABLE_DOMAINS), 80)
        self.assertIn("mailinator.com", DISPOSABLE_DOMAINS)
        self.assertIn("yopmail.com", DISPOSABLE_DOMAINS)
        self.assertIn("guerrillamail.com", DISPOSABLE_DOMAINS)
        self.assertIn("10minutemail.com", DISPOSABLE_DOMAINS)

    def test_free_role_and_tld_sets_populated(self) -> None:
        self.assertIn("gmail.com", FREE_EMAIL_PROVIDERS)
        self.assertIn("yahoo.com", FREE_EMAIL_PROVIDERS)
        self.assertIn("info", ROLE_ACCOUNTS)
        self.assertIn("noreply", ROLE_ACCOUNTS)
        self.assertIn("admin", ROLE_ACCOUNTS)
        self.assertIn("zip", SUSPICIOUS_TLDS)


class TestAssessEmailDomain(unittest.TestCase):
    def test_corporate_named_email_scores_high(self) -> None:
        res = assess_email_domain("alice.smith@acme-corp.example")
        self.assertTrue(res["valid_syntax"])
        self.assertTrue(res["is_corporate"])
        self.assertFalse(res["is_free_provider"])
        self.assertFalse(res["is_disposable"])
        self.assertFalse(res["is_role_account"])
        self.assertEqual(res["classification"], "corporate")
        self.assertGreaterEqual(res["b2b_lead_score"], 90)

    def test_free_provider_flagged(self) -> None:
        for addr in ("founder@gmail.com", "buyer@yahoo.com", "ops@outlook.com"):
            res = assess_email_domain(addr)
            self.assertTrue(res["is_free_provider"], addr)
            self.assertFalse(res["is_corporate"], addr)
            self.assertEqual(res["classification"], "free_personal")
            self.assertLessEqual(res["b2b_lead_score"], 50)

    def test_disposable_domain_flagged(self) -> None:
        for addr in ("throwaway@mailinator.com", "test@yopmail.com", "x@10minutemail.com", "a@sub.guerrillamail.com"):
            res = assess_email_domain(addr)
            self.assertTrue(res["is_disposable"], addr)
            self.assertFalse(res["is_corporate"], addr)
            self.assertEqual(res["classification"], "disposable")
            self.assertLessEqual(res["b2b_lead_score"], 15)

    def test_role_accounts_flagged(self) -> None:
        for addr in ("info@acme-corp.example", "noreply@acme-corp.example", "admin+alerts@acme-corp.example"):
            res = assess_email_domain(addr)
            self.assertTrue(res["is_role_account"], addr)
            self.assertEqual(res["classification"], "corporate_role")
            self.assertIn("role_account", res["flags"])
            self.assertLess(res["b2b_lead_score"], 90)

    def test_suspicious_tld_and_punycode(self) -> None:
        res_tld = assess_email_domain("buyer@quickdeal.zip")
        self.assertTrue(res_tld["is_suspicious_tld"])
        self.assertIn("suspicious_tld", res_tld["flags"])

        # Cyrillic 'а' inside paypal encoded as punycode xn--pypal-4ve.com
        puny = "p\u0430ypal.com".encode("idna").decode("ascii")
        res_puny = assess_email_domain(f"billing@{puny}")
        self.assertTrue(res_puny["is_punycode"])
        self.assertIn("punycode", res_puny["flags"])
        self.assertIn("mixed_script", res_puny["flags"])
        self.assertLess(res_puny["b2b_lead_score"], 60)

    def test_invalid_and_ip_literal_emails(self) -> None:
        self.assertFalse(assess_email_domain("not-an-email")["valid_syntax"])
        self.assertFalse(assess_email_domain("a@b@c.com")["valid_syntax"])
        self.assertFalse(assess_email_domain(".lead@acme.com")["valid_syntax"])
        ip_res = assess_email_domain("user@[192.0.2.10]")
        self.assertTrue(ip_res["is_ip_domain"])
        self.assertEqual(ip_res["classification"], "suspicious")
        self.assertLessEqual(ip_res["b2b_lead_score"], 35)


class TestDetectTyposquat(unittest.TestCase):
    REFS = ["paypal.com", "stripe.com", "google.com", "microsoft.com"]

    def test_exact_match_is_low_risk(self) -> None:
        res = detect_typosquat("paypal.com", self.REFS)
        self.assertTrue(res["exact_match"])
        self.assertFalse(res["is_typosquat"])
        self.assertEqual(res["risk_level"], "low")
        self.assertEqual(res["risk_score"], 0)

    def test_unicode_homoglyph_and_punycode_critical(self) -> None:
        spoof_uni = "p\u0430ypal.com"
        res_uni = detect_typosquat(spoof_uni, self.REFS)
        self.assertTrue(res_uni["is_typosquat"])
        self.assertTrue(res_uni["is_mixed_script"])
        self.assertEqual(res_uni["risk_level"], "critical")
        self.assertIn("unicode_homoglyph", res_uni["top_match"]["techniques"])

        spoof_puny = spoof_uni.encode("idna").decode("ascii")
        res_puny = detect_typosquat(f"https://{spoof_puny}/login", self.REFS)
        self.assertTrue(res_puny["is_punycode"])
        self.assertEqual(res_puny["risk_level"], "critical")
        self.assertIn("unicode_homoglyph", res_puny["top_match"]["techniques"])

    def test_ascii_homoglyph_detected(self) -> None:
        res = detect_typosquat("paypa1.com", self.REFS)
        self.assertTrue(res["is_typosquat"])
        self.assertEqual(res["risk_level"], "critical")
        self.assertIn("homoglyph_substitution", res["top_match"]["techniques"])

        res_g = detect_typosquat("g00gle.com", self.REFS)
        self.assertEqual(res_g["risk_level"], "critical")
        self.assertIn("homoglyph_substitution", res_g["top_match"]["techniques"])

    def test_brand_prefix_and_suffix_combo(self) -> None:
        res = detect_typosquat("paypal-login.com", self.REFS)
        self.assertTrue(res["is_typosquat"])
        self.assertIn(res["risk_level"], ("high", "critical"))
        self.assertIn("brand_phish_combo", res["top_match"]["techniques"])

        res_sub = detect_typosquat("stripe.com.verify-account.xyz", self.REFS)
        self.assertTrue(res_sub["is_typosquat"])
        self.assertEqual(res_sub["risk_level"], "critical")
        self.assertIn("subdomain_brand_spoof", res_sub["top_match"]["techniques"])

    def test_keyboard_adjacent_swap_and_transposition(self) -> None:
        res_kb = detect_typosquat("steipe.com", self.REFS)  # r -> e (adjacent on QWERTY)
        self.assertTrue(res_kb["is_typosquat"])
        self.assertIn("keyboard_adjacent_swap", res_kb["top_match"]["techniques"])
        self.assertIn(res_kb["risk_level"], ("high", "critical"))

        res_tr = detect_typosquat("goolge.com", self.REFS)  # g-l transposition
        self.assertTrue(res_tr["is_typosquat"])
        self.assertIn("transposition", res_tr["top_match"]["techniques"])
        self.assertEqual(res_tr["top_match"]["damerau_levenshtein_distance"], 1)

    def test_tld_swap_and_benign_unrelated(self) -> None:
        res_tld = detect_typosquat("stripe.xyz", self.REFS)
        self.assertTrue(res_tld["is_typosquat"])
        self.assertIn("tld_swap", res_tld["top_match"]["techniques"])
        self.assertEqual(res_tld["risk_level"], "critical")

        res_benign = detect_typosquat("northwind-logistics.example", self.REFS)
        self.assertFalse(res_benign["is_typosquat"])
        self.assertEqual(res_benign["risk_level"], "low")


class TestEvaluateDnsAuthRecords(unittest.TestCase):
    def test_strong_configuration_grades_a_plus(self) -> None:
        future_exp = (datetime.now(timezone.utc) + timedelta(days=180)).replace(microsecond=0).isoformat()
        sec_txt = f"Contact: mailto:security@acme.example\nExpires: {future_exp}\n"
        res = evaluate_dns_auth_records(
            spf_txt="v=spf1 include:_spf.google.com -all",
            dmarc_txt="v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc@acme.example",
            mx_hosts=["10 aspmx.l.google.com", "20 alt1.aspmx.l.google.com"],
            security_txt=sec_txt,
        )
        self.assertEqual(res["grade"], "A+")
        self.assertEqual(res["spoofing_score"], 0)
        self.assertEqual(res["trust_score"], 100)
        self.assertEqual(res["spoofing_risk_level"], "low")
        self.assertIn("Google Workspace", res["mx"]["providers"])
        self.assertTrue(res["security_txt"]["valid"])

    def test_weak_spf_plus_all_and_dmarc_none_is_critical(self) -> None:
        res = evaluate_dns_auth_records(
            spf_txt="v=spf1 +all",
            dmarc_txt="v=DMARC1; p=none",
            mx_hosts=["10 198.51.100.5"],
        )
        self.assertEqual(res["spoofing_risk_level"], "critical")
        self.assertGreaterEqual(res["spoofing_score"], 75)
        self.assertEqual(res["grade"], "F")
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("spf_pass_all", codes)
        self.assertIn("dmarc_none", codes)
        self.assertIn("mx_ip_literal", codes)
        self.assertTrue(any("Replace '+all' with '-all'" in r for r in res["remediation"]))

    def test_softfail_and_quarantine_middle_grade(self) -> None:
        res = evaluate_dns_auth_records(
            spf_txt="v=spf1 include:spf.protection.outlook.com ~all",
            dmarc_txt="v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.org",
            mx_hosts=["0 example-org.mail.protection.outlook.com"],
        )
        self.assertIn(res["grade"], ("B", "C"))
        self.assertIn("Microsoft 365", res["mx"]["providers"])
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("spf_softfail_all", codes)
        self.assertIn("dmarc_quarantine", codes)
        self.assertIn("dmarc_partial_pct", codes)

    def test_missing_records_and_null_mx_and_lookup_limit(self) -> None:
        missing = evaluate_dns_auth_records()
        self.assertEqual(missing["spoofing_risk_level"], "critical")
        self.assertTrue(any("v=spf1" in r for r in missing["remediation"]))
        self.assertTrue(any("v=DMARC1" in r for r in missing["remediation"]))

        parked = evaluate_dns_auth_records(
            spf_txt="v=spf1 -all",
            dmarc_txt="v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@parked.example",
            mx_hosts=["0 ."],
        )
        self.assertTrue(parked["mx"]["is_null_mx"])
        self.assertEqual(parked["grade"], "A+")

        many_includes = "v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(12)) + " ptr ip4:0.0.0.0/0 -all"
        over = evaluate_dns_auth_records(spf_txt=many_includes, dmarc_txt="v=DMARC1; p=reject; rua=mailto:sec@e.com")
        codes = {f["code"] for f in over["findings"]}
        self.assertIn("spf_lookup_limit_exceeded", codes)
        self.assertIn("spf_deprecated_ptr", codes)
        self.assertIn("spf_overly_broad_cidr", codes)

    def test_expired_security_txt_flagged(self) -> None:
        res = evaluate_dns_auth_records(
            spf_txt="v=spf1 -all",
            dmarc_txt="v=DMARC1; p=reject; rua=mailto:sec@example.com",
            security_txt="Contact: mailto:sec@example.com\nExpires: 2020-01-01T00:00:00Z\n",
        )
        self.assertTrue(res["security_txt"]["expired"])
        self.assertFalse(res["security_txt"]["valid"])


class TestMcpServer(unittest.TestCase):
    def test_initialize_and_tools_list(self) -> None:
        init_resp = mcp_server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "domain-trust-verifier")

        list_resp = mcp_server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertEqual(
            tool_names,
            ["assess_email_domain", "detect_typosquat", "evaluate_dns_auth_records"],
        )

    def test_tools_call_and_errors(self) -> None:
        call_resp = mcp_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "assess_email_domain",
                    "arguments": {"email": "temp@mailinator.com"},
                },
            }
        )
        self.assertFalse(call_resp["result"]["isError"])
        data = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertTrue(data["is_disposable"])

        typo_resp = mcp_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "detect_typosquat",
                    "arguments": {"domain": "paypal-login.com", "reference_domains": ["paypal.com"]},
                },
            }
        )
        self.assertFalse(typo_resp["result"]["isError"])
        self.assertTrue(json.loads(typo_resp["result"]["content"][0]["text"])["is_typosquat"])

        dns_resp = mcp_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "evaluate_dns_auth_records",
                    "arguments": {"spf_txt": "v=spf1 +all", "dmarc_txt": "v=DMARC1; p=none"},
                },
            }
        )
        self.assertFalse(dns_resp["result"]["isError"])
        self.assertEqual(json.loads(dns_resp["result"]["content"][0]["text"])["grade"], "F")

        bad_resp = mcp_server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "no_such_tool", "arguments": {}},
            }
        )
        self.assertTrue(bad_resp["result"]["isError"])

        notif = mcp_server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(notif)


@unittest.skipUnless(HAS_FASTAPI, "fastapi not installed")
class TestApiAndDiscovery(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(api.app)

    def test_health_endpoints(self) -> None:
        for path in ("/health", "/v1/health"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json()["status"], "ok")
            self.assertEqual(resp.json()["service"], "domain-trust-verifier")

    def test_core_endpoints_and_metrics(self) -> None:
        r_email = self.client.post("/v1/email", json={"email": "bob@yopmail.com"})
        self.assertEqual(r_email.status_code, 200)
        self.assertTrue(r_email.json()["is_disposable"])

        r_typo = self.client.post(
            "/v1/typosquat",
            json={"domain": "paypa1.com", "reference_domains": ["paypal.com"]},
        )
        self.assertEqual(r_typo.status_code, 200)
        self.assertEqual(r_typo.json()["risk_level"], "critical")

        r_dns = self.client.post(
            "/v1/dns-auth",
            json={
                "spf_txt": "v=spf1 include:_spf.google.com -all",
                "dmarc_txt": "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com",
                "mx_hosts": ["10 aspmx.l.google.com"],
            },
        )
        self.assertEqual(r_dns.status_code, 200)
        self.assertEqual(r_dns.json()["grade"], "A+")

        r_metrics = self.client.get("/v1/metrics")
        self.assertEqual(r_metrics.status_code, 200)
        metrics = r_metrics.json()
        self.assertGreaterEqual(metrics["email_checks"], 1)
        self.assertGreaterEqual(metrics["typosquat_checks"], 1)
        self.assertGreaterEqual(metrics["dns_auth_checks"], 1)
        self.assertGreaterEqual(metrics["reference_list_sizes"]["disposable_domains"], 80)

    def test_discovery_endpoints(self) -> None:
        self.assertEqual(self.client.get("/llms.txt").status_code, 200)
        self.assertIn("Domain Trust Verifier", self.client.get("/llms.txt").text)
        self.assertEqual(self.client.get("/robots.txt").status_code, 200)

        card_v1 = self.client.get("/.well-known/agent-card.json")
        self.assertEqual(card_v1.status_code, 200)
        self.assertEqual(card_v1.json()["name"], "Domain Trust Verifier")
        self.assertEqual(len(card_v1.json()["skills"]), 3)

        card_v03 = self.client.get("/.well-known/agent.json")
        self.assertEqual(card_v03.status_code, 200)
        self.assertEqual(card_v03.json()["protocolVersion"], "0.3.0")

    def test_x402_gating_when_enabled(self) -> None:
        with mock.patch.dict(os.environ, {"X402_ENABLED": "true", "X402_TEST_TOKEN": "demo-pass-token"}):
            # Discovery & health stay public
            self.assertEqual(self.client.get("/health").status_code, 200)
            self.assertEqual(self.client.get("/v1/health").status_code, 200)
            self.assertEqual(self.client.get("/llms.txt").status_code, 200)
            self.assertEqual(self.client.get("/.well-known/agent-card.json").status_code, 200)

            # Protected endpoint returns 402 without valid token
            r_unpaid = self.client.post("/v1/email", json={"email": "alice@example.com"})
            self.assertEqual(r_unpaid.status_code, 402)
            self.assertEqual(r_unpaid.json()["error"], "payment_required")

            # Valid token succeeds
            r_paid = self.client.post(
                "/v1/email",
                json={"email": "alice@example.com"},
                headers={"X-PAYMENT": "demo-pass-token"},
            )
            self.assertEqual(r_paid.status_code, 200)


if __name__ == "__main__":
    unittest.main()
