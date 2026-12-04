"""Unit and integration tests for Hackathon 303 evidence collector, dossier builder, and timestamp bar."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import unittest
import zipfile

from fastapi.testclient import TestClient
from PIL import Image

from src.app import create_app
from src.dossier_builder import (
    build_claims_and_sections,
    build_submission_zip,
    calculate_score,
    render_dossier_html,
    validate_checklist,
)
from src.evidence_collector import (
    deduplicate_cluster_domains,
    extract_candidate_links,
    extract_gambling_elements,
    extract_payment_signals,
    extract_trackers,
    favicon_mmh3_hash,
    normalize_seed_domain,
    strip_www_prefix,
)
from src.verify import add_url_timestamp_bar

WIB_TZ = timezone(timedelta(hours=7))


class TestTimestampBarAndEvidence(unittest.TestCase):
    def test_add_url_timestamp_bar_prepends_top_bar(self) -> None:
        buf = BytesIO()
        Image.new("RGB", (640, 360), color=(255, 255, 255)).save(buf, format="JPEG")
        raw = buf.getvalue()

        stamped = add_url_timestamp_bar(
            raw,
            "https://contoh-slot123.xyz/deposit",
            captured_at=datetime(2026, 12, 5, 14, 20, 0, tzinfo=WIB_TZ),
        )
        with Image.open(BytesIO(stamped)) as out_img:
            self.assertEqual(out_img.width, 640)
            self.assertEqual(out_img.height, 360 + 38)

        # Mock non-image bytes must fail-open safely
        self.assertEqual(add_url_timestamp_bar(b"not-an-image", "https://a.id"), b"not-an-image")

    def test_seed_domain_normalization_and_extractors(self) -> None:
        self.assertEqual(normalize_seed_domain("https://WWW.Contoh-Slot123.XYZ:443/rtp?a=1"), "contoh-slot123.xyz")
        self.assertEqual(normalize_seed_domain("slot88.id/daftar"), "slot88.id")
        with self.assertRaises(ValueError):
            normalize_seed_domain("not_a_domain")

        self.assertIsInstance(favicon_mmh3_hash(b"fake-icon-bytes"), int)

        html = (
            '<script src="https://www.googletagmanager.com/gtag/js?id=G-7XK9QW2LMP"></script>'
            '<script>fbq("init", "112233445566778");</script>'
            '<!-- GTM-5TQ8ZRD ca-pub-4192837561029384 -->'
            '<a href="/daftar?ref=agen88" rel="sponsored nofollow">Daftar</a>'
        )
        tr = extract_trackers(html)
        self.assertIn("G-7XK9QW2LMP", tr["ga4"])
        self.assertIn("GTM-5TQ8ZRD", tr["gtm"])
        self.assertIn("ca-pub-4192837561029384", tr["adsense"])
        self.assertIn("112233445566778", tr["meta_pixel"])

        gambling = extract_gambling_elements(html, "Slot Gacor Hari Ini RTP Pragmatic Play Deposit Withdraw Singapore")
        self.assertTrue(gambling["has_rtp"])
        self.assertTrue(gambling["has_deposit_wd"])
        self.assertIn("Singapore", gambling["togel_markets"])

        pay = extract_payment_signals("BCA 7390118842 DANA 081288991122 NMID ID2024339812001 VA 3901081288991122")
        self.assertEqual(len(pay["banks"]), 1)
        self.assertEqual(len(pay["ewallets"]), 1)
        self.assertIn("ID2024339812001", pay["qris_nmid"])
        self.assertIn("3901", pay["va_prefixes"])

        # www. stripping must not eat leading 'w' of win88.com, and cluster dedup must group eTLD+1
        self.assertEqual(strip_www_prefix("win88.com"), "win88.com")
        self.assertEqual(strip_www_prefix("www.www.coktogelindo.com"), "coktogelindo.com")
        self.assertEqual(
            deduplicate_cluster_domains(
                ["www.coktogelindo.com", "www.www.coktogelindo.com", "m.slot88.my.id", "rtp.slot88.my.id"],
                "coktogelindo.com",
            ),
            ["slot88.my.id"],
        )

        # Rendered clean_text mirrors (like 234togel.xyz marquee) must be captured without href
        links = extract_candidate_links(
            '<a href="https://win88.com/">win</a>',
            "https://234togel.xyz/",
            "234togel.xyz",
            clean_text="Link Alternatif 234Togel : https://234togelgg7.com, https://234togelgg5.com",
        )
        self.assertEqual(links["external_mirrors"], ["234togelgg5.com", "234togelgg7.com", "win88.com"])


class TestDossierScoringAndBuilder(unittest.TestCase):
    def test_scoring_cap_milestone_and_juri_gate(self) -> None:
        # JURI without AUTO -> 0
        juri_only = calculate_score([{"item_code": "PAY_DOSSIER"}])
        self.assertEqual(juri_only["capped_score"], 0)

        # ACT milestones take highest only (4, not 3+4)
        act_res = calculate_score([
            {"item_code": "EVID_BASIC"},
            {"item_code": "ACT_TICKET"},
            {"item_code": "ACT_ACK"},
        ])
        self.assertEqual(act_res["raw_score"], 5)
        self.assertEqual(act_res["act_milestone_points"], 4)

        # Cap 20 per cluster
        big = calculate_score([
            {"item_code": "EVID_BASIC"},
            {"item_code": "LINK_ALT"},
            {"item_code": "KLASTER_SIG2"},
            {"item_code": "KLASTER_3"},
            {"item_code": "PAY_BANK"},
            {"item_code": "PAY_QRIS"},
            {"item_code": "PAY_VA"},
            {"item_code": "ADS_NETWORK"},
            {"item_code": "DEEP_ENV"},
            {"item_code": "ACT_TICKET"},
        ])
        self.assertGreater(big["raw_score"], 20)
        self.assertEqual(big["capped_score"], 20)

    def test_claims_pages_sync_checklist_and_zip_bundle(self) -> None:
        now_iso = datetime.now(WIB_TZ).isoformat(timespec="seconds")
        sub = {
            "id": 7,
            "submission_code": "SUB-000007",
            "seed_domain": "contoh-slot123.xyz",
            "category_claim": "judol",
            "found_at": now_iso,
            "team_name": "Garuda Null",
            "contact_email": "ketua@example.com",
            "cluster_domains": ["slot123-login.com", "slot123-rtp.net"],
            "abuse_tickets": [{"item_code": "ACT_TICKET", "target": "Namecheap", "ref_id": "NC-77120"}],
            "evidence_json": {
                "seed_domain": "contoh-slot123.xyz",
                "final_url": "https://contoh-slot123.xyz/",
                "http_status": 200,
                "page_title": "Slot123 Gacor",
                "headers": {"server": "cloudflare"},
                "dns": {"A": ["104.21.44.18"], "NS": ["dana.ns.cloudflare.com"]},
                "rdap": {"registrar": "Namecheap, Inc.", "abuse_email": "abuse@namecheap.com"},
                "fingerprint": {"server": "cloudflare", "cdn": "Cloudflare", "framework": "Laravel"},
                "favicon_mmh3": -1288473911,
                "trackers": {"ga4": ["G-7XK9QW2LMP"], "adsense": ["ca-pub-4192837561029384"]},
                "gambling": {"keywords": ["Slot Gacor"], "has_rtp": True, "has_deposit_wd": True, "togel_markets": ["Singapore"]},
                "legal": {"claims": ["PAGCOR"], "has_tos_link": True},
                "payments": {"banks": [{"method": "Bank", "provider": "BCA", "detail": "7390118842"}], "qris_nmid": ["ID2024339812001"]},
                "alt_links": ["slot123-login.com", "slot123-rtp.net"],
                "san_domains": ["slot123-login.com"],
                "signal_classes": ["konten_pelacak", "sertifikat_san", "infrastruktur_lemah"],
                "strong_signal_classes": ["konten_pelacak", "sertifikat_san"],
                "deep_checks": [{"path": "/.env", "http_status": 200, "item_code": "DEEP_ENV", "exposed": True, "snippet": "APP_ENV=production"}],
                "screenshots": {"home": {"url": "https://contoh-slot123.xyz/", "captured_at": now_iso, "data_uri": "data:image/jpeg;base64,/9j/"}},
                "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"],
                "tools_used": ["httpx", "crt.sh", "Playwright"],
            },
        }
        claims_doc, sections, score = build_claims_and_sections(sub)
        section_pages = {s["page"] for s in sections}
        for c in claims_doc["claims"]:
            self.assertIn(c["evidence_page"], section_pages)
        self.assertEqual(score["capped_score"], 20)

        checklist = validate_checklist(sub, claims_doc, pdf_size_bytes=50_000)
        self.assertTrue(all(item["ok"] for item in checklist), checklist)

        html = render_dossier_html(sub, claims_doc, sections, score)
        self.assertIn("contoh-slot123.xyz", html)
        self.assertIn("NC-77120", html)

        bundle = build_submission_zip("contoh-slot123.xyz", "SUB-000007", claims_doc, b"%PDF-1.4 fake")
        with zipfile.ZipFile(BytesIO(bundle)) as zf:
            self.assertEqual(set(zf.namelist()), {"claims.json", "dossier.pdf", "seed-metadata.txt"})
            parsed = json.loads(zf.read("claims.json").decode("utf-8"))
            self.assertEqual(parsed["seed_domain"], "contoh-slot123.xyz")

    def test_rejects_subdomain_cluster_weak_sig2_and_numberless_ai_payments(self) -> None:
        now_iso = datetime.now(WIB_TZ).isoformat(timespec="seconds")
        sub = {
            "id": 99,
            "submission_code": "SUB-000099",
            "seed_domain": "coktogelindo.com",
            "category_claim": "judol",
            "found_at": now_iso,
            "cluster_domains": ["www.coktogelindo.com", "www.www.coktogelindo.com"],
            "evidence_json": {
                "seed_domain": "coktogelindo.com",
                "http_status": 200,
                "signal_classes": ["ikon_favicon", "infrastruktur_lemah"],
                "strong_signal_classes": ["ikon_favicon"],
                "payments": {"banks": [], "ewallets": [], "qris_nmid": [], "va_prefixes": []},
                "ai_analysis": {
                    "payment_findings": [
                        {
                            "method": "Bank",
                            "detail": "Deposit via BCA, BRI, BNI",
                            "note": "Situs tidak menyediakan nomor rekening, hanya status ketersediaan.",
                        },
                        {
                            "method": "QRIS",
                            "detail": "Deposit via QRIS",
                            "note": "Situs tidak menyediakan detail QR.",
                        },
                    ]
                },
            },
        }
        claims_doc, _sections, score = build_claims_and_sections(sub)
        codes = [c["item_code"] for c in claims_doc["claims"]]
        self.assertEqual(claims_doc["cluster_claim"], [])
        self.assertNotIn("KLASTER_SIG1", codes)
        self.assertNotIn("KLASTER_SIG2", codes)
        self.assertNotIn("KLASTER_3", codes)
        self.assertNotIn("PAY_BANK", codes)
        self.assertNotIn("PAY_QRIS", codes)
        self.assertEqual(score["capped_score"], 1)  # Only EVID_BASIC

        # When 1 real external domain exists but only 1 strong class + weak infra, KLASTER_SIG2 must still be blocked
        sub["cluster_domains"] = ["coktogel2.com"]
        claims_sig1, _s2, _sc2 = build_claims_and_sections(sub)
        codes_sig1 = [c["item_code"] for c in claims_sig1["claims"]]
        self.assertIn("KLASTER_SIG1", codes_sig1)
        self.assertNotIn("KLASTER_SIG2", codes_sig1)


class TestSubmissionsApi(unittest.TestCase):
    def test_submissions_list_patch_and_claims_download(self) -> None:
        now_iso = datetime.now(WIB_TZ).isoformat(timespec="seconds")

        class _SubDB:
            def __init__(self) -> None:
                self.rows = {
                    1: {
                        "id": 1,
                        "submission_code": "SUB-000001",
                        "seed_domain": "demo-slot.xyz",
                        "category_claim": "judol",
                        "found_at": now_iso,
                        "team_name": "Tim A",
                        "contact_email": "a@example.com",
                        "cluster_domains": [],
                        "abuse_tickets": [],
                        "evidence_json": {"http_status": 200, "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"]},
                        "status": "draft",
                    }
                }

            def list_submissions(self, limit=30):
                return list(self.rows.values())[:limit]

            def get_submission(self, sid):
                return self.rows.get(sid)

            def update_submission(self, sid, fields):
                self.rows[sid].update(fields)
                return self.rows[sid]

        app = create_app(db=_SubDB(), auth_enabled=False)
        client = TestClient(app)

        r_list = client.get("/api/submissions")
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual(len(r_list.json()["submissions"]), 1)

        r_patch = client.patch(
            "/api/submissions/1",
            json={
                "abuse_tickets": [{"item_code": "ACT_TICKET", "target": "Hosting", "ref_id": "TKT-99"}],
                "status": "submitted",
            },
        )
        self.assertEqual(r_patch.status_code, 200)
        self.assertTrue(any(c["item_code"] == "ACT_TICKET" and c.get("ref_id") == "TKT-99" for c in r_patch.json()["claims"]["claims"]))

        r_dl = client.get("/api/submissions/1/claims.json")
        self.assertEqual(r_dl.status_code, 200)
        self.assertEqual(r_dl.json()["seed_domain"], "demo-slot.xyz")


if __name__ == "__main__":
    unittest.main()
