"""
Comprehensive Verification Suite for YemenScan's Reference-Based Security Enrichment Engine.

Tests all mandatory guarantees:
  1. Reference Accuracy (CVSS v2.0/v3.0/v3.1/v4.0 validation with ZERO local math,
     MITRE CWE v4.21 status & MappingNotes.Usage, OWASP Top 10:2025 + 2021 + API 2023,
     FIRST EPSS, atomic CISA KEV mirror with withdrawals).
  2. Missing Data Discipline (NULL / UNAVAILABLE / NOT_APPLICABLE / PENDING — zero fabrication).
  3. Data Conflict Handling (NVD vs CNA vs ADP, published severity contradiction,
     Nuclei vs NVD, multi-CVE FindingCVELink, Rejected/Disputed CVEs, stale EPSS date guard).
  4. Infrastructure & Resilience (outage preservation as STALE, Celery Beat schedules,
     legacy catalog quarantine audit).
  5. Security, Privacy & RBAC (zero target domain/IP leakage to external APIs,
     admin-only reference sync, strict scan ownership isolation blocking cross-user & admin snooping,
     Gemini AI non-fabrication guardrails & immutable report reference snapshots).
  6. End-to-End Pipeline (raw Nuclei JSONL + raw Wapiti 3.3.2 JSON -> unify -> DB -> enrich
     -> FastAPI filtering/sorting -> export JSON -> AI report without altering raw files).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

# Isolated real-PostgreSQL test schema (NEVER touches production `public` tables)
os.environ["AUTO_CVE_ENRICHMENT"] = "false"
os.environ["YEMENSCAN_DISABLE_REDIS"] = "true"

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from database import Base, DATABASE_URL, engine, get_db
from models import (
    AIReports,
    Assets,
    CISAKEVEntry,
    CWEDefinition,
    EnrichmentSyncMetadata,
    FindingCVELink,
    ScanSessions,
    Targets,
    User,
    UserRole,
    VulnerabilityCatalog,
    VulnerabilityFindings,
)
import core.cvss_calculator as cvss_calc_mod
from core.cvss_validator import (
    CVSS_SELECTION_POLICY,
    normalize_scanner_severity,
    official_cvss_severity,
    select_preferred_cvss_assessment,
    validate_cvss_vector,
    validate_published_cvss_assessment,
)
from core.cwe_owasp_kb import (
    CWE_CATALOG,
    CWE_CONTENT_VERSION,
    detect_api_context,
    get_cwe_mapping_assessment,
    match_wapiti_official_cwe,
    resolve_owasp_for_cwes,
)
from core.threat_intel_client import (
    fetch_cisa_kev_feed,
    parse_mitre_cve_record,
    parse_nvd_cve_item,
)
from core.vuln_normalizer import normalize_vulnerability
from core.enrichment_service import (
    enrich_cve_batch,
    seed_cwe_definitions_to_db,
    sync_cisa_kev_to_db,
    sync_epss_for_catalog,
)
from core.db_service import create_target_and_session, ingest_vulnerabilities, save_discovered_assets
from core.nuclei_shared import parse_nuclei_json_output
from core.stage3_vulnerabilities import parse_wapiti_json_output, unify_and_save_vulnerabilities
from core.celery_app import celery_app
from core.security import create_access_token, get_password_hash
from init_db import audit_and_quarantine_legacy_catalog
from main import SYSTEM_PROMPT_EXECUTIVE, SYSTEM_PROMPT_TECHNICAL, app


class TestReferenceBasedSecurityEnrichment(unittest.TestCase):
    TEST_SCHEMA = "test_ref_enrichment_suite"

    @classmethod
    def setUpClass(cls):
        # Create an isolated PostgreSQL schema so real PostgreSQL DDL/JSONB/ON CONFLICT
        # runs with ZERO impact on production `public` tables in yemenscan_db!
        with engine.begin() as conn:
            conn.execute(text(f"DROP SCHEMA IF EXISTS {cls.TEST_SCHEMA} CASCADE"))
            conn.execute(text(f"CREATE SCHEMA {cls.TEST_SCHEMA}"))

        cls.test_engine = create_engine(
            DATABASE_URL,
            pool_pre_ping=True,
            connect_args={"options": f"-csearch_path={cls.TEST_SCHEMA}"},
        )
        cls.TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cls.test_engine)
        Base.metadata.create_all(bind=cls.test_engine)

        def _override_get_db():
            db = cls.TestSessionLocal()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override_get_db

    @classmethod
    def tearDownClass(cls):
        app.dependency_overrides.pop(get_db, None)
        try:
            cls.test_engine.dispose()
        finally:
            with engine.begin() as conn:
                conn.execute(text(f"DROP SCHEMA IF EXISTS {cls.TEST_SCHEMA} CASCADE"))

    def setUp(self):
        self.db = self.TestSessionLocal()
        for tbl in (
            FindingCVELink,
            VulnerabilityFindings,
            AIReports,
            Assets,
            ScanSessions,
            Targets,
            VulnerabilityCatalog,
            CISAKEVEntry,
            CWEDefinition,
            EnrichmentSyncMetadata,
            User,
        ):
            self.db.query(tbl).delete()
        self.db.commit()
        seed_cwe_definitions_to_db(self.db)
        self.tmp_dir = tempfile.mkdtemp(prefix="yemenscan_ref_enrich_")

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)
        for sid in ("scan_owned_a", "scan_e2e_ref", "scan_multi_cve", "scan_state", "scan_privacy", "scan_reingest"):
            p = os.path.join(_PROJECT_ROOT, "scans", sid)
            if os.path.exists(p):
                shutil.rmtree(p, ignore_errors=True)

    # =========================================================================
    # 1. Reference Accuracy Tests
    # =========================================================================
    def test_01_zero_local_cvss_math_and_official_rating_scales(self):
        # Local mathematical base-score calculation MUST be permanently removed
        self.assertFalse(hasattr(cvss_calc_mod, "compute_cvss_v3_base_score"))
        self.assertFalse(hasattr(cvss_calc_mod, "cvss_roundup"))
        self.assertFalse(hasattr(cvss_calc_mod, "reconcile_cvss_metrics"))

        # Official FIRST CVSS v3.x & v4.0 scale (0.0 -> NONE, distinct from INFORMATIONAL)
        for ver in ("3.0", "3.1", "4.0"):
            self.assertEqual(official_cvss_severity(0.0, ver), "NONE")
            self.assertEqual(official_cvss_severity(0.1, ver), "LOW")
            self.assertEqual(official_cvss_severity(3.9, ver), "LOW")
            self.assertEqual(official_cvss_severity(4.0, ver), "MEDIUM")
            self.assertEqual(official_cvss_severity(6.9, ver), "MEDIUM")
            self.assertEqual(official_cvss_severity(7.0, ver), "HIGH")
            self.assertEqual(official_cvss_severity(8.9, ver), "HIGH")
            self.assertEqual(official_cvss_severity(9.0, ver), "CRITICAL")
            self.assertEqual(official_cvss_severity(10.0, ver), "CRITICAL")
            self.assertIsNone(official_cvss_severity(None, ver))
            self.assertIsNone(official_cvss_severity(10.5, ver))

        # Historical official NIST CVSS v2.0 scale (0.0-3.9 LOW, 4.0-6.9 MEDIUM, 7.0-10.0 HIGH)
        self.assertEqual(official_cvss_severity(0.0, "2.0"), "LOW")
        self.assertEqual(official_cvss_severity(3.9, "2.0"), "LOW")
        self.assertEqual(official_cvss_severity(4.0, "2.0"), "MEDIUM")
        self.assertEqual(official_cvss_severity(6.9, "2.0"), "MEDIUM")
        self.assertEqual(official_cvss_severity(7.0, "2.0"), "HIGH")
        self.assertEqual(official_cvss_severity(10.0, "2.0"), "HIGH")

        # Vector validation for v2.0, v3.0, v3.1, v4.0
        self.assertTrue(validate_cvss_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "4.0")["valid"])
        self.assertTrue(validate_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "3.1")["valid"])
        self.assertTrue(validate_cvss_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "3.0")["valid"])
        self.assertTrue(validate_cvss_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0")["valid"])
        self.assertFalse(validate_cvss_vector("CVSS:3.1/AV:N/AC:L", "3.1")["valid"])

        # Scanner severity separates INFORMATIONAL & UNKNOWN cleanly from CVSS NONE
        self.assertEqual(normalize_scanner_severity("info"), "INFORMATIONAL")
        self.assertEqual(normalize_scanner_severity("NONE"), "NONE")
        self.assertEqual(normalize_scanner_severity(""), "UNKNOWN")

    def test_02_official_mitre_cwe_v421_and_owasp_2025_2021_api2023_mappings(self):
        self.assertEqual(CWE_CONTENT_VERSION, "4.21")
        # ZERO default_cvss or default_vector in CWE_CATALOG
        for cwe_id, rec in CWE_CATALOG.items():
            self.assertNotIn("default_cvss", rec)
            self.assertNotIn("default_vector", rec)

        # MITRE CWE official Status & MappingNotes.Usage verified
        cwe16 = get_cwe_mapping_assessment("CWE-16")
        self.assertTrue(cwe16["is_deprecated_or_obsolete"])
        self.assertTrue(cwe16["is_prohibited_or_discouraged"])

        cwe89 = get_cwe_mapping_assessment("CWE-89")
        self.assertEqual(cwe89["status"], "Stable")
        self.assertEqual(cwe89["mapping_usage"], "Allowed")

        # Official OWASP 2025 (primary) vs OWASP 2021 (historical)
        ow_918_web = resolve_owasp_for_cwes(["CWE-918"], is_api_context=False)
        self.assertEqual(ow_918_web["owasp_2025_categories"], ["A01:2025-Broken Access Control"])
        self.assertEqual(ow_918_web["owasp_2021_categories"], ["A10:2021-Server-Side Request Forgery (SSRF)"])
        self.assertEqual(ow_918_web["owasp_api_2023_categories"], [])  # Not API context!
        self.assertIsNone(ow_918_web["owasp_api_2023"])

        # API context unlocks official OWASP API Security Top 10:2023
        ow_918_api = resolve_owasp_for_cwes(["CWE-918"], is_api_context=True)
        self.assertEqual(ow_918_api["owasp_api_2023_categories"], ["API7:2023-Server Side Request Forgery"])

        # Multi-category OWASP API support (CWE-285 maps to BOTH API1:2023 and API5:2023)
        ow_285_api = resolve_owasp_for_cwes(["CWE-285"], is_api_context=True)
        self.assertIn("API1:2023-Broken Object Level Authorization", ow_285_api["owasp_api_2023_categories"])
        self.assertIn("API5:2023-Broken Function Level Authorization", ow_285_api["owasp_api_2023_categories"])

        # CWE-209 maps to A10:2025-Mishandling of Exceptional Conditions (not forced A05:2021!)
        ow_209 = resolve_owasp_for_cwes(["CWE-209"], is_api_context=False)
        self.assertEqual(ow_209["owasp_2025_categories"], ["A10:2025-Mishandling of Exceptional Conditions"])
        self.assertEqual(ow_209["owasp_2021_categories"], ["A04:2021-Insecure Design"])

        # CWE-530 has NO official OWASP mapping in official OWASP 2025/2021 -> ZERO ChildOf guessing!
        ow_530 = resolve_owasp_for_cwes(["CWE-530"], is_api_context=False)
        self.assertEqual(ow_530["owasp_2025_categories"], [])
        self.assertEqual(ow_530["owasp_2021_categories"], [])
        self.assertIsNone(ow_530["owasp_primary"])
        self.assertEqual(ow_530["owasp_status"], "UNMAPPED")

        # Reconciled Official Final OWASP 2025 & 2021 checks (vs RC1 / MITRE View diffs)
        ow_1357 = resolve_owasp_for_cwes(["CWE-1357"], is_api_context=False)
        self.assertEqual(ow_1357["owasp_2025_categories"], ["A03:2025-Software Supply Chain Failures"])
        ow_477 = resolve_owasp_for_cwes(["CWE-477"], is_api_context=False)
        self.assertEqual(ow_477["owasp_2025_categories"], [])  # RC1-only, absent from final OWASP 2025
        ow_259 = resolve_owasp_for_cwes(["CWE-259"], is_api_context=False)
        self.assertIn("A02:2021-Cryptographic Failures", ow_259["owasp_2021_categories"])
        ow_100 = resolve_owasp_for_cwes(["CWE-100"], is_api_context=False)
        self.assertIn("A03:2021-Injection", ow_100["owasp_2021_categories"])

        # URL path or generic tags ALONE must NEVER force OWASP API Security Top 10:2023
        self.assertFalse(detect_api_context(url="https://example.org/api/v1/users", tags=["api", "rest"]))
        self.assertTrue(detect_api_context(url="https://example.org/orders", is_api_asset=True))
        self.assertTrue(detect_api_context(url="https://example.org/graphql", source="kiterunner"))

        # Wapiti 3.3.2 strict official definition CWE verification (no unreferenced cookie/header CWEs)
        self.assertIsNone(match_wapiti_official_cwe("Clickjacking Protection", "http_headers"))
        self.assertIsNone(match_wapiti_official_cwe("HttpOnly Flag cookie", "http_only"))
        self.assertIsNone(match_wapiti_official_cwe("Secure Flag cookie", "secure_cookie"))
        self.assertIsNone(match_wapiti_official_cwe("Weak credentials", "credentials"))
        st_match = match_wapiti_official_cwe("Stack Trace Disclosure", "stacktrace_disclosure")
        self.assertEqual(st_match["cwe_ids"], ["CWE-209", "CWE-550"])
        pt_match = match_wapiti_official_cwe("Path Traversal", "file")
        self.assertEqual(pt_match["cwe_ids"], ["CWE-22"])
        self.assertTrue(len(pt_match["cwe_review_notes"]) >= 1)
        ht_match = match_wapiti_official_cwe("Htaccess Bypass", "htaccess")
        self.assertEqual(ht_match["cwe_ids"], ["CWE-538"])

    def test_03_cisa_kev_atomic_mirror_integrity_and_withdrawn_entries(self):
        # 1. Truncated CISA KEV download MUST fail closed
        class _BadResp:
            status_code = 200
            def raise_for_status(self): pass
            def json(self):
                return {"catalogVersion": "2026.12.01", "count": 500, "vulnerabilities": [{"cveID": "CVE-2024-3400"}]}

        with patch("core.threat_intel_client.requests.get", return_value=_BadResp()):
            with self.assertRaises(ValueError):
                fetch_cisa_kev_feed()

        # 2. Initial valid KEV sync adds CVE-2024-3400 & CVE-2024-9001
        self.db.add(VulnerabilityCatalog(cve_id="CVE-2024-3400", title="PAN-OS"))
        self.db.add(VulnerabilityCatalog(cve_id="CVE-2024-9001", title="Temporary KEV"))
        self.db.add(VulnerabilityCatalog(cve_id="CVE-2024-0002", title="Non-KEV CVE"))
        self.db.commit()

        payload_v1 = {
            "catalog_version": "2026.12.01",
            "date_released": "2026-12-01",
            "declared_count": 2,
            "count": 2,
            "entries": [
                {"cve_id": "CVE-2024-3400", "vendor_project": "Palo Alto", "product": "PAN-OS", "date_added": "2024-04-12", "due_date": "2024-04-19", "known_ransomware_campaign_use": "Known", "cwe_ids": ["CWE-77"]},
                {"cve_id": "CVE-2024-9001", "vendor_project": "Vendor", "product": "App", "date_added": "2024-05-01", "due_date": "2024-05-22", "known_ransomware_campaign_use": "Unknown", "cwe_ids": []},
            ],
        }
        res1 = sync_cisa_kev_to_db(self.db, kev_payload=payload_v1)
        self.assertEqual(res1["synced_entries"], 2)
        self.assertEqual(res1["withdrawn_entries"], 0)
        self.assertTrue(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").one().is_cisa_kev)
        self.assertTrue(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-9001").one().is_cisa_kev)
        self.assertFalse(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-0002").one().is_cisa_kev)

        # 3. Second sync withdraws CVE-2024-9001 -> atomically marked inactive & catalog updated to False!
        payload_v2 = {
            "catalog_version": "2026.12.02",
            "date_released": "2026-12-02",
            "declared_count": 1,
            "count": 1,
            "entries": [payload_v1["entries"][0]],
        }
        res2 = sync_cisa_kev_to_db(self.db, kev_payload=payload_v2)
        self.assertEqual(res2["withdrawn_entries"], 1)
        kev_withdrawn = self.db.query(CISAKEVEntry).filter_by(cve_id="CVE-2024-9001").one()
        self.assertFalse(kev_withdrawn.is_active)
        self.assertIsNotNone(kev_withdrawn.removed_at)
        cat_withdrawn = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-9001").one()
        self.assertFalse(cat_withdrawn.is_cisa_kev)
        self.assertIsNone(cat_withdrawn.cisa_kev_date_added)

    # =========================================================================
    # 2. Missing Data Discipline Tests (ZERO Fabrication)
    # =========================================================================
    def test_04_missing_data_never_fabricates_cvss_epss_kev_cwe_or_priority(self):
        # Non-CVE informational/header finding (robots.txt + prose mentioning CVE-2021-44228)
        raw_finding = {
            "id": "robots-txt-endpoint",
            "title": "robots.txt endpoint prober",
            "severity": "INFO",
            "source": "nuclei",
            "url": "https://example.org/robots.txt",
            "description": "Exposes robots.txt (informational only, unlike CVE-2021-44228).",
        }
        norm = normalize_vulnerability(raw_finding, db=self.db)
        self.assertIsNone(norm["cve_id"])
        self.assertEqual(norm["cve_ids"], [])
        self.assertIsNone(norm["cwe_id"])
        self.assertEqual(norm["cwe_status"], "UNAVAILABLE")
        self.assertIsNone(norm["cvss_score"])
        self.assertEqual(norm["cvss_status"], "UNAVAILABLE")
        self.assertEqual(norm["scanner_severity"], "INFORMATIONAL")
        self.assertEqual(norm["effective_severity"], "INFORMATIONAL")
        self.assertIsNone(norm["owasp_category"])
        self.assertIsNone(norm["owasp_api_category"])
        self.assertEqual(norm["owasp_status"], "NOT_APPLICABLE")
        self.assertIsNone(norm["is_cisa_kev"])
        self.assertEqual(norm["kev_status"], "NOT_APPLICABLE")
        self.assertIsNone(norm["epss_score"])
        self.assertEqual(norm["epss_status"], "NOT_APPLICABLE")
        self.assertNotIn("risk_priority", norm)

        # CVE before KEV mirror sync -> is_cisa_kev MUST be None (PENDING), NEVER False!
        raw_cve = {
            "id": "CVE-2025-11111",
            "title": "CVE-2025-11111 Unanalyzed Flaw",
            "severity": "HIGH",
            "source": "nuclei",
            "url": "https://example.org/",
            "classification": {
                "cve-id": ["CVE-2025-11111"],
                "cwe-id": ["NVD-CWE-noinfo"],
                "cvss-score": 9.8,
                "epss-score": 0.42,
            },
        }
        norm_cve = normalize_vulnerability(raw_cve, db=self.db)
        # Scanner hints preserved separately; official CVSS/EPSS remain NULL until verified!
        self.assertIsNone(norm_cve["cvss_score"])
        self.assertEqual(norm_cve["cvss_status"], "PENDING")
        self.assertEqual(norm_cve["scanner_cvss_score"], 9.8)
        self.assertIsNone(norm_cve["epss_score"])
        self.assertEqual(norm_cve["epss_status"], "PENDING")
        self.assertEqual(norm_cve["scanner_epss_score"], 0.42)
        self.assertIsNone(norm_cve["is_cisa_kev"])
        self.assertEqual(norm_cve["kev_status"], "PENDING")
        # NVD-CWE-noinfo excluded from cwe_ids and tracked transparently
        self.assertIsNone(norm_cve["cwe_id"])
        self.assertEqual(norm_cve["cwe_ids"], [])
        self.assertIn("NVD-CWE-noinfo", norm_cve["nvd_cwe_placeholders"])
        # Scanner severity preserved when official CVSS is pending
        self.assertEqual(norm_cve["scanner_severity"], "HIGH")
        self.assertEqual(norm_cve["effective_severity"], "HIGH")

    # =========================================================================
    # 3. Data Conflict, Multi-Source CVSS, Multi-CVE, Rejected/Disputed, EPSS Guard
    # =========================================================================
    def test_05_cvss_conflict_detection_and_multi_source_retention(self):
        # Contradictory upstream record: score 9.8 labeled "LOW" -> preserved verbatim, flagged CONFLICT!
        bad_assessment = validate_published_cvss_assessment({
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_version": "3.1",
            "cvss_severity": "LOW",
            "cvss_source": "broken-cna@example.org",
            "cvss_source_type": "Secondary",
        })
        self.assertEqual(bad_assessment["validation_status"], "CONFLICT")
        self.assertEqual(bad_assessment["cvss_score"], 9.8)
        self.assertEqual(bad_assessment["cvss_severity"], "LOW")  # Never mutated!
        self.assertEqual(bad_assessment["expected_official_severity"], "CRITICAL")

        # Multi-source valid assessments: NVD Primary v3.1 (7.5 HIGH) vs CNA v3.1 (9.8 CRITICAL) vs CNA v4.0 (9.3 CRITICAL)
        multi = select_preferred_cvss_assessment([
            {
                "cvss_score": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cvss_version": "3.1",
                "cvss_severity": "CRITICAL",
                "cvss_source": "vendor-cna",
                "cvss_source_type": "CNA",
            },
            {
                "cvss_score": 9.3,
                "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                "cvss_version": "4.0",
                "cvss_severity": "CRITICAL",
                "cvss_source": "vendor-cna",
                "cvss_source_type": "CNA",
            },
            {
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "cvss_version": "3.1",
                "cvss_severity": "HIGH",
                "cvss_source": "nvd@nist.gov",
                "cvss_source_type": "Primary",
            },
        ])
        # Non-base metrics (Temporal/Threat/Environmental) must NEVER be accepted as Base Score
        temporal_bad = validate_published_cvss_assessment({
            "cvss_score": 8.4,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_version": "3.1",
            "cvss_severity": "HIGH",
            "score_metric_type": "temporal",
            "cvss_source": "vendor-cna",
            "cvss_source_type": "CNA",
        })
        self.assertEqual(temporal_bad["validation_status"], "INVALID")

        # Display policy selects NIST NVD Primary without averaging or arbitrarily picking max 9.8
        self.assertEqual(multi["selected"]["cvss_source"], "nvd@nist.gov")
        self.assertEqual(multi["selected"]["cvss_score"], 7.5)
        self.assertEqual(len(multi["assessments"]), 3)  # ALL 3 retained verbatim
        # NVD vs CNA divergence is legitimate independent variance — NOT an internal conflict!
        self.assertFalse(multi["has_internal_conflict"])
        self.assertFalse(multi["has_conflict"])
        self.assertTrue(multi["has_source_divergence"])
        self.assertEqual(multi["cvss_status"], "VERIFIED")
        self.assertIn("Project Display Policy", multi["selection_policy"])

        # Genuine internal contradiction IS flagged as has_internal_conflict=True
        internal_bad = select_preferred_cvss_assessment([bad_assessment])
        self.assertTrue(internal_bad["has_internal_conflict"])
        self.assertEqual(internal_bad["cvss_status"], "CONFLICT")

    def test_06_multi_cve_finding_independent_catalog_records_and_epss_date_guard(self):
        create_target_and_session(self.db, "multi.example.org", "scan_multi_cve")
        # Register verified API asset (Assets.is_api=True) so API context is structurally confirmed
        from core.db_service import save_discovered_assets
        save_discovered_assets(self.db, "scan_multi_cve", [], [{"url": "https://multi.example.org/api/v1/login", "status_code": 200}])

        # First verify heuristic URL alone (non-registered endpoint) does NOT force is_api_context
        heuristic_only = normalize_vulnerability({
            "id": "heuristic-only-check",
            "title": "Unverified URL Path Check",
            "severity": "MEDIUM",
            "source": "nuclei",
            "url": "https://other.example.org/api/v1/login",
            "tags": ["api", "rest"],
            "cwe_id": "CWE-918",
        }, db=self.db)
        self.assertFalse(heuristic_only["is_api_context"])
        self.assertTrue(heuristic_only["api_heuristic_hint_only"])
        self.assertIsNone(heuristic_only["owasp_api_category"])

        ingest_vulnerabilities(self.db, "scan_multi_cve", [{
            "id": "multi-cve-template",
            "title": "Multi-CVE Component Exposure",
            "severity": "MEDIUM",
            "source": "nuclei",
            "url": "https://multi.example.org/api/v1/login",
            "cve_ids": ["CVE-2024-3400", "CVE-2021-44228"],
            "scanner_cvss_score": 5.3,
        }])

        finding = self.db.query(VulnerabilityFindings).filter_by(scan_id="scan_multi_cve").one()
        self.assertTrue(finding.is_api_context)
        links = self.db.query(FindingCVELink).filter_by(finding_id=finding.id).order_by(FindingCVELink.is_primary.desc()).all()
        self.assertEqual([l.cve_id for l in links], ["CVE-2024-3400", "CVE-2021-44228"])
        # Two completely independent VulnerabilityCatalog records exist
        self.assertIsNotNone(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").first())
        self.assertIsNotNone(self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2021-44228").first())

        # Monotonic EPSS date guard: newer date cannot be overwritten by older date
        sync_epss_for_catalog(self.db, cve_ids=["CVE-2024-3400"], epss_payload={
            "CVE-2024-3400": {"epss_score": 0.94321, "epss_percentile": 0.9999, "epss_date": "2026-12-03", "source_version": "1.0"}
        })
        sync_epss_for_catalog(self.db, cve_ids=["CVE-2024-3400"], epss_payload={
            "CVE-2024-3400": {"epss_score": 0.11111, "epss_percentile": 0.5000, "epss_date": "2026-11-01", "source_version": "1.0"}
        })
        cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").one()
        self.assertEqual(cat.epss_score, 0.94321)
        self.assertEqual(cat.epss_date, "2026-12-03")

        # Missing CVE in FIRST EPSS -> UNAVAILABLE (never 0.0!)
        sync_epss_for_catalog(self.db, cve_ids=["CVE-2021-44228"], epss_payload={})
        cat2 = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2021-44228").one()
        self.assertIsNone(cat2.epss_score)
        self.assertEqual(cat2.epss_status, "UNAVAILABLE")

    def test_07_rejected_disputed_and_outage_preservation(self):
        create_target_and_session(self.db, "state.example.org", "scan_state")
        ingest_vulnerabilities(self.db, "scan_state", [{
            "id": "CVE-2024-7777",
            "title": "CVE-2024-7777 Test Flaw",
            "severity": "MEDIUM",
            "source": "nuclei",
            "url": "https://state.example.org/",
            "cve_id": "CVE-2024-7777",
        }])

        nvd_valid = parse_nvd_cve_item({
            "id": "CVE-2024-7777",
            "vulnStatus": "Analyzed",
            "published": "2024-06-01T00:00:00.000",
            "lastModified": "2024-06-02T00:00:00.000",
            "cveTags": [{"tags": ["disputed"]}],
            "descriptions": [{"lang": "en", "value": "Disputed sample vulnerability."}],
            "metrics": {
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                    },
                }],
            },
            "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-89"}]}],
        })
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_valid), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=None), \
             patch("core.enrichment_service.fetch_epss_batch", return_value={}):
            enrich_cve_batch(self.db, ["CVE-2024-7777"], force_refresh=True)

        cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-7777").one()
        finding = self.db.query(VulnerabilityFindings).filter_by(scan_id="scan_state").one()
        self.assertTrue(cat.is_disputed)
        self.assertEqual(cat.cvss_score, 9.8)
        self.assertEqual(cat.enrichment_status, "VERIFIED")
        self.assertEqual(finding.scanner_severity, "MEDIUM")     # Original preserved!
        self.assertEqual(finding.effective_severity, "CRITICAL") # Official CVSS applied!

        # Simulate external outage -> MUST preserve verified 9.8 and mark STALE (never wipe to NULL!)
        with patch("core.enrichment_service.fetch_nvd_cve", side_effect=RuntimeError("NVD 503")), \
             patch("core.enrichment_service.fetch_mitre_cve", side_effect=RuntimeError("MITRE 503")), \
             patch("core.enrichment_service.fetch_epss_batch", side_effect=RuntimeError("EPSS 503")):
            enrich_cve_batch(self.db, ["CVE-2024-7777"], force_refresh=True)

        self.db.refresh(cat)
        self.assertEqual(cat.cvss_score, 9.8)
        self.assertEqual(cat.enrichment_status, "STALE")

        # Simulate official REJECTED CVE -> clears withdrawn CVSS & reverts finding to scanner_severity!
        nvd_rejected = parse_nvd_cve_item({"id": "CVE-2024-7777", "vulnStatus": "Rejected", "descriptions": []})
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_rejected), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=None), \
             patch("core.enrichment_service.fetch_epss_batch", return_value={}):
            enrich_cve_batch(self.db, ["CVE-2024-7777"], force_refresh=True)

        self.db.refresh(cat)
        self.db.refresh(finding)
        self.assertEqual(cat.enrichment_status, "REJECTED")
        self.assertIsNone(cat.cvss_score)
        self.assertEqual(cat.cvss_status, "NOT_APPLICABLE")
        self.assertEqual(finding.scanner_severity, "MEDIUM")
        self.assertEqual(finding.effective_severity, "MEDIUM")

    # =========================================================================
    # 4. Infrastructure, Celery Beat & Legacy Quarantine Audit
    # =========================================================================
    def test_08_celery_independent_schedules_and_legacy_quarantine(self):
        sched = celery_app.conf.beat_schedule
        self.assertIn("sync-cisa-kev-daily", sched)
        self.assertIn("sync-first-epss-daily", sched)
        self.assertIn("refresh-nvd-cve-periodic", sched)
        self.assertIn("check-mitre-cwe-release", sched)
        self.assertEqual(sched["sync-first-epss-daily"]["task"], "yemenscan.tasks.sync_first_epss")

        # Legacy polluted non-CVE row quarantined non-destructively with audit snapshot
        polluted = VulnerabilityCatalog(
            cve_id=None,
            title="Cloudflare WAF / Reverse Proxy Shield Active",
            cwe_id="CWE-16",
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            owasp_category="A05:2021-Security Misconfiguration",
            owasp_api_category="API8:2023-Security Misconfiguration",
            is_cisa_kev=False,
            risk_priority="P2 - HIGH (Elevated Threat)",
            enrichment_status="local_only",
        )
        self.db.add(polluted)
        self.db.commit()

        stats = audit_and_quarantine_legacy_catalog(self.db)
        self.assertGreaterEqual(stats["non_cve_rows_quarantined"], 1)
        self.db.refresh(polluted)
        self.assertIsNone(polluted.cvss_score)
        self.assertEqual(polluted.cvss_status, "UNAVAILABLE")
        self.assertIsNone(polluted.cwe_id)
        self.assertIsNone(polluted.risk_priority)
        self.assertIsNone(polluted.is_cisa_kev)
        self.assertIsNotNone(polluted.legacy_audit_snapshot)
        self.assertEqual(polluted.legacy_audit_snapshot["previous_cvss_score"], 7.5)
        self.assertEqual(polluted.legacy_audit_snapshot["previous_cwe_id"], "CWE-16")

    # =========================================================================
    # 5. Security, Privacy (Zero Target Leakage), RBAC & Gemini AI Guardrails
    # =========================================================================
    def test_09_zero_target_leakage_to_external_apis(self):
        secret_domain = "confidential-internal-bank.ye"
        secret_url = f"https://{secret_domain}/secret-admin-portal?token=TOPSECRET123"
        create_target_and_session(self.db, secret_domain, "scan_privacy")
        ingest_vulnerabilities(self.db, "scan_privacy", [{
            "id": "CVE-2024-3400",
            "title": "PAN-OS Command Injection on internal gateway",
            "severity": "HIGH",
            "source": "nuclei",
            "url": secret_url,
            "cve_id": "CVE-2024-3400",
        }])

        outbound_calls = []

        def spy_get(url, params=None, headers=None, timeout=None):
            outbound_calls.append({"url": url, "params": params, "headers": headers})
            class _Resp404:
                status_code = 404
                def raise_for_status(self): pass
                def json(self): return {}
            return _Resp404()

        with patch("core.threat_intel_client.requests.get", side_effect=spy_get):
            enrich_cve_batch(self.db, ["CVE-2024-3400"], force_refresh=True)

        self.assertGreater(len(outbound_calls), 0)
        serialized_calls = json.dumps(outbound_calls)
        self.assertNotIn(secret_domain, serialized_calls)
        self.assertNotIn("TOPSECRET123", serialized_calls)
        self.assertNotIn("secret-admin-portal", serialized_calls)

    def test_10_rbac_strict_scan_ownership_and_ai_guardrails(self):
        # Create Admin, Analyst A (owner), Analyst B (other user)
        admin_u = User(username="admin_ref", email="admin_ref@yemscan.ye", hashed_password=get_password_hash("AdminP@ss2026!"), role=UserRole.admin.value, is_active=True)
        analyst_a = User(username="analyst_a", email="a@yemscan.ye", hashed_password=get_password_hash("AnalystP@ss2026!"), role=UserRole.analyst.value, is_active=True)
        analyst_b = User(username="analyst_b", email="b@yemscan.ye", hashed_password=get_password_hash("AnalystP@ss2026!"), role=UserRole.analyst.value, is_active=True)
        self.db.add_all([admin_u, analyst_a, analyst_b])
        self.db.commit()

        t_admin = create_access_token({"sub": admin_u.username, "role": admin_u.role})
        t_a = create_access_token({"sub": analyst_a.username, "role": analyst_a.role})
        t_b = create_access_token({"sub": analyst_b.username, "role": analyst_b.role})

        create_target_and_session(self.db, "private-a.example.org", "scan_owned_a", owner_id=analyst_a.id)
        ingest_vulnerabilities(self.db, "scan_owned_a", [{
            "id": "CVE-2024-3400",
            "title": "Private Finding A",
            "severity": "HIGH",
            "source": "nuclei",
            "url": "https://private-a.example.org/",
            "cve_id": "CVE-2024-3400",
        }])

        client = TestClient(app)

        # Global reference sync endpoints require ADMIN role
        self.assertEqual(client.post("/api/enrichment/sync-kev").status_code, 401)
        self.assertEqual(client.post("/api/enrichment/sync-kev", headers={"Authorization": f"Bearer {t_a}"}).status_code, 403)
        self.assertEqual(client.post("/api/enrichment/sync-epss", headers={"Authorization": f"Bearer {t_a}"}).status_code, 403)

        # Strict per-user ownership isolation on owned scan (blocks Anonymous, Analyst B, AND Admin!)
        self.assertEqual(client.get("/api/scans/scan_owned_a/vulnerabilities").status_code, 401)
        self.assertEqual(client.get("/api/scans/scan_owned_a/vulnerabilities", headers={"Authorization": f"Bearer {t_b}"}).status_code, 403)
        self.assertEqual(client.get("/api/scans/scan_owned_a/vulnerabilities", headers={"Authorization": f"Bearer {t_admin}"}).status_code, 403)
        self.assertEqual(client.post("/api/scans/scan_owned_a/enrich", headers={"Authorization": f"Bearer {t_admin}"}).status_code, 403)

        # Owner Analyst A succeeds
        ok_resp = client.get("/api/scans/scan_owned_a/vulnerabilities", headers={"Authorization": f"Bearer {t_a}"})
        self.assertEqual(ok_resp.status_code, 200)
        self.assertEqual(ok_resp.json()["total_vulnerabilities_found"], 1)

        # Gemini prompts strictly forbid fabricating CVE/CWE/CVSS/EPSS/KEV/OWASP/risk scores
        self.assertIn("يُمنع منعاً باتاً اختلاق أو تقدير", SYSTEM_PROMPT_EXECUTIVE)
        self.assertIn("UNAVAILABLE", SYSTEM_PROMPT_EXECUTIVE)
        self.assertIn("OWASP Top 10:2025", SYSTEM_PROMPT_TECHNICAL)
        self.assertIn("يُمنع منعاً باتاً اختلاق أو تقدير", SYSTEM_PROMPT_TECHNICAL)

        # AI report stores immutable reference_snapshot and NEVER mutates VulnerabilityCatalog
        with patch("main.get_gemini_api_key", return_value=None):
            rep_resp = client.get(
                "/api/scans/scan_owned_a/ai-report?report_type=technical&refresh=true",
                headers={"Authorization": f"Bearer {t_a}"},
            )
        self.assertEqual(rep_resp.status_code, 200)
        ai_rec = self.db.query(AIReports).filter_by(scan_id="scan_owned_a").one()
        self.assertIsNotNone(ai_rec.report_metadata)
        self.assertIn("reference_snapshot", ai_rec.report_metadata)
        self.assertEqual(ai_rec.report_metadata["reference_snapshot"]["findings_count"], 1)
        cat_unchanged = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-3400").one()
        self.assertIsNone(cat_unchanged.cvss_score)  # AI never fabricated or mutated CVSS!

    # =========================================================================
    # 6. End-to-End Real Raw Scanner Formats (Nuclei JSONL + Wapiti 3.3.2 JSON)
    # =========================================================================
    def test_11_e2e_nuclei_and_wapiti_raw_to_api_filtering_and_export(self):
        # 1. Raw Wapiti 3.3.2 JSON (preserving module & wstg, untouched on disk)
        wapiti_raw_path = os.path.join(self.tmp_dir, "wapiti_raw.json")
        wapiti_raw = {
            "vulnerabilities": {
                "Clickjacking Protection": [{
                    "method": "GET", "path": "/", "info": "X-Frame-Options is not set",
                    "level": 1, "parameter": "", "http_request": "GET / HTTP/1.1",
                    "curl_command": "curl http://e2e.example.org/",
                    "wstg": ["OSHP-X-Frame-Options"], "module": "http_headers",
                }],
                "MIME Type Confusion": [{
                    "method": "GET", "path": "/", "info": "X-Content-Type-Options is not set",
                    "level": 1, "parameter": "", "http_request": "GET / HTTP/1.1",
                    "curl_command": "curl http://e2e.example.org/",
                    "wstg": ["OSHP-X-Content-Type-Options"], "module": "http_headers",
                }],
            },
            "anomalies": {},
        }
        raw_wapiti_bytes = json.dumps(wapiti_raw).encode("utf-8")
        with open(wapiti_raw_path, "wb") as fh:
            fh.write(raw_wapiti_bytes)

        # 2. Raw Nuclei JSONL with CVE-2024-3400
        nuclei_raw_path = os.path.join(self.tmp_dir, "nuclei_raw.jsonl")
        nuclei_line = json.dumps({
            "template-id": "CVE-2024-3400",
            "matched-at": "https://e2e.example.org/global-protect/login.esp",
            "info": {
                "name": "Palo Alto Networks PAN-OS GlobalProtect Command Injection",
                "severity": "high",
                "tags": ["cve", "cve2024", "panos", "kev"],
                "classification": {
                    "cve-id": ["CVE-2024-3400"],
                    "cwe-id": ["CWE-77"],
                    "cvss-score": 9.8,
                    "epss-score": 0.50,
                },
            },
        }) + "\n"
        with open(nuclei_raw_path, "w", encoding="utf-8") as fh:
            fh.write(nuclei_line)

        wap_findings, _ = parse_wapiti_json_output(wapiti_raw_path, "http://e2e.example.org")
        nuc_findings, _ = parse_nuclei_json_output(nuclei_raw_path)

        # Confirm Wapiti module & wstg preserved
        self.assertEqual(wap_findings[0]["wapiti_module"], "http_headers")
        self.assertEqual(wap_findings[0]["wapiti_wstg"], ["OSHP-X-Frame-Options"])
        # Confirm Nuclei template CVSS/EPSS separated as scanner_* hints
        self.assertEqual(nuc_findings[0]["scanner_cvss_score"], 9.8)
        self.assertNotIn("cvss_score", nuc_findings[0])

        with patch("core.stage3_vulnerabilities.update_status"), \
             patch("core.stage3_vulnerabilities.filter_redirect_header_false_positives", side_effect=lambda x: (x, [], 0)):
            unified = unify_and_save_vulnerabilities(self.tmp_dir, "scan_e2e_ref", nuc_findings, wap_findings)

        e2e_owner = User(username="e2e_owner", email="e2e_owner@yemscan.ye", hashed_password=get_password_hash("AnalystP@ss2026!"), role=UserRole.analyst.value, is_active=True)
        self.db.add(e2e_owner)
        self.db.commit()
        e2e_headers = {"Authorization": "Bearer " + create_access_token({"sub": e2e_owner.username, "role": e2e_owner.role})}
        create_target_and_session(self.db, "e2e.example.org", "scan_e2e_ref", owner_id=e2e_owner.id)
        ingest_vulnerabilities(self.db, "scan_e2e_ref", unified)

        # Sync official KEV + enrich CVE-2024-3400 with official NVD v3.1 (10.0) + EPSS (0.942)
        sync_cisa_kev_to_db(self.db, kev_payload={
            "catalog_version": "2026.12.03", "date_released": "2026-12-03", "declared_count": 1, "count": 1,
            "entries": [{
                "cve_id": "CVE-2024-3400", "vendor_project": "Palo Alto Networks", "product": "PAN-OS",
                "date_added": "2024-04-12", "due_date": "2024-04-19",
                "known_ransomware_campaign_use": "Known", "cwe_ids": ["CWE-77"],
            }],
        })
        nvd_3400 = parse_nvd_cve_item({
            "id": "CVE-2024-3400", "vulnStatus": "Analyzed",
            "published": "2024-04-12T17:15:00.000", "lastModified": "2025-10-28T13:00:00.000",
            "descriptions": [{"lang": "en", "value": "Command injection in PAN-OS GlobalProtect."}],
            "metrics": {"cvssMetricV31": [{
                "source": "psirt@paloaltonetworks.com", "type": "Primary",
                "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "baseScore": 10.0, "baseSeverity": "CRITICAL"},
            }]},
            "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-77"}]}],
        })
        with patch("core.enrichment_service.fetch_nvd_cve", return_value=nvd_3400), \
             patch("core.enrichment_service.fetch_mitre_cve", return_value=None), \
             patch("core.enrichment_service.fetch_epss_batch", return_value={
                 "CVE-2024-3400": {"epss_score": 0.9421, "epss_percentile": 0.9998, "epss_date": "2026-12-03", "source_version": "1.0"}
             }):
            enrich_cve_batch(self.db, ["CVE-2024-3400"], force_refresh=True)

        client = TestClient(app)
        # Filter by is_cisa_kev=true & sort_by=cvss_score
        res_kev = client.get("/api/scans/scan_e2e_ref/vulnerabilities?is_cisa_kev=true&sort_by=cvss_score", headers=e2e_headers)
        self.assertEqual(res_kev.status_code, 200)
        kev_items = res_kev.json()["vulnerabilities"]
        self.assertEqual(len(kev_items), 1)
        item = kev_items[0]
        self.assertEqual(item["cve_id"], "CVE-2024-3400")
        self.assertEqual(item["cvss_score"], 10.0)
        self.assertEqual(item["cvss_source"], "psirt@paloaltonetworks.com")
        self.assertEqual(item["scanner_severity"], "HIGH")
        self.assertEqual(item["cvss_severity"], "CRITICAL")
        self.assertEqual(item["effective_severity"], "CRITICAL")
        self.assertEqual(item["epss_score"], 0.9421)
        self.assertTrue(item["is_cisa_kev"])
        self.assertEqual(item["owasp_category"], "A05:2025-Injection")
        self.assertIn("A03:2021-Injection", item["owasp_2021_categories"])
        self.assertIsNone(item["owasp_api_category"])  # Not an API endpoint!
        self.assertNotIn("risk_priority", item)

        # Verify all 3 findings via export/json match DB (Wapiti LOW preserved, CVSS=None;
        # Clickjacking Protection has NO CWE in Wapiti 3.3.2 definitions so cwe_id stays None!)
        exp = client.get("/api/scans/scan_e2e_ref/export/json", headers=e2e_headers)
        self.assertEqual(exp.status_code, 200)
        exp_findings = {f["title"]: f for f in exp.json()["vulnerabilities"]["findings"]}
        self.assertIsNone(exp_findings["Clickjacking Protection"]["cvss_score"])
        self.assertEqual(exp_findings["Clickjacking Protection"]["effective_severity"], "LOW")
        self.assertIsNone(exp_findings["Clickjacking Protection"]["cwe_id"])
        self.assertIsNone(exp_findings["MIME Type Confusion"]["cwe_id"])
        self.assertIsNone(exp_findings["MIME Type Confusion"]["cvss_score"])

        # Raw scanner file on disk remains byte-for-byte unmodified!
        with open(wapiti_raw_path, "rb") as fh:
            self.assertEqual(fh.read(), raw_wapiti_bytes)

    def test_12_postgresql_concurrency_and_non_clobber_upsert(self):
        """
        Verifies on real PostgreSQL that:
          1. Concurrent threads inserting the same CVE via ON CONFLICT DO NOTHING
             succeed with zero IntegrityError race conditions and yield 1 catalog row.
          2. Subsequent scanner re-ingestion NEVER overwrites verified official
             CVSS/EPSS/KEV fields in `vulnerability_catalog`.
        """
        from concurrent.futures import ThreadPoolExecutor
        from core.db_service import get_or_create_catalog_entry

        self.assertEqual(self.test_engine.dialect.name, "postgresql")

        def worker(idx: int) -> int:
            s = self.TestSessionLocal()
            try:
                cat = get_or_create_catalog_entry(
                    s,
                    {
                        "id": "CVE-2024-55555",
                        "title": f"Concurrent CVE Worker {idx}",
                        "severity": "HIGH",
                        "source": "nuclei",
                        "url": f"https://concurrent-{idx}.example.org/",
                        "cve_id": "CVE-2024-55555",
                    },
                )
                s.commit()
                return cat.id
            finally:
                s.close()

        with ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(worker, range(6)))

        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(
            self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-55555").count(),
            1,
        )

        # Mark catalog verified with official NVD score 9.8, then re-ingest with different scanner severity/hints
        cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-55555").one()
        cat.cvss_score = 9.8
        cat.cvss_version = "3.1"
        cat.cvss_severity = "CRITICAL"
        cat.cvss_source = "nvd@nist.gov"
        cat.cvss_status = "VERIFIED"
        cat.enrichment_status = "VERIFIED"
        self.db.commit()

        create_target_and_session(self.db, "reingest.example.org", "scan_reingest")
        ingest_vulnerabilities(self.db, "scan_reingest", [{
            "id": "CVE-2024-55555",
            "title": "Scanner Hint 5.0",
            "severity": "LOW",
            "source": "nuclei",
            "url": "https://reingest.example.org/",
            "cve_id": "CVE-2024-55555",
            "scanner_cvss_score": 5.0,
        }])

        self.db.refresh(cat)
        self.assertEqual(cat.cvss_score, 9.8)
        self.assertEqual(cat.cvss_source, "nvd@nist.gov")
        self.assertEqual(cat.enrichment_status, "VERIFIED")
        finding = self.db.query(VulnerabilityFindings).filter_by(scan_id="scan_reingest").one()
        self.assertEqual(finding.scanner_severity, "LOW")
        self.assertEqual(finding.effective_severity, "CRITICAL")

    def test_13_atomic_replace_winerror5_retry_and_concurrency(self):
        """
        Verifies bounded WinError 5 / PermissionError retry in `core.fs_utils`:
          1. Transient WinError 5 failures recover cleanly on subsequent attempt with zero leftover .tmp.
          2. Persistent WinError 5 raises PermissionError AND cleans up temporary staging files.
          3. Concurrent multi-thread `atomic_write_json` writes on the same path never raise WinError 5.
        """
        import os
        import tempfile
        from concurrent.futures import ThreadPoolExecutor
        from core.fs_utils import atomic_replace, atomic_write_json

        with tempfile.TemporaryDirectory() as tmpdir:
            target_file = os.path.join(tmpdir, "state.json")
            real_replace = os.replace
            calls = {"count": 0}

            def flaky_replace(src, dst):
                calls["count"] += 1
                if calls["count"] <= 3:
                    err = PermissionError(5, "Access is denied")
                    err.winerror = 5
                    raise err
                return real_replace(src, dst)

            with patch("core.fs_utils.os.replace", side_effect=flaky_replace), \
                 patch("core.fs_utils.time.sleep", return_value=None):
                atomic_write_json(target_file, {"status": "ok", "attempt": 4})

            self.assertEqual(calls["count"], 4)
            with open(target_file, "r", encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), {"status": "ok", "attempt": 4})
            leftovers = [f for f in os.listdir(tmpdir) if f.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            # Persistent WinError 5 raises and removes .tmp file
            always_err = PermissionError(5, "Access is denied")
            always_err.winerror = 5
            with patch("core.fs_utils.os.replace", side_effect=always_err), \
                 patch("core.fs_utils.time.sleep", return_value=None):
                with self.assertRaises(PermissionError):
                    atomic_write_json(target_file, {"status": "fail"})
            leftovers = [f for f in os.listdir(tmpdir) if f.endswith(".tmp")]
            self.assertEqual(leftovers, [])

            # Direct atomic_replace call cleans up explicit src on non-retryable error
            bad_src = os.path.join(tmpdir, "bad.tmp")
            with open(bad_src, "w", encoding="utf-8") as fh:
                fh.write("data")
            with patch("core.fs_utils.os.replace", side_effect=OSError(22, "Invalid arg")):
                with self.assertRaises(OSError):
                    atomic_replace(bad_src, target_file, max_attempts=3)
            self.assertFalse(os.path.exists(bad_src))

            # Concurrent writers stress test
            def write_worker(tid: int):
                for step in range(15):
                    atomic_write_json(target_file, {"tid": tid, "step": step}, indent=None)

            with ThreadPoolExecutor(max_workers=6) as pool:
                list(pool.map(write_worker, range(6)))

            with open(target_file, "r", encoding="utf-8") as fh:
                final_obj = json.load(fh)
            self.assertIn("tid", final_obj)
            self.assertIn("step", final_obj)
            leftovers = [f for f in os.listdir(tmpdir) if f.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    def test_14_authorized_local_lab_guard_and_ai_fidelity_audit(self):
        """
        Verifies:
          1. Local/private targets remain strictly blocked by default.
          2. Opt-in YEMENSCAN_AUTHORIZED_LOCAL_TARGETS permits ONLY the named lab host while
             unconditionally blocking cloud metadata (169.254.169.254) and non-allowlisted IPs.
          3. `audit_ai_report_reference_fidelity` catches fabricated CVE/CVSS/CWE and P1-P5 labels.
        """
        import os
        from core.target_validator import TargetValidationError, validate_standalone_target, validate_target_domain
        from main import audit_ai_report_reference_fidelity

        # Default (empty env) blocks all local/private/metadata targets
        with patch.dict(os.environ, {"YEMENSCAN_AUTHORIZED_LOCAL_TARGETS": ""}, clear=False):
            for bad in ("127.0.0.1", "localhost", "192.168.1.1", "lab.yemscan.local", "169.254.169.254"):
                with self.assertRaises(TargetValidationError):
                    validate_target_domain(bad, check_dns=False)
                with self.assertRaises(TargetValidationError):
                    validate_standalone_target("nuclei", f"http://{bad}/")

        # Even if metadata IP is injected in env, it remains blocked; only explicit lab host passes
        with patch.dict(
            os.environ,
            {"YEMENSCAN_AUTHORIZED_LOCAL_TARGETS": "lab.yemscan.local,169.254.169.254"},
            clear=False,
        ):
            clean_dom, ips = validate_target_domain("lab.yemscan.local", check_dns=True)
            self.assertEqual(clean_dom, "lab.yemscan.local")
            self.assertTrue(len(ips) >= 1)
            self.assertEqual(validate_standalone_target("wapiti", "http://lab.yemscan.local/"), "http://lab.yemscan.local/")
            with self.assertRaises(TargetValidationError):
                validate_standalone_target("nuclei", "http://169.254.169.254/latest/meta-data/")
            with self.assertRaises(TargetValidationError):
                validate_standalone_target("nuclei", "http://127.0.0.1/")

        from core.runner import _sanitize_nuclei_args
        with patch.dict(os.environ, {"YEMENSCAN_AUTHORIZED_LOCAL_TARGETS": ""}, clear=False):
            self.assertIn("-lna", _sanitize_nuclei_args(["-l", "t.txt", "-lna", "-delay", "2"]))
        with patch.dict(os.environ, {"YEMENSCAN_AUTHORIZED_LOCAL_TARGETS": "lab.yemscan.local"}, clear=False):
            cleaned = _sanitize_nuclei_args(["-l", "t.txt", "-lna", "-delay", "2"])
            self.assertNotIn("-lna", cleaned)
            self.assertNotIn("-delay", cleaned)

        # AI report fidelity check: matched vs mismatched reference claims
        stored_vulns = [
            {
                "id": "v1",
                "title": "Reflected XSS",
                "cve_id": None,
                "cve_ids": [],
                "cwe_id": "CWE-79",
                "cwe_ids": ["CWE-79"],
                "cvss_score": None,
            },
            {
                "id": "v2",
                "title": "Sample Known CVE",
                "cve_id": "CVE-2024-3400",
                "cve_ids": ["CVE-2024-3400"],
                "cwe_id": "CWE-77",
                "cwe_ids": ["CWE-77"],
                "cvss_score": 10.0,
            },
        ]
        good_md = "### Sample Known CVE\n- CVE-2024-3400 (CWE-77) — CVSS v3.1: 10.0\n### Reflected XSS (CWE-79)\n- CVSS: غير متوفر مرجعياً\n"
        good_audit = audit_ai_report_reference_fidelity(good_md, stored_vulns)
        self.assertEqual(good_audit["status"], "MATCHED")

        bad_md = "### Reflected XSS\n- CVE-2099-9999 (CWE-999) CVSS 8.8 الأولوية P1\n"
        bad_audit = audit_ai_report_reference_fidelity(bad_md, stored_vulns)
        self.assertEqual(bad_audit["status"], "MISMATCH_DETECTED")
        self.assertEqual(bad_audit["unrecognized_cves"], ["CVE-2099-9999"])
        self.assertEqual(bad_audit["unrecognized_cwes"], ["CWE-999"])
        self.assertEqual(bad_audit["unmatched_cvss_scores"], ["8.8"])
        self.assertEqual(bad_audit["disallowed_priority_labels"], ["P1"])

    def test_15_ai_report_endpoint_fidelity_guard_blocks_gemini_hallucination(self):
        """
        Verifies end-to-end `/api/scans/{scan_id}/ai-report` reference fidelity enforcement:
          1. Accurate Gemini 200 response referencing stored CVE/CVSS/CWE passes with MATCHED.
          2. Hallucinated Gemini 200 response inventing fake CVE/CVSS/P1 is flagged in
             `report_metadata['gemini_raw_fidelity_audit']` and replaced with the verified
             fallback report (`Verified Fallback Guard`), leaving DB findings unchanged.
        """
        from fastapi.testclient import TestClient

        owner = self.db.query(User).filter_by(username="sec_owner").first()
        if not owner:
            owner = User(
                username="ai_guard_owner",
                email="ai_guard_owner@example.org",
                hashed_password=get_password_hash("StrongTestPass!99"),
                role=UserRole.analyst.value,
                is_active=True,
            )
            self.db.add(owner)
            self.db.commit()
            self.db.refresh(owner)

        token = create_access_token({"sub": owner.username, "user_id": owner.id, "role": owner.role, "email": owner.email})
        headers = {"Authorization": f"Bearer {token}"}

        scan_id = "scan_ai_guard_fidelity"
        create_target_and_session(self.db, "ai-guard.example.org", scan_id, owner_id=owner.id)
        ingest_vulnerabilities(self.db, scan_id, [{
            "id": "CVE-2024-0204",
            "title": "GoAnywhere MFT Authentication Bypass",
            "severity": "CRITICAL",
            "source": "nuclei",
            "url": "https://ai-guard.example.org/wizard",
            "cve_id": "CVE-2024-0204",
            "cwe_id": "CWE-425",
        }])
        cat = self.db.query(VulnerabilityCatalog).filter_by(cve_id="CVE-2024-0204").one()
        cat.cvss_score = 9.8
        cat.cvss_version = "3.1"
        cat.cvss_severity = "CRITICAL"
        cat.cvss_source = "nvd@nist.gov"
        cat.cvss_status = "VERIFIED"
        cat.cwe_id = "CWE-425"
        cat.cwe_ids = ["CWE-425"]
        cat.enrichment_status = "VERIFIED"
        self.db.commit()

        class _FakeResp:
            def __init__(self, status_code: int, text_body: str):
                self.status_code = status_code
                self._body = text_body

            def json(self):
                return {"candidates": [{"content": {"parts": [{"text": self._body}]}}]}

        def _override_get_db():
            yield self.db

        app.dependency_overrides[get_db] = _override_get_db
        try:
            client = TestClient(app)

            accurate_md = (
                "## 🚨 2. السجل التفصيلي للثغرات\n"
                "### GoAnywhere MFT Authentication Bypass - الخطورة الفعّالة: CRITICAL\n"
                "- المعيار المرجعي الرسمي: CVE-2024-0204 | CWE-425 | CVSS v3.1: 9.8\n"
                "```bash\n# harden endpoint\n```\n"
            )
            with patch("main.get_gemini_api_key", return_value="test-key"), \
                 patch("requests.post", return_value=_FakeResp(200, accurate_md)):
                r_ok = client.get(
                    f"/api/scans/{scan_id}/ai-report",
                    params={"report_type": "technical", "refresh": "true"},
                    headers=headers,
                )
            self.assertEqual(r_ok.status_code, 200)
            ok_data = r_ok.json()
            self.assertEqual(ok_data["model_used"], "gemini-3.6-flash")
            self.assertEqual(ok_data["reference_fidelity_audit"]["status"], "MATCHED")

            hallucinated_md = (
                "## 🚨 2. السجل التفصيلي\n"
                "- CVE-2099-1234 | CWE-89 | CVSS 7.1 | الأولوية P1\n"
                "```bash\necho test\n```\n"
            )
            with patch("main.get_gemini_api_key", return_value="test-key"), \
                 patch("requests.post", return_value=_FakeResp(200, hallucinated_md)):
                r_bad = client.get(
                    f"/api/scans/{scan_id}/ai-report",
                    params={"report_type": "technical", "refresh": "true"},
                    headers=headers,
                )
            self.assertEqual(r_bad.status_code, 200)
            bad_data = r_bad.json()
            self.assertIn("Verified Fallback Guard", bad_data["model_used"])
            self.assertEqual(bad_data["reference_fidelity_audit"]["status"], "MATCHED")
            self.assertNotIn("CVE-2099-1234", bad_data["ai_report_markdown"])
            ai_row = self.db.query(AIReports).filter_by(scan_id=scan_id).one()
            raw_audit = (ai_row.report_metadata or {}).get("gemini_raw_fidelity_audit", {})
            self.assertEqual(raw_audit.get("status"), "MISMATCH_DETECTED")
            self.assertIn("CVE-2099-1234", raw_audit.get("unrecognized_cves", []))
            self.assertIn("P1", raw_audit.get("disallowed_priority_labels", []))

            # Stored catalog & finding remain untouched
            self.db.refresh(cat)
            self.assertEqual(cat.cvss_score, 9.8)
            self.assertEqual(cat.cve_id, "CVE-2024-0204")
        finally:
            app.dependency_overrides.pop(get_db, None)


if __name__ == "__main__":
    unittest.main()
