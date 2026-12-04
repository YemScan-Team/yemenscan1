"""
Reference-Based Vulnerability Normalization & Classification Engine for YemenScan.

POLICY: Official Reference Data First —
  - ZERO Local CVSS Base Score Calculation or Default CVSS Values.
  - ZERO Custom Risk/Priority Formulas (no P1-P5, no arbitrary risk weights).
  - ZERO Hardcoded Offline CISA KEV Fallbacks.
  - ZERO Prose Regex CWE Guessing or Forced CWE Parent-Child OWASP Traversal.
  - Strict Separation of Scanner-Reported Metadata vs Official Reference Data.

Authoritative Reference Standards:
  - CVE / NVD:  NIST NVD API v2.0 + MITRE CVE Services v5 (via PostgreSQL catalog)
  - CVSS:       Published FIRST v2.0/v3.0/v3.1/v4.0 assessments ONLY
  - CWE:        MITRE CWE v4.21 (structured scanner/official NVD/Wapiti module mapping ONLY)
  - OWASP Web:  OWASP Top 10:2025 (primary) + OWASP Top 10:2021 (historical)
  - OWASP API:  OWASP API Security Top 10:2023 (applied ONLY on API context)
  - EPSS:       FIRST.org EPSS (authentic verified PostgreSQL records ONLY)
  - KEV:        CISA KEV official PostgreSQL mirror (tri-state True / False / None)
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from core.cvss_validator import (
    normalize_scanner_severity,
    validate_cvss_vector,
)
from core.cwe_owasp_kb import (
    CWE_CATALOG,
    assess_api_context,
    detect_api_context,
    get_cwe_metadata,
    is_nvd_cwe_placeholder,
    match_wapiti_official_cwe,
    normalize_cwe_id,
    resolve_owasp_for_cwes,
)

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_CWE_TOKEN_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)


# ==============================================================================
# Fingerprint & Deduplication Engine
# ==============================================================================
def generate_finding_fingerprint(
    affected_url: str,
    title: str,
    cwe_id: Optional[str] = None,
    cve_id: Optional[str] = None,
) -> str:
    """
    Generates a deterministic SHA-256 fingerprint for vulnerability deduplication.
    Normalizes the URL (stripping query parameter values while preserving keys).
    """
    parsed = urlparse(affected_url or "")
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip("/")

    norm_query = ""
    if parsed.query:
        keys = sorted(set(k.split("=")[0].lower() for k in parsed.query.split("&") if k))
        norm_query = "?" + "&".join(keys)

    canonical_target = f"{scheme}://{netloc}{path}{norm_query}"
    signature = f"{canonical_target}|{cve_id or ''}|{cwe_id or ''}|{title.strip().lower()}"

    return hashlib.sha256(signature.encode("utf-8")).hexdigest()


# ==============================================================================
# Strict Structured Extraction Helpers (ZERO Prose Scraping / Guessing)
# ==============================================================================
def _split_multi_values(val: Any) -> List[str]:
    if isinstance(val, list):
        out: List[str] = []
        for item in val:
            out.extend(_split_multi_values(item))
        return out
    if isinstance(val, str):
        return [p.strip() for p in val.split(",") if p.strip()]
    return []


def _get_classification_dict(data: Dict[str, Any]) -> Dict[str, Any]:
    """Extracts classification dict whether nested inside `info` or at root level."""
    root_c = data.get("classification")
    if isinstance(root_c, dict):
        return root_c
    info = data.get("info")
    if isinstance(info, dict) and isinstance(info.get("classification"), dict):
        return info["classification"]
    return {}


def _extract_cves(data: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    """
    Extracts validated CVE-YYYY-NNNN identifiers STRICTLY from structured fields
    and deterministic rule/template IDs — NEVER scraping free-text descriptions
    or narrative titles where comparative mentions ('unlike CVE-...') could
    produce false attribution.
    """
    candidates: List[str] = []
    for k in ("cve_ids", "cve_id", "cve", "cve-id"):
        candidates.extend(_split_multi_values(data.get(k)))

    classif = _get_classification_dict(data)
    for k in ("cve-id", "cve_id"):
        candidates.extend(_split_multi_values(classif.get(k)))

    cves: List[str] = []
    for item in candidates:
        for m in _CVE_RE.findall(str(item)):
            norm = m.upper()
            if norm not in cves:
                cves.append(norm)

    if not cves:
        # Check deterministic template/rule identifier fields ONLY (never description prose)
        for k in ("id", "template_id", "source_rule"):
            val = str(data.get(k) or "").strip()
            for m in _CVE_RE.findall(val):
                norm = m.upper()
                if norm not in cves:
                    cves.append(norm)

    if not cves:
        # Allow title ONLY if it explicitly starts with a CVE identifier (e.g. "CVE-2024-3400 ...")
        title_str = str(data.get("title") or data.get("name") or "").strip()
        m_lead = re.match(r"^(CVE-\d{4}-\d{4,7})\b", title_str, re.IGNORECASE)
        if m_lead:
            cves.append(m_lead.group(1).upper())

    return (cves[0] if cves else None), cves


def classify_finding_category(
    title: Optional[str] = None,
    source_rule: Optional[str] = None,
    scanner_severity: Optional[str] = None,
    tags: Optional[List[str]] = None,
    cve_id: Optional[str] = None,
    cwe_id: Optional[str] = None,
) -> str:
    """
    Deterministically classifies an observation into one of three categories so
    WAF/technology/banner detections are never silently counted as active security
    vulnerabilities in dashboards, APIs, or executive reports:
      - 'vulnerability'        : confirmed CVE, actionable CWE, or security weakness finding
      - 'technology_detection' : WAF, reverse proxy, framework/server fingerprint, banner,
                                 robots.txt/security.txt/metafile discovery without CVE/CWE
      - 'informational'        : other INFORMATIONAL observations without CVE/CWE
    """
    if cve_id:
        return "vulnerability"

    t_low = str(title or "").strip().lower()
    r_low = str(source_rule or "").strip().lower()
    sev_up = str(scanner_severity or "").strip().upper()
    tag_set = {str(t or "").strip().lower() for t in (tags or []) if str(t or "").strip()}

    tech_title_markers = (
        "web application firewall",
        "waf protection detected",
        "cloudflare waf",
        "reverse proxy shield",
        "waf-detect",
        "waf detect",
        "tech-detect",
        "fingerprint web server",
        "fingerprint web application",
        "webserver metafiles",
        "robots.txt",
        "security.txt",
        "humans.txt",
        "sitemap.xml",
        "dns-saas-service-detection",
        "nameserver-fingerprint",
        "tls-version",
        "ssl-issuer",
        "ssl-dns-names",
        "http-missing-security-headers" if False else "caa-fingerprint",
    )
    tech_tag_markers = {"waf", "tech", "tech-detect", "fingerprint", "detect", "discovery", "dns"}

    if not cwe_id:
        if any(m in t_low or m in r_low for m in tech_title_markers):
            return "technology_detection"
        if sev_up in ("INFO", "INFORMATIONAL") and (tag_set & tech_tag_markers):
            return "technology_detection"
        if sev_up in ("INFO", "INFORMATIONAL"):
            return "informational"

    return "vulnerability"


def _extract_cwes(
    data: Dict[str, Any],
) -> Tuple[Optional[str], List[str], List[str], Optional[str], List[str]]:
    """
    Extracts validated MITRE CWE identifiers strictly from:
      1. Structured scanner classification fields (e.g. Nuclei info.classification.cwe-id).
      2. Official verified Wapiti 3.3.2 definition/module references (when source is Wapiti).

    Excludes NVD placeholders (NVD-CWE-noinfo / NVD-CWE-Other) into a separate list.
    NEVER performs fuzzy prose regex guessing; returns None/[] when unconfirmed.
    Returns: (primary_cwe, cwe_ids, placeholders, mapping_source, review_notes)
    """
    candidates: List[str] = []
    for k in ("cwe_ids", "cwe_id", "cwe", "cwe-id"):
        candidates.extend(_split_multi_values(data.get(k)))

    classif = _get_classification_dict(data)
    for k in ("cwe-id", "cwe_id"):
        candidates.extend(_split_multi_values(classif.get(k)))

    cwes: List[str] = []
    placeholders: List[str] = []
    mapping_source: Optional[str] = None
    review_notes: List[str] = list(data.get("cwe_review_notes") or [])

    for item in candidates:
        s = str(item or "").strip()
        if not s:
            continue
        if is_nvd_cwe_placeholder(s):
            if s not in placeholders:
                placeholders.append(s)
            continue
        # Accept strict CWE-NNN or numeric-only strings coming from explicit cwe_id fields
        norm = normalize_cwe_id(s)
        if not norm and s.isdigit() and 1 <= int(s) <= 99999:
            norm = f"CWE-{int(s)}"
        if norm and norm not in cwes:
            cwes.append(norm)

    if cwes:
        mapping_source = "scanner_classification"
        return cwes[0], cwes, placeholders, mapping_source, review_notes

    # Official Wapiti 3.3.2 verified definition/module mapping ONLY for Wapiti findings
    source_str = str(data.get("source") or "").lower()
    sources_list = [str(s).lower() for s in (data.get("sources") or [])]
    is_wapiti = (
        "wapiti" in source_str
        or "wapiti" in sources_list
        or str(data.get("id") or "").startswith("WAP-")
    )
    if is_wapiti:
        src_ev = data.get("source_evidence") if isinstance(data.get("source_evidence"), dict) else {}
        mod_name = str(data.get("wapiti_module") or src_ev.get("module") or "")
        raw_refs = data.get("wapiti_references") or data.get("references")
        wap_match = match_wapiti_official_cwe(
            vuln_category=str(data.get("source_rule") or data.get("wapiti_category") or ""),
            module_name=mod_name,
            raw_references=raw_refs,
        )
        if not wap_match and data.get("title"):
            wap_match = match_wapiti_official_cwe(
                vuln_category=str(data.get("title") or ""),
                module_name=mod_name,
                raw_references=raw_refs,
            )
        if wap_match and wap_match.get("cwe_ids"):
            w_cwes = list(wap_match["cwe_ids"])
            w_notes = list(wap_match.get("cwe_review_notes") or [])
            return w_cwes[0], w_cwes, placeholders, wap_match["mapping_source"], w_notes

    return None, [], placeholders, None, review_notes


def _extract_scanner_cvss_and_epss(data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Preserves scanner-reported template CVSS/EPSS metadata strictly as non-authoritative
    scanner hints (`scanner_cvss_*` / `scanner_epss_*`). These values are NEVER treated
    as verified NIST NVD or FIRST EPSS reference metrics.
    """
    classif = _get_classification_dict(data)

    raw_score = data.get("scanner_cvss_score")
    if raw_score is None:
        raw_score = data.get("cvss_score") if data.get("cvss_score") is not None else data.get("cvss-score")
    if raw_score is None:
        raw_score = classif.get("cvss-score") if classif.get("cvss-score") is not None else classif.get("cvss_score")

    parsed_score: Optional[float] = None
    if raw_score is not None:
        try:
            f = round(float(raw_score), 1)
            if 0.0 <= f <= 10.0:
                parsed_score = f
        except (TypeError, ValueError):
            parsed_score = None

    raw_vec = (
        data.get("scanner_cvss_vector")
        or data.get("cvss_vector")
        or data.get("cvss-metrics")
        or data.get("cvss_metrics")
        or classif.get("cvss-metrics")
        or classif.get("cvss_metrics")
        or classif.get("cvss-vector")
        or classif.get("cvss_vector")
    )
    vec_str = str(raw_vec).strip() if isinstance(raw_vec, str) and raw_vec.strip() else None
    vec_check = validate_cvss_vector(vec_str) if vec_str else None

    raw_epss = (
        data.get("scanner_epss_score")
        if data.get("scanner_epss_score") is not None
        else data.get("epss_score")
        if data.get("epss_score") is not None
        else data.get("epss-score")
        if data.get("epss-score") is not None
        else classif.get("epss-score")
        if classif.get("epss-score") is not None
        else classif.get("epss_score")
    )
    parsed_epss: Optional[float] = None
    if raw_epss is not None:
        try:
            v = round(float(raw_epss), 5)
            if 0.0 <= v <= 1.0:
                parsed_epss = v
        except (TypeError, ValueError):
            parsed_epss = None

    raw_perc = (
        data.get("scanner_epss_percentile")
        if data.get("scanner_epss_percentile") is not None
        else data.get("epss_percentile")
        if data.get("epss_percentile") is not None
        else data.get("epss-percentile")
        if data.get("epss-percentile") is not None
        else classif.get("epss-percentile")
        if classif.get("epss-percentile") is not None
        else classif.get("epss_percentile")
    )
    parsed_perc: Optional[float] = None
    if raw_perc is not None:
        try:
            p = round(float(raw_perc), 5)
            if 0.0 <= p <= 1.0:
                parsed_perc = p
        except (TypeError, ValueError):
            parsed_perc = None

    return {
        "scanner_cvss_score": parsed_score,
        "scanner_cvss_vector": vec_str,
        "scanner_cvss_version": vec_check["detected_version"] if vec_check and vec_check["valid"] else None,
        "scanner_epss_score": parsed_epss,
        "scanner_epss_percentile": parsed_perc,
    }


def _check_cisa_kev_db(
    cve_id: Optional[str],
    db=None,
) -> Tuple[Optional[bool], str, Optional[Dict[str, Any]]]:
    """
    Tri-state lookup against PostgreSQL `cisa_kev_entries` + `enrichment_sync_metadata`:
      - (True,  'VERIFIED',       meta) -> Active entry found in synced official CISA KEV mirror.
      - (False, 'VERIFIED',       None) -> Official CISA KEV mirror is synced and CVE is NOT listed.
      - (None,  'PENDING',        None) -> CISA KEV mirror has never been synced yet or DB unavailable.
      - (None,  'NOT_APPLICABLE', None) -> Finding has no CVE ID.

    ZERO hardcoded offline fallback entries.
    """
    if not cve_id:
        return None, "NOT_APPLICABLE", None

    if db is None:
        return None, "PENDING", None

    clean_cve = cve_id.strip().upper()
    try:
        from models import CISAKEVEntry, EnrichmentSyncMetadata

        kev_row = (
            db.query(CISAKEVEntry)
            .filter(CISAKEVEntry.cve_id == clean_cve, CISAKEVEntry.is_active.is_(True))
            .first()
        )
        if kev_row:
            return True, "VERIFIED", {
                "name": kev_row.vulnerability_name,
                "vendor": kev_row.vendor_project,
                "product": kev_row.product,
                "cwe": (kev_row.cwe_ids or [None])[0],
                "cwe_ids": kev_row.cwe_ids or [],
                "action": kev_row.required_action,
                "date_added": kev_row.date_added,
                "due_date": kev_row.due_date,
                "ransomware_use": kev_row.known_ransomware_campaign_use,
                "catalog_version": kev_row.catalog_version,
                "date_released": kev_row.date_released,
                "source_url": kev_row.source_url,
            }

        sync_meta = (
            db.query(EnrichmentSyncMetadata)
            .filter(EnrichmentSyncMetadata.source_name == "cisa_kev")
            .first()
        )
        has_synced_mirror = bool(
            (sync_meta and sync_meta.last_successful_sync is not None)
            or db.query(CISAKEVEntry).filter(CISAKEVEntry.is_active.is_(True)).first() is not None
        )
        if has_synced_mirror:
            return False, "VERIFIED", None
        return None, "PENDING", None
    except Exception:
        return None, "PENDING", None


# ==============================================================================
# Core Reference-Only Normalizer
# ==============================================================================
def normalize_vulnerability(
    vuln_data: Dict[str, Any],
    db=None,
    is_api_asset: bool = False,
) -> Dict[str, Any]:
    """
    Normalizes a Nuclei or Wapiti finding under the strict Reference-Only Policy:
      1. Extracts CVE IDs strictly from structured fields / template IDs (zero prose scraping).
      2. Extracts CWE IDs strictly from official DB catalog, structured scanner fields, or
         exact Wapiti 3.3.2 module mappings (zero regex guessing, zero NVD placeholders).
      3. Preserves scanner-reported CVSS/EPSS strictly as `scanner_*` metadata; authoritative
         `cvss_score`, `cvss_vector`, `cvss_severity`, `epss_score`, `is_cisa_kev` come
         EXCLUSIVELY from verified official PostgreSQL reference tables.
      4. Strictly separates `scanner_severity`, `cvss_severity`, `effective_severity`,
         and `severity_source` (preserving scanner severity when CVSS is unavailable).
      5. Resolves OWASP Top 10:2025 (primary) + OWASP Top 10:2021 (historical) directly from
         MITRE CWE v4.21 Views 1450 & 1344 (ZERO parent-child traversal), and applies OWASP
         API Security Top 10:2023 ONLY when finding has verified API context.
      6. Produces ZERO fabricated CVSS/EPSS values and ZERO custom risk_priority scores.
    """
    cve_id, cve_ids = _extract_cves(vuln_data)
    cwe_id, cwe_ids, cwe_placeholders, cwe_mapping_source, cwe_review_notes = _extract_cwes(vuln_data)
    scanner_hints = _extract_scanner_cvss_and_epss(vuln_data)

    affected_url = str(
        vuln_data.get("affected_url")
        or vuln_data.get("matched-at")
        or vuln_data.get("matched_at")
        or vuln_data.get("url")
        or vuln_data.get("host")
        or ""
    ).strip()

    info_dict = vuln_data.get("info", {}) if isinstance(vuln_data.get("info"), dict) else {}
    raw_tags = vuln_data.get("tags") or info_dict.get("tags") or []
    if isinstance(raw_tags, str):
        tags_list = [t.strip() for t in raw_tags.split(",") if t.strip()]
    elif isinstance(raw_tags, list):
        tags_list = [str(t).strip() for t in raw_tags if str(t).strip()]
    else:
        tags_list = []

    api_ctx_info = assess_api_context(
        url=affected_url,
        tags=tags_list,
        is_api_asset=bool(is_api_asset or vuln_data.get("is_api_context")),
        source_rule=str(vuln_data.get("source_rule") or vuln_data.get("id") or ""),
        source=str(vuln_data.get("source") or vuln_data.get("tool") or ""),
        confirmed_api_protocol=bool(vuln_data.get("confirmed_api_protocol")),
    )
    is_api_ctx = api_ctx_info["is_verified_api_context"]

    # 1. Original Scanner Severity (NEVER overwritten)
    raw_sev = (
        vuln_data.get("scanner_severity")
        or vuln_data.get("source_severity")
        or vuln_data.get("severity")
        or info_dict.get("severity")
    )
    scanner_severity = normalize_scanner_severity(raw_sev)
    tool_source_raw = str(vuln_data.get("source") or vuln_data.get("tool") or "scanner").strip()
    tool_slug = re.sub(r"[^a-z0-9]+", "_", tool_source_raw.lower()).strip("_") or "scanner"

    # 2. Query PostgreSQL official VulnerabilityCatalog when CVE exists
    catalog_row = None
    if db is not None and cve_id:
        try:
            from models import VulnerabilityCatalog

            catalog_row = (
                db.query(VulnerabilityCatalog)
                .filter(VulnerabilityCatalog.cve_id == cve_id)
                .first()
            )
        except Exception:
            catalog_row = None

    # Merge official verified CWEs from PostgreSQL catalog (NVD/MITRE takes precedence over scanner)
    if catalog_row and catalog_row.cwe_status == "VERIFIED":
        official_cwes = list(catalog_row.cwe_ids or ([catalog_row.cwe_id] if catalog_row.cwe_id else []))
        merged_cwes: List[str] = []
        for c in official_cwes + cwe_ids:
            norm = normalize_cwe_id(c)
            if norm and norm not in merged_cwes:
                merged_cwes.append(norm)
        if official_cwes:
            cwe_ids = merged_cwes
            cwe_id = cwe_ids[0] if cwe_ids else None
            cwe_mapping_source = "official_cve_catalog"
        if catalog_row.nvd_cwe_placeholders:
            for ph in catalog_row.nvd_cwe_placeholders:
                if ph not in cwe_placeholders:
                    cwe_placeholders.append(ph)

    # Lookup MITRE CWE metadata (DB first, then bundled official MITRE CWE v4.21 dataset)
    cwe_meta = None
    if db is not None and cwe_id:
        try:
            from models import CWEDefinition

            cwe_rec = db.query(CWEDefinition).filter(CWEDefinition.cwe_id == cwe_id).first()
            if cwe_rec:
                cwe_meta = {
                    "cwe_id": cwe_rec.cwe_id,
                    "title": cwe_rec.name,
                    "name": cwe_rec.name,
                    "status": cwe_rec.status,
                    "mapping_usage": cwe_rec.mapping_usage,
                    "remediation": cwe_rec.remediation,
                    "source_url": cwe_rec.source_url,
                }
        except Exception:
            cwe_meta = None
    if cwe_meta is None and cwe_id:
        cwe_meta = get_cwe_metadata(cwe_id)

    if cwe_id:
        cwe_status = "VERIFIED" if cwe_meta else "PARTIAL"
    elif cve_id and (catalog_row is None or catalog_row.enrichment_status in ("PENDING", "pending")):
        cwe_status = "PENDING"
    else:
        cwe_status = "UNAVAILABLE"

    # 3. Official Published CVSS ONLY (NEVER from scanner hints, NEVER from CWE defaults)
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cvss_version: Optional[str] = None
    cvss_severity: Optional[str] = None
    cvss_source: Optional[str] = None
    cvss_source_type: Optional[str] = None
    cvss_reference_url: Optional[str] = None
    cvss_last_modified: Optional[str] = None
    cvss_assessments: List[Dict[str, Any]] = []

    if not cve_id:
        cvss_status = "UNAVAILABLE"
    elif catalog_row is not None and catalog_row.cvss_status in ("VERIFIED", "CONFLICT"):
        cvss_score = catalog_row.cvss_score
        cvss_vector = catalog_row.cvss_vector
        cvss_version = catalog_row.cvss_version
        cvss_severity = catalog_row.cvss_severity
        cvss_source = catalog_row.cvss_source
        cvss_source_type = catalog_row.cvss_source_type
        cvss_reference_url = catalog_row.cvss_reference_url
        cvss_last_modified = catalog_row.cvss_last_modified
        cvss_assessments = list(catalog_row.cvss_assessments or [])
        cvss_status = catalog_row.cvss_status
    elif catalog_row is not None and catalog_row.enrichment_status == "REJECTED":
        cvss_status = "NOT_APPLICABLE"
    elif catalog_row is not None and catalog_row.cvss_status in ("UNAVAILABLE", "NOT_APPLICABLE"):
        cvss_status = catalog_row.cvss_status
    else:
        cvss_status = "PENDING"

    # 4. Effective Severity Separation
    if cvss_status == "VERIFIED" and cvss_severity:
        effective_severity = cvss_severity.upper()
        src_tag = (cvss_source or "official").replace(" ", "_")
        severity_source = f"official_cvss_v{cvss_version or '3.1'}_{src_tag}"
    else:
        effective_severity = scanner_severity
        severity_source = f"scanner_{tool_slug}"

    # 5. Official CISA KEV (Tri-State: True / False / None)
    is_cisa_kev, kev_status, cisa_meta = _check_cisa_kev_db(cve_id, db=db)
    if is_cisa_kev is None and catalog_row is not None and catalog_row.kev_checked_at is not None:
        is_cisa_kev = catalog_row.is_cisa_kev
        kev_status = catalog_row.kev_status or "VERIFIED"
        if catalog_row.is_cisa_kev is True:
            cisa_meta = {
                "date_added": catalog_row.cisa_kev_date_added,
                "due_date": catalog_row.cisa_kev_due_date,
                "ransomware_use": catalog_row.cisa_ransomware_use,
                "action": catalog_row.standard_remediation,
            }

    # If KEV lists official CWEs and finding had no CWE yet, attach KEV's official CWE
    if is_cisa_kev is True and cisa_meta and not cwe_id and cisa_meta.get("cwe_ids"):
        kev_cwes = [normalize_cwe_id(c) for c in cisa_meta["cwe_ids"]]
        kev_cwes = [c for c in kev_cwes if c]
        if kev_cwes:
            cwe_ids = kev_cwes
            cwe_id = kev_cwes[0]
            cwe_status = "VERIFIED"
            cwe_mapping_source = "cisa_kev_official"
            cwe_meta = get_cwe_metadata(cwe_id)

    # 6. Official FIRST.org EPSS (ONLY from verified PostgreSQL catalog — NEVER from Nuclei template)
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    epss_date: Optional[str] = None
    if not cve_id:
        epss_status = "NOT_APPLICABLE"
    elif catalog_row is not None and catalog_row.epss_status in ("VERIFIED", "STALE") and catalog_row.epss_score is not None:
        epss_score = catalog_row.epss_score
        epss_percentile = catalog_row.epss_percentile
        epss_date = catalog_row.epss_date
        epss_status = catalog_row.epss_status
    elif catalog_row is not None and catalog_row.epss_status in ("UNAVAILABLE", "NOT_APPLICABLE", "ERROR"):
        epss_status = catalog_row.epss_status
    else:
        epss_status = "PENDING"

    # 7. Exact Official OWASP Mapping (Web 2025 primary + Web 2021 historical + API 2023 context-gated)
    owasp_res = resolve_owasp_for_cwes(cwe_ids, is_api_context=is_api_ctx)

    # 8. Title, Description, Remediation (preserve scanner content cleanly)
    title = (
        vuln_data.get("title")
        or info_dict.get("name")
        or vuln_data.get("name")
        or (cwe_meta.get("title") if cwe_meta else None)
        or cve_id
        or "Unknown Vulnerability"
    )
    title = str(title).strip()

    description = (
        vuln_data.get("description")
        or info_dict.get("description")
        or (catalog_row.description if catalog_row else "")
        or ""
    )

    remediation = (
        vuln_data.get("standard_remediation")
        or vuln_data.get("remediation")
        or info_dict.get("remediation")
        or (catalog_row.standard_remediation if catalog_row else None)
        or ((cisa_meta or {}).get("action") if is_cisa_kev is True else None)
        or (cwe_meta.get("remediation") if cwe_meta else None)
        or ""
    )

    # 9. Overall Enrichment Status (Explicit State Model)
    if not cve_id:
        enrichment_status = "NOT_APPLICABLE"
        enrichment_source = cwe_mapping_source or "scanner_only"
    elif catalog_row is not None and catalog_row.enrichment_status in (
        "VERIFIED",
        "PARTIAL",
        "REJECTED",
        "CONFLICT",
        "STALE",
        "ERROR",
        "UNAVAILABLE",
    ):
        enrichment_status = catalog_row.enrichment_status
        enrichment_source = catalog_row.enrichment_source
    else:
        enrichment_status = "PENDING"
        enrichment_source = "cisa_kev_local" if is_cisa_kev is True else "awaiting_official_sync"

    fingerprint = generate_finding_fingerprint(
        affected_url=affected_url,
        title=title,
        cwe_id=cwe_id,
        cve_id=cve_id,
    )

    finding_category = classify_finding_category(
        title=title,
        source_rule=str(vuln_data.get("source_rule") or vuln_data.get("id") or ""),
        scanner_severity=scanner_severity,
        tags=tags_list,
        cve_id=cve_id,
        cwe_id=cwe_id,
    )

    cvss_prov = (catalog_row.source_provenance or {}).get("cvss", {}) if catalog_row and isinstance(catalog_row.source_provenance, dict) else {}

    return {
        "cve_id": cve_id,
        "cve_ids": cve_ids,
        "cwe_id": cwe_id,
        "cwe_ids": cwe_ids,
        "cwe_status": cwe_status,
        "cwe_mapping_source": cwe_mapping_source,
        "cwe_review_notes": cwe_review_notes,
        "nvd_cwe_placeholders": cwe_placeholders,
        "finding_category": finding_category,
        # Official CVSS fields (NULL/UNAVAILABLE when not officially verified)
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cvss_version": cvss_version,
        "cvss_severity": cvss_severity,
        "cvss_source": cvss_source,
        "cvss_source_type": cvss_source_type,
        "cvss_reference_url": cvss_reference_url,
        "cvss_last_modified": cvss_last_modified,
        "cvss_status": cvss_status,
        "cvss_assessments": cvss_assessments,
        "has_internal_conflict": bool(cvss_prov.get("has_internal_conflict", False)),
        "has_source_divergence": bool(cvss_prov.get("has_source_divergence", False)),
        "source_divergence_details": list(cvss_prov.get("source_divergence_details") or []),
        # Non-authoritative scanner hints preserved separately
        "scanner_cvss_score": scanner_hints["scanner_cvss_score"],
        "scanner_cvss_vector": scanner_hints["scanner_cvss_vector"],
        "scanner_cvss_version": scanner_hints["scanner_cvss_version"],
        "scanner_epss_score": scanner_hints["scanner_epss_score"],
        "scanner_epss_percentile": scanner_hints["scanner_epss_percentile"],
        # Strict Severity Separation
        "scanner_severity": scanner_severity,
        "effective_severity": effective_severity,
        "severity": effective_severity,
        "severity_source": severity_source,
        "is_api_context": is_api_ctx,
        "api_context_basis": api_ctx_info["context_basis"],
        "api_heuristic_hint_only": api_ctx_info["heuristic_hint_only"],
        # Official OWASP (2025 Final primary + 2021 Final historical + API 2023 verified-context-gated)
        "owasp_category": owasp_res["owasp_primary"],
        "owasp_2025_categories": owasp_res["owasp_2025_categories"],
        "owasp_2021_categories": owasp_res["owasp_2021_categories"],
        "owasp_api_category": owasp_res["owasp_api_2023"],
        "owasp_api_2023_categories": owasp_res["owasp_api_2023_categories"],
        "owasp_mappings_detail": owasp_res["owasp_mappings_detail"],
        "owasp_mapping_version": owasp_res["owasp_mapping_version"],
        "owasp_mapping_source": owasp_res["owasp_mapping_source"],
        "owasp_status": owasp_res["owasp_status"],
        # Official CISA KEV (Tri-State)
        "is_cisa_kev": is_cisa_kev,
        "kev_status": kev_status,
        "cisa_kev_details": cisa_meta,
        "cisa_kev_date_added": (cisa_meta or {}).get("date_added") if is_cisa_kev is True else None,
        "cisa_kev_due_date": (cisa_meta or {}).get("due_date") if is_cisa_kev is True else None,
        "cisa_ransomware_use": (cisa_meta or {}).get("ransomware_use") if is_cisa_kev is True else None,
        # Official FIRST EPSS
        "epss_score": epss_score,
        "epss_percentile": epss_percentile,
        "epss_date": epss_date,
        "epss_status": epss_status,
        # Narrative & Deduplication
        "title": title,
        "description": description,
        "standard_remediation": remediation,
        "vuln_status": catalog_row.vuln_status if catalog_row else None,
        "is_disputed": bool(catalog_row.is_disputed) if catalog_row else False,
        "enrichment_status": enrichment_status,
        "enrichment_source": enrichment_source,
        "source_provenance": catalog_row.source_provenance if catalog_row else None,
        "fingerprint": fingerprint,
        "affected_url": affected_url,
    }
