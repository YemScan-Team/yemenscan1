"""
Official MITRE CWE & OWASP Reference Knowledge Base for YemenScan.

POLICY: Official Reference Data First — ZERO Default CVSS, ZERO Heuristic Guessing,
ZERO Forced CWE Parent-Child OWASP Inference, ZERO Unverified URL/Tag API Forcing.

Authoritative Upstream Sources bundled in `core/data/mitre_cwe_owasp_official.json`:
  - MITRE CWE REST API v1 (Content Version 4.21, ContentDate 2026-10-28)
    https://cwe-api.mitre.org/api/v1/
  - OWASP Top 10:2025 Final (Primary Web Standard — 'List of Mapped CWEs' reconciled
    against MITRE CWE View 1450: A03:2025 uses CWE-1357 per final OWASP 2025, not RC1 CWE-477)
    https://top10.owasp.org/2025/  |  https://github.com/OWASP/Top10/tree/master/2025/docs/en
  - OWASP Top 10:2021 Final (Historical Web Standard — 'List of Mapped CWEs' reconciled
    over MITRE CWE View 1344: includes CWE-259 in A02:2021 and CWE-100 in A03:2021)
    https://owasp.org/Top10/2021/  |  https://github.com/OWASP/Top10/tree/master/2021/docs/en
  - OWASP API Security Top 10:2023 (Verified API Context ONLY — 20 unique mapped CWEs,
    API6:2023 has no CWEs in the official OWASP document)
    https://owasp.org/API-Security/editions/2023/en/0x11-t10/
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

_DATA_FILE = Path(__file__).resolve().parent / "data" / "mitre_cwe_owasp_official.json"
_CWE_RE = re.compile(r"^CWE-(\d{1,5})$", re.IGNORECASE)
_CWE_URL_RE = re.compile(r"cwe\.mitre\.org/data/definitions/(\d{1,5})\.html", re.IGNORECASE)


def _load_official_dataset() -> Dict[str, Any]:
    if not _DATA_FILE.exists():
        raise FileNotFoundError(
            f"Official MITRE CWE/OWASP reference dataset missing: {_DATA_FILE}"
        )
    with open(_DATA_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


_DATASET: Dict[str, Any] = {}
REFERENCE_METADATA: Dict[str, Any] = {}
CWE_CONTENT_VERSION: str = "4.21"
CWE_CONTENT_DATE: str = "2026-10-28"

OWASP_2025_CATEGORIES: Dict[str, Dict[str, Any]] = {}
OWASP_2021_CATEGORIES: Dict[str, Dict[str, Any]] = {}
OWASP_API_2023_CATEGORIES: Dict[str, Dict[str, Any]] = {}

# Exact official CWE -> List[OWASP Category] mappings (supporting multiple categories per CWE)
OWASP_2025_CWE_MAP: Dict[str, List[str]] = {}
OWASP_2021_CWE_MAP: Dict[str, List[str]] = {}
OWASP_API_2023_CWE_MAP: Dict[str, List[str]] = {}

# Official MITRE CWE definitions (NO default_cvss, NO default_vector)
CWE_CATALOG: Dict[str, Dict[str, Any]] = {}


def reload_official_dataset() -> Dict[str, Any]:
    """
    Atomically reloads `core/data/mitre_cwe_owasp_official.json` into all module-level
    dictionaries in place so existing imported references stay synchronized after an
    official MITRE CWE / OWASP dataset update.
    """
    global CWE_CONTENT_VERSION, CWE_CONTENT_DATE

    raw = _load_official_dataset()
    _DATASET.clear()
    _DATASET.update(raw)

    meta = dict(raw.get("metadata") or {})
    REFERENCE_METADATA.clear()
    REFERENCE_METADATA.update(meta)

    CWE_CONTENT_VERSION = str(meta.get("cwe_content_version") or "4.21")
    CWE_CONTENT_DATE = str(meta.get("cwe_content_date") or "2026-10-28")

    OWASP_2025_CATEGORIES.clear()
    OWASP_2025_CATEGORIES.update(raw.get("owasp_2025_categories") or {})

    OWASP_2021_CATEGORIES.clear()
    OWASP_2021_CATEGORIES.update(raw.get("owasp_2021_categories") or {})

    OWASP_API_2023_CATEGORIES.clear()
    OWASP_API_2023_CATEGORIES.update(raw.get("owasp_api_2023_categories") or {})

    OWASP_2025_CWE_MAP.clear()
    for k, v in (raw.get("owasp_2025_cwe_map") or {}).items():
        OWASP_2025_CWE_MAP[k] = list(v)

    OWASP_2021_CWE_MAP.clear()
    for k, v in (raw.get("owasp_2021_cwe_map") or {}).items():
        OWASP_2021_CWE_MAP[k] = list(v)

    OWASP_API_2023_CWE_MAP.clear()
    for k, v in (raw.get("owasp_api_2023_cwe_map") or {}).items():
        OWASP_API_2023_CWE_MAP[k] = list(v)

    CWE_CATALOG.clear()
    for cid, rec in (raw.get("weaknesses") or {}).items():
        CWE_CATALOG[cid] = {
            "cwe_id": cid,
            "title": rec.get("name") or cid,
            "name": rec.get("name") or cid,
            "abstraction": rec.get("abstraction"),
            "status": rec.get("status"),
            "description": rec.get("description"),
            "mapping_usage": rec.get("mapping_usage"),
            "mapping_rationale": rec.get("mapping_rationale"),
            "remediation": rec.get("remediation"),
            "source_url": rec.get("source_url") or f"https://cwe.mitre.org/data/definitions/{cid.split('-')[1]}.html",
            "cwe_version": CWE_CONTENT_VERSION,
            "owasp_2025": list(rec.get("owasp_2025") or []),
            "owasp_2021": list(rec.get("owasp_2021") or []),
            "owasp_api_2023": list(rec.get("owasp_api_2023") or []),
        }

    return REFERENCE_METADATA


# Initialize on module import
reload_official_dataset()


def is_nvd_cwe_placeholder(raw_cwe: Any) -> bool:
    """Returns True if the CWE string is an NVD non-weakness placeholder (noinfo / Other)."""
    if not raw_cwe:
        return False
    s = str(raw_cwe).strip().upper()
    return s in ("NVD-CWE-NOINFO", "NVD-CWE-OTHER") or "NOINFO" in s or "NVD-CWE-OTHER" in s


def normalize_cwe_id(raw_cwe: Any) -> Optional[str]:
    """
    Validates and normalizes a MITRE CWE identifier into canonical 'CWE-<int>' form.
    Explicitly returns None for NVD placeholders (NVD-CWE-noinfo / NVD-CWE-Other)
    and malformed inputs.
    """
    if not raw_cwe or is_nvd_cwe_placeholder(raw_cwe):
        return None
    s = str(raw_cwe).strip().upper()
    m = _CWE_RE.match(s)
    if not m:
        return None
    num = int(m.group(1))
    if num <= 0 or num > 99999:
        return None
    return f"CWE-{num}"


def get_cwe_metadata(cwe_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """Returns official MITRE CWE metadata for a normalized CWE ID, or None."""
    norm = normalize_cwe_id(cwe_id)
    if not norm:
        return None
    rec = CWE_CATALOG.get(norm)
    return dict(rec) if rec else None


def get_cwe_mapping_assessment(cwe_id: Optional[str]) -> Dict[str, Any]:
    """
    Reports MITRE CWE official Status & MappingNotes.Usage for a CWE ID so callers
    transparently observe Deprecated/Obsolete, Allowed-with-Review, or Discouraged/Prohibited CWEs.
    """
    norm = normalize_cwe_id(cwe_id)
    if not norm:
        return {
            "cwe_id": None,
            "known": False,
            "status": None,
            "mapping_usage": None,
            "is_deprecated_or_obsolete": False,
            "is_prohibited_or_discouraged": False,
            "requires_context_review": False,
        }
    rec = CWE_CATALOG.get(norm)
    if not rec:
        return {
            "cwe_id": norm,
            "known": False,
            "status": None,
            "mapping_usage": None,
            "is_deprecated_or_obsolete": False,
            "is_prohibited_or_discouraged": False,
            "requires_context_review": False,
        }
    status = str(rec.get("status") or "")
    usage = str(rec.get("mapping_usage") or "")
    return {
        "cwe_id": norm,
        "known": True,
        "status": status or None,
        "mapping_usage": usage or None,
        "is_deprecated_or_obsolete": status.lower() in ("deprecated", "obsolete"),
        "is_prohibited_or_discouraged": usage.lower() in ("prohibited", "discouraged"),
        "requires_context_review": usage.lower() == "allowed-with-review",
    }


def extract_verified_cwe_refs_from_urls(
    references: Any,
    skip_discouraged_or_prohibited: bool = True,
) -> List[str]:
    """
    Extracts MITRE CWE IDs from explicit `https://cwe.mitre.org/data/definitions/NNN.html`
    reference URLs emitted by a scanner (e.g., Wapiti `classifications` / `references`).
    Optionally excludes MITRE `Prohibited` / `Discouraged` CWEs so scanner-level refs
    do not silently adopt non-mapping categories or overly broad classes.
    """
    urls: List[str] = []
    if isinstance(references, dict):
        for k, v in references.items():
            if isinstance(k, str):
                urls.append(k)
            if isinstance(v, str):
                urls.append(v)
            elif isinstance(v, dict):
                if isinstance(v.get("url"), str):
                    urls.append(v["url"])
    elif isinstance(references, list):
        for item in references:
            if isinstance(item, str):
                urls.append(item)
            elif isinstance(item, dict) and isinstance(item.get("url"), str):
                urls.append(item["url"])
    elif isinstance(references, str):
        urls.append(references)

    out: List[str] = []
    for u in urls:
        for num in _CWE_URL_RE.findall(u):
            cid = normalize_cwe_id(f"CWE-{num}")
            if not cid or cid in out:
                continue
            if skip_discouraged_or_prohibited:
                assess = get_cwe_mapping_assessment(cid)
                if assess["is_prohibited_or_discouraged"]:
                    continue
            out.append(cid)
    return out


def resolve_owasp_for_cwes(
    cwe_ids: Optional[Iterable[str]],
    is_api_context: bool = False,
) -> Dict[str, Any]:
    """
    Resolves EXACT official OWASP categories strictly from direct official OWASP / MITRE
    CWE mappings (ZERO CWE parent-child traversal, ZERO heuristic fallback).

    - Primary Web Standard:    OWASP Top 10:2025 Final ('List of Mapped CWEs')
    - Historical Web Standard: OWASP Top 10:2021 Final ('List of Mapped CWEs')
    - API Security Standard:   OWASP API Security Top 10:2023 (ONLY when is_api_context=True)

    Supports multiple CWEs, preserves ALL matching OWASP categories per standard,
    and attaches per-relationship version & source provenance in `owasp_mappings_detail`.
    """
    normalized_cwes: List[str] = []
    for raw in (cwe_ids or []):
        norm = normalize_cwe_id(raw)
        if norm and norm not in normalized_cwes:
            normalized_cwes.append(norm)

    if not normalized_cwes:
        return {
            "owasp_2025_categories": [],
            "owasp_2021_categories": [],
            "owasp_api_2023_categories": [],
            "owasp_primary": None,
            "owasp_historical_2021": None,
            "owasp_api_2023": None,
            "owasp_mappings_detail": [],
            "owasp_mapping_version": f"OWASP Top 10:2025 (Final) + 2021 (Final) / MITRE CWE {CWE_CONTENT_VERSION}",
            "owasp_mapping_source": None,
            "owasp_status": "NOT_APPLICABLE",
        }

    cats_2025: List[str] = []
    cats_2021: List[str] = []
    cats_api_2023: List[str] = []
    mappings_detail: List[Dict[str, str]] = []

    for cid in normalized_cwes:
        for cat in OWASP_2025_CWE_MAP.get(cid, []):
            if cat not in cats_2025:
                cats_2025.append(cat)
            mappings_detail.append({
                "standard": "OWASP Top 10",
                "version": "2025",
                "category": cat,
                "cwe_id": cid,
                "source": "owasp_top10_2025_official",
            })
        for cat in OWASP_2021_CWE_MAP.get(cid, []):
            if cat not in cats_2021:
                cats_2021.append(cat)
            mappings_detail.append({
                "standard": "OWASP Top 10",
                "version": "2021",
                "category": cat,
                "cwe_id": cid,
                "source": "owasp_top10_2021_official",
            })
        if is_api_context:
            for cat in OWASP_API_2023_CWE_MAP.get(cid, []):
                if cat not in cats_api_2023:
                    cats_api_2023.append(cat)
                mappings_detail.append({
                    "standard": "OWASP API Security Top 10",
                    "version": "2023",
                    "category": cat,
                    "cwe_id": cid,
                    "source": "owasp_api_security_top10_2023_official",
                })

    sources: List[str] = []
    if cats_2025:
        sources.append("owasp_top10_2025_official")
    if cats_2021:
        sources.append("owasp_top10_2021_official")
    if cats_api_2023:
        sources.append("owasp_api_security_top10_2023_official")

    has_any = bool(cats_2025 or cats_2021 or cats_api_2023)
    version_label = f"OWASP Top 10:2025 (Final) + 2021 (Final) / MITRE CWE {CWE_CONTENT_VERSION}"
    if is_api_context:
        version_label += " + OWASP API Security Top 10:2023"

    return {
        "owasp_2025_categories": cats_2025,
        "owasp_2021_categories": cats_2021,
        "owasp_api_2023_categories": cats_api_2023,
        "owasp_primary": cats_2025[0] if cats_2025 else None,
        "owasp_historical_2021": cats_2021[0] if cats_2021 else None,
        "owasp_api_2023": cats_api_2023[0] if cats_api_2023 else None,
        "owasp_mappings_detail": mappings_detail,
        "owasp_mapping_version": version_label,
        "owasp_mapping_source": "+".join(sources) if sources else None,
        "owasp_status": "VERIFIED" if has_any else "UNMAPPED",
    }


def resolve_owasp_for_cwe(
    cwe_id: Optional[str],
    cwe_ids: Optional[List[str]] = None,
    is_api_context: bool = False,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Backward-compatible helper returning (primary_owasp_2025, owasp_api_2023_if_api).
    Strictly direct official lookup — NO parent-child traversal.
    """
    merged: List[str] = []
    if cwe_id:
        merged.append(cwe_id)
    for cid in (cwe_ids or []):
        if cid not in merged:
            merged.append(cid)
    res = resolve_owasp_for_cwes(merged, is_api_context=is_api_context)
    return res["owasp_primary"], res["owasp_api_2023"]


# ==============================================================================
# Strict Official Wapiti 3.3.2 Definition -> MITRE CWE Mapping
# ==============================================================================
# Grounded STRICTLY in Wapiti 3.3.2's own `wapitiCore.definitions.*` `cls.references()`
# official CWE URLs (`https://cwe.mitre.org/data/definitions/NNN.html`), audited
# directly against container image `yemscan/wapiti:3.3.2` AND contextual MITRE
# `MappingNotes.Usage` review:
#
# - REMOVED (not cited in Wapiti 3.3.2 definitions & unverifiable cookie/frame scope):
#     * HttpOnly Flag cookie (Wapiti cites WSTG-SESS-02 only, not CWE-1004)
#     * Secure Flag cookie (Wapiti cites WSTG-SESS-02 only, not CWE-614)
#     * Clickjacking Protection (Wapiti cites OSHP/WSTG only, not CWE-1021)
#     * CORS / Cross-Origin Resource Sharing (no Wapiti 3.3.2 definition class)
# - INTENTIONALLY EXCLUDED despite Wapiti refs:
#     * credentials (Weak credentials): cites CWE-798 (Allowed-with-Review: Hard-coded
#       Credentials) & CWE-521; black-box DAST cannot distinguish hard-coded creds from
#       default/weak user passwords.
#     * resource_consumption: cites CWE-400 (MITRE Usage = Discouraged Class) & CWE-405.
# - ALL header, CSP, SSL, buster, fingerprint, subdomain/NS takeover, HTML injection,
#   internal error, and redirect-consistency classes have NO CWE in Wapiti 3.3.2 and
#   remain UNMAPPED (None). ZERO CVSS scores or vectors are defined here.
WAPITI_CWE_REVIEW_NOTES: Dict[str, str] = {
    "CWE-22": (
        "MITRE MappingNotes.Usage=Allowed-with-Review: Reviewed and justified for Wapiti "
        "mod_file ('Path Traversal') because Wapiti actively injects '../' path traversal "
        "payloads and verifies local file content disclosure outside the web root."
    ),
    "CWE-91": (
        "MITRE MappingNotes.Usage=Allowed-with-Review: Explicitly cited by Wapiti 3.3.2 "
        "`wapitiCore.definitions.xpath` ('XPATH Injection'); analysts should note MITRE "
        "also defines the more specific child CWE-643 for XPath Injection."
    ),
}

WAPITI_OFFICIAL_CATEGORY_CWE_MAP: Dict[str, List[str]] = {
    # Active DAST Injection & Server-Side Classes (all verified in Wapiti 3.3.2 cls.references())
    "sql injection": ["CWE-89"],
    "blind sql injection": ["CWE-89"],
    "cross site scripting": ["CWE-79"],
    "reflected cross site scripting": ["CWE-79"],
    "stored cross site scripting": ["CWE-79"],
    "permanent xss": ["CWE-79"],
    "command execution": ["CWE-78"],
    "commands execution": ["CWE-78"],
    "path traversal": ["CWE-22"],
    "file handling": ["CWE-22"],
    "server side request forgery": ["CWE-918"],
    "crlf": ["CWE-93"],
    "crlf injection": ["CWE-93"],
    "ldap injection": ["CWE-90"],
    "xpath injection": ["CWE-91"],
    "xml external entity": ["CWE-611"],
    "xxe": ["CWE-611"],
    "cross site request forgery": ["CWE-352"],
    "open redirect": ["CWE-601"],
    "unrestricted file upload": ["CWE-434"],
    # Verified Configuration / Disclosure Classes explicitly citing CWE in Wapiti 3.3.2
    "cleartext submission of password": ["CWE-319"],
    "backup file": ["CWE-530"],
    "htaccess bypass": ["CWE-538"],
    "information disclosure - full path": ["CWE-209"],
    "stack trace disclosure": ["CWE-209", "CWE-550"],
    "cve-2024-55591": ["CWE-288"],
}

# Exact Wapiti 3.3.2 module name -> CWE list ONLY when module tests a verified CWE-cited definition
WAPITI_OFFICIAL_MODULE_CWE_MAP: Dict[str, List[str]] = {
    "sql": ["CWE-89"],
    "timesql": ["CWE-89"],
    "blindsql": ["CWE-89"],
    "reflected_xss": ["CWE-79"],
    "stored_xss": ["CWE-79"],
    "xss": ["CWE-79"],
    "permanentxss": ["CWE-79"],
    "exec": ["CWE-78"],
    "file": ["CWE-22"],
    "ssrf": ["CWE-918"],
    "crlf": ["CWE-93"],
    "ldapi": ["CWE-90"],
    "ldap": ["CWE-90"],
    "xpath": ["CWE-91"],
    "xxe": ["CWE-611"],
    "csrf": ["CWE-352"],
    "redirect": ["CWE-601"],
    "unrestricted_upload": ["CWE-434"],
    "cleartext_password_submission": ["CWE-319"],
    "unsecure_password": ["CWE-319"],
    "backup": ["CWE-530"],
    "htaccess": ["CWE-538"],
    "information_disclosure": ["CWE-209"],
    "stacktrace_disclosure": ["CWE-209", "CWE-550"],
    "cve_2024_55591": ["CWE-288"],
}


def match_wapiti_official_cwe(
    vuln_category: Optional[str],
    module_name: Optional[str] = None,
    raw_references: Any = None,
) -> Optional[Dict[str, Any]]:
    """
    Matches a Wapiti 3.3.2 finding strictly by:
      1. Exact official Wapiti 3.3.2 definition category name (`cls.name()`),
      2. Single-purpose Wapiti 3.3.2 module identifier, OR
      3. Explicit `https://cwe.mitre.org/data/definitions/NNN.html` references emitted
         in Wapiti's own structured output (excluding Prohibited/Discouraged CWEs).

    Returns None for header/cookie/CSP/SSL/fingerprint/ambiguous findings where Wapiti
    3.3.2 cites no verified CWE so no unsupported CWE is ever fabricated.
    Never returns CVSS scores or vectors.
    """
    cat_key = str(vuln_category or "").strip().lower()
    mod_key = str(module_name or "").strip().lower()

    cwes: List[str] = list(WAPITI_OFFICIAL_CATEGORY_CWE_MAP.get(cat_key) or [])
    matched_by = "wapiti_332_official_definition" if cwes else None

    if not cwes and mod_key:
        cwes = list(WAPITI_OFFICIAL_MODULE_CWE_MAP.get(mod_key) or [])
        if cwes:
            matched_by = "wapiti_332_official_module"

    if not cwes and raw_references:
        ref_cwes = extract_verified_cwe_refs_from_urls(raw_references, skip_discouraged_or_prohibited=True)
        if ref_cwes:
            cwes = ref_cwes
            matched_by = "wapiti_structured_cwe_reference"

    if not cwes:
        return None

    review_notes = [WAPITI_CWE_REVIEW_NOTES[c] for c in cwes if c in WAPITI_CWE_REVIEW_NOTES]
    return {
        "cwe_id": cwes[0],
        "cwe_ids": cwes,
        "mapping_source": matched_by,
        "wapiti_reference_verified": True,
        "cwe_review_notes": review_notes,
        "cwe_metadata": get_cwe_metadata(cwes[0]),
    }


def assess_api_context(
    url: Optional[str] = None,
    tags: Optional[Iterable[str]] = None,
    is_api_asset: bool = False,
    source_rule: Optional[str] = None,
    source: Optional[str] = None,
    confirmed_api_protocol: bool = False,
) -> Dict[str, Any]:
    """
    Evaluates whether a finding belongs to a VERIFIED API context so OWASP API Security
    Top 10:2023 is NEVER forced solely from URL path strings (`/api/`, `/v1/`) or
    generic tags (`api`, `rest`).

    Verified API context requires structural confirmation:
      - `is_api_asset=True` (confirmed `Assets.is_api == True` from Kiterunner / API discovery), OR
      - `confirmed_api_protocol=True` (structured OpenAPI/Swagger/GraphQL/API confirmation), OR
      - `source` explicitly identifies an API-dedicated tool/protocol (`kiterunner`, `openapi`,
        `swagger`, `graphql`).

    If only URL path patterns or generic tags look API-like, `is_verified_api_context`
    remains `False` and `heuristic_hint_only=True` is recorded transparently without
    presenting an inferred mapping as an official OWASP API Security Top 10:2023 relation.
    """
    if is_api_asset:
        return {
            "is_verified_api_context": True,
            "context_basis": "verified_api_asset",
            "heuristic_hint_only": False,
        }

    if confirmed_api_protocol:
        return {
            "is_verified_api_context": True,
            "context_basis": "confirmed_api_protocol",
            "heuristic_hint_only": False,
        }

    src_low = str(source or "").strip().lower()
    if src_low and any(tok in src_low for tok in ("kiterunner", "openapi", "swagger", "graphql")):
        return {
            "is_verified_api_context": True,
            "context_basis": f"verified_api_source:{src_low}",
            "heuristic_hint_only": False,
        }

    # Heuristic signals ONLY — never promoted to official OWASP API 2023 classification
    hint_found = False
    tag_set = {str(t or "").strip().lower() for t in (tags or []) if str(t or "").strip()}
    if tag_set & {"api", "graphql", "rest", "openapi", "swagger", "soap", "grpc", "owasp-api"}:
        hint_found = True
    elif url and re.search(
        r"(^https?://api\.|/api(/|$|\?)|/v\d+/|/graphql(/|$|\?)|/swagger|/openapi|/rest(/|$))",
        str(url).strip().lower(),
    ):
        hint_found = True
    elif source_rule and any(
        tok in str(source_rule).strip().lower()
        for tok in ("graphql", "swagger", "openapi", "rest-api", "api-")
    ):
        hint_found = True

    return {
        "is_verified_api_context": False,
        "context_basis": None,
        "heuristic_hint_only": hint_found,
    }


def detect_api_context(
    url: Optional[str] = None,
    tags: Optional[Iterable[str]] = None,
    is_api_asset: bool = False,
    source_rule: Optional[str] = None,
    source: Optional[str] = None,
    confirmed_api_protocol: bool = False,
) -> bool:
    """
    Returns True ONLY when the finding has a structurally verified API context.
    URL path strings and generic scanner tags alone NEVER force OWASP API 2023.
    """
    return assess_api_context(
        url=url,
        tags=tags,
        is_api_asset=is_api_asset,
        source_rule=source_rule,
        source=source,
        confirmed_api_protocol=confirmed_api_protocol,
    )["is_verified_api_context"]
