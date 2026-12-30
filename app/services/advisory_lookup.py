"""Zero-fabrication CWE & CVE advisory lookup (MITRE CWE API v1, NVD API 2.0, OSV.dev v1)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional

import requests

MITRE_CWE_URL = "https://cwe-api.mitre.org/api/v1/cwe/weakness/{cwe_num}"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

CWE_ID_RE = re.compile(r"^CWE-([1-9]\d*)$", re.IGNORECASE)
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

USER_AGENT = "foss-cherub/1.0"
MITRE_TTL_DAYS = 90
NVD_TTL_DAYS = 14
OSV_TTL_HOURS = 24

_GLOSSARY_PATH = Path(__file__).resolve().parents[2] / "crag" / "data" / "cwe_glossary.json"
_LAST_NVD_REQUEST = 0.0


@dataclass(frozen=True)
class ExampleCVE:
    """Public real-world CVE example for a weakness class (NOT a claim about user code)."""

    cve_id: str
    description: str
    url: str
    source: str


@dataclass
class CWEInfo:
    """Weakness class reference combining bundled plain-English guidance and official MITRE/NVD data."""

    cwe_id: str
    name: str
    plain_title: str
    one_line_summary: str
    why_not_to_use: str
    safe_pattern: str
    mitigations: List[str] = field(default_factory=list)
    example_cves: List[ExampleCVE] = field(default_factory=list)
    source: str = "bundled_glossary"
    url: str = ""


@dataclass(frozen=True)
class PackageAdvisory:
    """Real vulnerability advisory matched to an exact package ecosystem and version via OSV.dev."""

    id: str
    aliases: List[str]
    summary: str
    fixed_versions: List[str]
    url: str


def _load_bundled_glossary() -> Dict[str, Dict[str, str]]:
    try:
        data = json.loads(_GLOSSARY_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


_BUNDLED_GLOSSARY = _load_bundled_glossary()


def normalize_cwe_id(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    cleaned = str(raw).strip().upper().split(":")[0].strip()
    match = CWE_ID_RE.fullmatch(cleaned)
    return f"CWE-{match.group(1)}" if match else None


def is_valid_cve_id(raw: Optional[str]) -> bool:
    return bool(raw and CVE_ID_RE.fullmatch(str(raw).strip()))


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AdvisoryLookupService:
    """Read-through cached lookup against official MITRE CWE, NIST NVD, and OSV.dev APIs."""

    def __init__(
        self,
        db: Optional[Any] = None,
        *,
        enable_network: bool = True,
        timeout: float = 6.0,
        nvd_api_key: Optional[str] = None,
    ):
        self.db = db
        self.enable_network = enable_network
        self.timeout = timeout
        self.nvd_api_key = nvd_api_key if nvd_api_key is not None else os.getenv("FOSS_CHERUB_NVD_API_KEY", "").strip()

    def _cache_get(self, source: str, cache_key: str) -> Optional[Dict[str, Any]]:
        if self.db is None or not hasattr(self.db, "get_advisory_cache"):
            return None
        try:
            row = self.db.get_advisory_cache(source, cache_key)
            if not row:
                return None
            expires_raw = row.get("expires_at")
            if expires_raw:
                expires = datetime.fromisoformat(str(expires_raw).replace("Z", "+00:00"))
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=timezone.utc)
                if expires <= _utcnow():
                    return None
            payload = row.get("payload_json")
            return json.loads(payload) if isinstance(payload, str) else None
        except Exception:
            return None

    def _cache_put(self, source: str, cache_key: str, payload: Dict[str, Any], ttl: timedelta) -> None:
        if self.db is None or not hasattr(self.db, "put_advisory_cache"):
            return
        try:
            now = _utcnow()
            self.db.put_advisory_cache(
                source=source,
                cache_key=cache_key,
                payload_json=json.dumps(payload),
                fetched_at=now.isoformat(),
                expires_at=(now + ttl).isoformat(),
            )
        except Exception:
            pass

    def get_cwe_info(self, raw_cwe_id: Optional[str], *, fetch_examples: bool = True) -> Optional[CWEInfo]:
        """Return grounded CWE info (bundled glossary + optional MITRE/NVD enrichment)."""
        cwe_id = normalize_cwe_id(raw_cwe_id)
        if not cwe_id:
            return None
        cwe_num = cwe_id.split("-", 1)[1]
        entry = _BUNDLED_GLOSSARY.get(cwe_id, {})
        info = CWEInfo(
            cwe_id=cwe_id,
            name=entry.get("name", cwe_id),
            plain_title=entry.get("plain_title", entry.get("name", cwe_id)),
            one_line_summary=entry.get("one_line_summary", "Potential security weakness pattern detected."),
            why_not_to_use=entry.get("why_not_to_use", "This pattern can expose your software to attackers."),
            safe_pattern=entry.get("safe_pattern", "Validate untrusted input and follow safe library defaults."),
            source="bundled_glossary",
            url=f"https://cwe.mitre.org/data/definitions/{cwe_num}.html",
        )

        mitre = self._fetch_mitre_cwe(cwe_num)
        if mitre:
            info.name = str(mitre.get("Name") or info.name)
            if not entry:
                desc = str(mitre.get("Description") or "").strip()
                if desc:
                    info.one_line_summary = desc[:180]
                    info.why_not_to_use = desc
            raw_mits = (mitre.get("PotentialMitigations") or {})
            mits_list = raw_mits.get("Mitigation") if isinstance(raw_mits, dict) else raw_mits
            if isinstance(mits_list, list):
                info.mitigations = [
                    str(m.get("Description", "")).strip()
                    for m in mits_list[:4]
                    if isinstance(m, dict) and str(m.get("Description", "")).strip()
                ]
            raw_examples = (mitre.get("ObservedExamples") or {})
            ex_list = raw_examples.get("ObservedExample") if isinstance(raw_examples, dict) else raw_examples
            if isinstance(ex_list, list):
                for ex in ex_list:
                    if not isinstance(ex, dict):
                        continue
                    ref = str(ex.get("Reference", "")).strip()
                    if is_valid_cve_id(ref):
                        info.example_cves.append(
                            ExampleCVE(
                                cve_id=ref.upper(),
                                description=str(ex.get("Description", "")).strip()[:240],
                                url=str(ex.get("Link") or f"https://nvd.nist.gov/vuln/detail/{ref.upper()}"),
                                source="MITRE CWE",
                            )
                        )
                    if len(info.example_cves) >= 3:
                        break
            info.source = "mitre_cwe_api"

        if fetch_examples and len(info.example_cves) < 3:
            nvd_examples = self._fetch_nvd_examples(cwe_id, limit=3 - len(info.example_cves))
            seen = {ex.cve_id for ex in info.example_cves}
            for ex in nvd_examples:
                if ex.cve_id not in seen:
                    seen.add(ex.cve_id)
                    info.example_cves.append(ex)

        return info

    def _fetch_mitre_cwe(self, cwe_num: str) -> Optional[Dict[str, Any]]:
        cached = self._cache_get("mitre_cwe", cwe_num)
        if cached is not None:
            return cached
        if not self.enable_network:
            return None
        try:
            resp = requests.get(
                MITRE_CWE_URL.format(cwe_num=cwe_num),
                headers={"User-Agent": USER_AGENT},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            weaknesses = data.get("Weaknesses") if isinstance(data, dict) else None
            if isinstance(weaknesses, list) and weaknesses and isinstance(weaknesses[0], dict):
                self._cache_put("mitre_cwe", cwe_num, weaknesses[0], timedelta(days=MITRE_TTL_DAYS))
                return weaknesses[0]
        except Exception:
            return None
        return None

    def _fetch_nvd_examples(self, cwe_id: str, *, limit: int = 3) -> List[ExampleCVE]:
        global _LAST_NVD_REQUEST
        cached = self._cache_get("nvd_cwe_examples", cwe_id)
        if cached is not None and isinstance(cached.get("examples"), list):
            return [
                ExampleCVE(
                    cve_id=item["cve_id"],
                    description=item.get("description", ""),
                    url=item.get("url", ""),
                    source=item.get("source", "NIST NVD"),
                )
                for item in cached["examples"][:limit]
                if is_valid_cve_id(item.get("cve_id"))
            ]
        if not self.enable_network:
            return []
        min_gap = 0.65 if self.nvd_api_key else 6.1
        elapsed = time.monotonic() - _LAST_NVD_REQUEST
        if _LAST_NVD_REQUEST > 0 and elapsed < min_gap:
            return []
        headers = {"User-Agent": USER_AGENT}
        if self.nvd_api_key:
            headers["apiKey"] = self.nvd_api_key
        try:
            _LAST_NVD_REQUEST = time.monotonic()
            resp = requests.get(
                NVD_CVE_URL,
                params={"cweId": cwe_id, "resultsPerPage": max(1, min(limit, 5))},
                headers=headers,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            vulns = data.get("vulnerabilities") or []
            examples: List[ExampleCVE] = []
            for item in vulns:
                cve = item.get("cve") if isinstance(item, dict) else None
                if not isinstance(cve, dict):
                    continue
                cve_id = str(cve.get("id", "")).strip().upper()
                if not is_valid_cve_id(cve_id):
                    continue
                descs = cve.get("descriptions") or []
                en_desc = next(
                    (d.get("value", "") for d in descs if isinstance(d, dict) and d.get("lang") == "en"),
                    "",
                )
                examples.append(
                    ExampleCVE(
                        cve_id=cve_id,
                        description=str(en_desc).strip()[:240],
                        url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        source="NIST NVD",
                    )
                )
            self._cache_put(
                "nvd_cwe_examples",
                cwe_id,
                {"examples": [asdict(ex) for ex in examples]},
                timedelta(days=NVD_TTL_DAYS),
            )
            return examples[:limit]
        except Exception:
            return []

    def query_osv_batch(self, packages: List[Dict[str, str]]) -> Dict[str, List[PackageAdvisory]]:
        """Query OSV.dev ``querybatch`` for exact package ecosystem+name+version CVEs."""
        if not packages or not self.enable_network:
            return {}
        queries = []
        keys = []
        for pkg in packages:
            eco = str(pkg.get("ecosystem", "")).strip()
            name = str(pkg.get("name", "")).strip()
            version = str(pkg.get("version", "")).strip()
            if eco and name and version:
                queries.append({"package": {"ecosystem": eco, "name": name}, "version": version})
                keys.append(f"{eco}:{name}@{version}")
        if not queries:
            return {}
        results_map: Dict[str, List[PackageAdvisory]] = {}
        try:
            resp = requests.post(
                OSV_QUERY_BATCH_URL,
                json={"queries": queries},
                headers={"User-Agent": USER_AGENT},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            batch = (resp.json() or {}).get("results") or []
            for key, entry in zip(keys, batch):
                vulns = (entry or {}).get("vulns") or []
                advisories: List[PackageAdvisory] = []
                for v in vulns[:5]:
                    vid = str(v.get("id", "")).strip()
                    if not vid:
                        continue
                    detail = self._fetch_osv_vuln(vid)
                    if detail is None:
                        continue
                    advisories.append(detail)
                if advisories:
                    results_map[key] = advisories
        except Exception:
            return {}
        return results_map

    def _fetch_osv_vuln(self, vuln_id: str) -> Optional[PackageAdvisory]:
        cached = self._cache_get("osv_vuln", vuln_id)
        if cached is not None:
            return PackageAdvisory(**cached)
        if not self.enable_network:
            return None
        try:
            resp = requests.get(
                OSV_VULN_URL.format(vuln_id=vuln_id),
                headers={"User-Agent": USER_AGENT},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json() or {}
            fixed_versions: List[str] = []
            for aff in data.get("affected") or []:
                for rng in (aff or {}).get("ranges") or []:
                    for evt in (rng or {}).get("events") or []:
                        if isinstance(evt, dict) and evt.get("fixed"):
                            fixed_versions.append(str(evt["fixed"]))
            adv = PackageAdvisory(
                id=vuln_id,
                aliases=[str(a) for a in (data.get("aliases") or []) if is_valid_cve_id(a) or str(a).startswith("GHSA-")],
                summary=str(data.get("summary") or data.get("details") or "").strip()[:240],
                fixed_versions=sorted(set(fixed_versions)),
                url=f"https://osv.dev/vulnerability/{vuln_id}",
            )
            self._cache_put("osv_vuln", vuln_id, asdict(adv), timedelta(hours=OSV_TTL_HOURS))
            return adv
        except Exception:
            return None


__all__ = [
    "AdvisoryLookupService",
    "CWEInfo",
    "ExampleCVE",
    "PackageAdvisory",
    "is_valid_cve_id",
    "normalize_cwe_id",
]
