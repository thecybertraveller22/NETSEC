"""
threat_intel_client.py
=======================
Standalone Threat Intelligence lookup tool for network devices.

Accepts a single "device_name version" string, queries the Threat Intel API,
and prints a single JSON object to stdout — ready to be consumed by your
Flask frontend via subprocess.

---------------------------------------------------------------------------
CLI USAGE (standalone / testing):
    python threat_intel_client.py "Cisco IOS 15.2"
    python threat_intel_client.py "Huawei VRP V200R010"
    python threat_intel_client.py "FortiGate FortiOS 7.0.1"

IMPORT USAGE (inside your Flask/NetSec code):
    from threat_intel_client import lookup_device

    result = lookup_device("Cisco IOS 15.2")
    # result is a plain dict — pass it straight to jsonify() or your template
---------------------------------------------------------------------------

OUTPUT FORMAT (always a single JSON object printed to stdout):
{
  "device": {
    "input":   "Cisco IOS 15.2",
    "product": "Cisco IOS",
    "version": "15.2"
  },
  "cvss": {
    "score":      7.8,
    "severity":   "High",
    "confidence": 0.5,
    "model":      "Heuristic"
  },
  "related_cves": [
    {
      "cve_id":     "CVE-2023-XXXX",
      "cvss_score": 9.8,
      "cwe":        "CWE-78",
      "summary":    "..."
    },
    ...
  ],
  "top_cves_detail": [
    {
      "cve_id":     "CVE-2023-XXXX",
      "cvss_score": 9.8,
      "severity":   "Critical",
      "cwe":        "CWE-78",
      "product":    "Cisco IOS",
      "exploits":   [...],
      "patches":    [...]
    },
    ...
  ],
  "recommendations": [...],
  "error": null          # populated with a message string if anything failed
}
"""

import json
import re
import sys
import os
import socket
import struct
try:
    import fcntl
except ImportError:
    fcntl = None
import requests
from typing import Optional
from requests.adapters import HTTPAdapter

try:
    from urllib3.poolmanager import PoolManager
    _URLLIB3_AVAILABLE = True
except Exception:
    PoolManager = None
    _URLLIB3_AVAILABLE = False

# ── CONFIG ─────────────────────────────────────────────────────────────────── #
API_BASE_URL = "https://barstool-barrack-audio.ngrok-free.dev"
API_KEY      = "dev-key-12345"
TIMEOUT      = 60          # seconds — PDF gen can be slow; analysis is fast
TOP_N_DETAIL = 3           # how many CVEs to fetch full exploit/patch details for
MAX_CVES     = 10          # max CVEs returned in related_cves list
SOURCE_INTERFACE = os.getenv("THREAT_INTEL_SOURCE_INTERFACE", "eth3")
# ─────────────────────────────────────────────────────────────────────────── #


def _get_interface_ip(interface_name: str) -> Optional[str]:
    if sys.platform != "linux" or not interface_name or fcntl is None:
        return None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifname = interface_name.encode("utf-8")[:15]
        request = struct.pack("256s", ifname)
        response = fcntl.ioctl(sock.fileno(), 0x8915, request)  # SIOCGIFADDR
        return socket.inet_ntoa(response[20:24])
    except Exception:
        return None
    finally:
        sock.close()


class _SourceAddressAdapter(HTTPAdapter):
    def __init__(self, source_address: str, *args, **kwargs):
        self.source_address = source_address
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        if _URLLIB3_AVAILABLE and self.source_address:
            pool_kwargs["source_address"] = (self.source_address, 0)
        self.poolmanager = PoolManager(num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)


class _Client:
    """Thin requests wrapper — internal use only."""

    def __init__(self):
        self.base = API_BASE_URL.rstrip("/")
        self.s = requests.Session()
        self.s.headers.update({
            "X-API-Key": API_KEY,
            "Content-Type": "application/json",
        })
        source_ip = _get_interface_ip(SOURCE_INTERFACE)
        if source_ip:
            self.s.mount("http://", _SourceAddressAdapter(source_ip))
            self.s.mount("https://", _SourceAddressAdapter(source_ip))

    def _get(self, path: str, **kwargs):
        r = self.s.get(f"{self.base}{path}", timeout=TIMEOUT, **kwargs)
        r.raise_for_status()
        return r.json()

    def _post(self, path: str, *, params=None, json_body=None):
        r = self.s.post(
            f"{self.base}{path}",
            params=params,
            json=json_body,
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        return r.json()

    def analyze(self, description: str) -> dict:
        return self._post("/api/v1/analyze", params={"description": description})

    def search(self, product: str, version: str) -> list:
        payload = {
            "description": f"{product} {version}",
            "product": product,
            "limit": MAX_CVES,
        }
        return self._post("/api/v1/vulnerabilities/search", json_body=payload)

    def cve_detail(self, cve_id: str) -> Optional[dict]:
        try:
            return self._get(f"/api/v1/vulnerabilities/{cve_id}")
        except requests.HTTPError as e:
            if e.response is not None and e.response.status_code == 404:
                return None
            raise


def _parse_input(device_string: str):
    """
    Split "device_name version" into (product, version).
    Everything up to the last whitespace-separated token is the product name;
    the last token is treated as the version.

    Examples:
        "Cisco IOS 15.2"           -> ("Cisco IOS",  "15.2")
        "FortiGate FortiOS 7.0.1"  -> ("FortiGate FortiOS", "7.0.1")
        "Huawei VRP"               -> ("Huawei VRP", "")
    """
    parts = device_string.strip().split()
    if len(parts) == 1:
        return parts[0], ""
    return " ".join(parts[:-1]), parts[-1]


def _normalize_product_name(product: str) -> str:
    """Collapse overly specific device banners into a product family name."""
    raw = (product or "").strip()
    if not raw:
        return raw

    lowered = raw.lower()
    if "cisco ios" in lowered:
        return "Cisco IOS"
    if "fortigate" in lowered or "fortios" in lowered:
        return "FortiGate"
    if "huawei vrp" in lowered:
        return "Huawei VRP"

    # Remove model/descriptor fragments such as "(C2691-ENTSERVICESK9-M)".
    cleaned = re.sub(r"\s*\([^)]*\)", "", raw).strip()
    # Drop trailing role words that tend to overfit searches.
    cleaned = re.sub(r"\b(?:switch|router|firewall)\b.*$", "", cleaned, flags=re.IGNORECASE).strip(" ,")
    return cleaned or raw


def _coerce_related_cves(entries):
    related = []
    for item in entries or []:
        if not isinstance(item, dict):
            continue
        cve_id = item.get("cve_id") or item.get("id")
        if not cve_id:
            continue
        related.append({
            "cve_id": cve_id,
            "cvss_score": item.get("cvss_score") or item.get("cvss"),
            "cwe": item.get("cwe", "N/A"),
            "summary": (item.get("summary") or item.get("description") or "")[:200],
        })
    return related


def _severity_from_score(score: float) -> str:
    if score >= 9.0:  return "Critical"
    if score >= 7.0:  return "High"
    if score >= 4.0:  return "Medium"
    if score > 0:     return "Low"
    return "None"


def lookup_device(device_string: str) -> dict:
    """
    Main entry point — call this from your Flask/NetSec code.

    Args:
        device_string (str): e.g. "Cisco IOS 15.2"

    Returns:
        dict — always returns a dict; check result["error"] for failures.
    """
    product, version = _parse_input(device_string)
    normalized_product = _normalize_product_name(product)
    client = _Client()

    result = {
        "device": {
            "input":   device_string,
            "product": product,
            "version": version,
        },
        "cvss":            {},
        "related_cves":    [],
        "top_cves_detail": [],
        "recommendations": [],
        "error":           None,
    }

    try:
        # ── 1. Quick AI analysis ──────────────────────────────────────────── #
        description = (
            f"{product} version {version} known vulnerabilities and security issues"
            if version else
            f"{product} known vulnerabilities and security issues"
        )
        analysis = client.analyze(description)

        cvss_raw = analysis.get("cvss", {})
        result["cvss"] = {
            "score":      cvss_raw.get("score", 0),
            "severity":   cvss_raw.get("severity", "Unknown"),
            "confidence": cvss_raw.get("confidence", 0),
            "model":      cvss_raw.get("model", "Unknown"),
        }
        result["recommendations"] = analysis.get("recommendations", [])

        # ── 2. Vulnerability search by product + version ──────────────────── #
        cves = []
        search_candidates = [product]
        if normalized_product and normalized_product != product:
            search_candidates.append(normalized_product)

        for candidate in search_candidates:
            try:
                cves = client.search(candidate, version)
            except Exception:
                cves = []
            if cves:
                break

        if not cves:
            cves = _coerce_related_cves(analysis.get("related_vulnerabilities", []))

        result["related_cves"] = [
            {
                "cve_id":     v.get("cve_id", "N/A"),
                "cvss_score": v.get("cvss_score"),
                "cwe":        v.get("cwe", "N/A"),
                "summary":    (v.get("description") or "")[:200],
            }
            for v in cves
        ]

        # ── 3. Full detail (exploits + patches) for top N CVEs ───────────── #
        top_cves = sorted(
            cves,
            key=lambda x: x.get("cvss_score") or 0,
            reverse=True,
        )[:TOP_N_DETAIL]

        for cve in top_cves:
            cve_id  = cve.get("cve_id")
            detail  = client.cve_detail(cve_id) if cve_id else None
            score   = (detail or cve).get("cvss_score") or 0

            result["top_cves_detail"].append({
                "cve_id":     cve_id,
                "cvss_score": score,
                "severity":   _severity_from_score(score),
                "cwe":        (detail or cve).get("cwe", "N/A"),
                "product":    (detail or cve).get("product") or (detail or cve).get("productname", "N/A"),
                "exploits":   (detail or {}).get("exploits", []),
                "patches":    (detail or {}).get("patches", []),
            })

    except requests.exceptions.ConnectionError:
        result["error"] = f"Cannot reach API at {API_BASE_URL} — check the ngrok tunnel."
    except requests.exceptions.Timeout:
        result["error"] = "Request timed out. Try again or increase TIMEOUT."
    except requests.exceptions.HTTPError as e:
        result["error"] = f"API returned HTTP {e.response.status_code}: {e.response.text[:200]}"
    except Exception as e:
        result["error"] = f"Unexpected error: {type(e).__name__}: {e}"

    return result


# ── CLI entry point ──────────────────────────────────────────────────────── #

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(
            json.dumps({
                "error": (
                    'Usage: python threat_intel_client.py "Device Name Version"\n'
                    'e.g.   python threat_intel_client.py "Cisco IOS 15.2"'
                )
            }),
            file=sys.stderr,
        )
        sys.exit(1)

    device_input = " ".join(sys.argv[1:])   # supports quoted or unquoted input
    output = lookup_device(device_input)
    print(json.dumps(output, indent=2, default=str))