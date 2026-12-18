"""Known-vulnerable NuGet packages via the OSV.dev API (opt-in: needs network access)."""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"


@dataclass
class PackageRef:
    name: str
    version: str
    path: str
    line: int
    snippet: str


def _post(url: str, payload: dict, timeout: float) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https endpoint
        return json.loads(r.read())


def _get(url: str, timeout: float) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310
        return json.loads(r.read())


def query_osv(refs: list[PackageRef], timeout: float = 20.0, post=_post, get=_get) -> dict[tuple[str, str], list[dict]]:
    """Return {(name, version): [{"id", "summary", "aliases", "severity"}]} for vulnerable refs."""
    unique = sorted({(r.name, r.version) for r in refs})
    out: dict[tuple[str, str], list[dict]] = {}
    for i in range(0, len(unique), 500):
        chunk = unique[i : i + 500]
        payload = {"queries": [{"package": {"ecosystem": "NuGet", "name": n}, "version": v} for n, v in chunk]}
        res = post(OSV_BATCH, payload, timeout)
        for (n, v), result in zip(chunk, res.get("results", []), strict=False):
            vulns = result.get("vulns") or []
            if vulns:
                out[(n, v)] = [{"id": x["id"]} for x in vulns]
    details: dict[str, dict] = {}
    for vulns in out.values():
        for vuln in vulns:
            vid = vuln["id"]
            if vid not in details:
                try:
                    d = get(OSV_VULN.format(vid), timeout)
                except Exception:  # noqa: BLE001 - detail lookup is best effort
                    d = {}
                details[vid] = d
            d = details[vid]
            vuln["summary"] = d.get("summary", "")
            vuln["aliases"] = [a for a in d.get("aliases", []) if a.startswith("CVE-")]
    return out
