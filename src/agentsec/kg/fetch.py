"""Download the knowledge sources into data/sources/.

Every source is listed once here with its URL. A manifest records the SHA-256 and download time,
so a build can always say which version of each source it used.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from agentsec.paths import SOURCES

GH = "https://raw.githubusercontent.com"
ME = f"{GH}/center-for-threat-informed-defense/mappings-explorer/main/mappings"
HF = "https://huggingface.co/datasets/s0u9ata/security-kg/resolve/main/data"


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    path: str  # relative to data/sources
    licence: str


SOURCES_LIST: list[Source] = [
    Source("attack", f"{GH}/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
           "attack/enterprise-attack.json", "MITRE ATT&CK terms of use (royalty-free)"),
    Source("kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
           "kev/known_exploited_vulnerabilities.json", "Public domain (US Gov)"),
    Source("prowler_pci", f"{GH}/prowler-cloud/prowler/master/prowler/compliance/aws/pci_4.0_aws.json",
           "prowler/pci_4.0_aws.json", "Apache-2.0"),
    Source("prowler_dora", f"{GH}/prowler-cloud/prowler/master/prowler/compliance/dora_2022_2554.json",
           "prowler/dora_2022_2554.json", "Apache-2.0"),
    Source("me_aws", f"{ME}/aws/attack-19.1/aws-11.06.2026/enterprise/aws-11.06.2026_attack-19.1-enterprise.json",
           "mappings_explorer/aws.json", "Apache-2.0"),
    Source("me_kev", f"{ME}/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json",
           "mappings_explorer/kev.json", "Apache-2.0"),
    Source("me_cri", f"{ME}/cri_profile/attack-16.1/cri_profile-v2.1/enterprise/"
           "cri_profile-v2.1_attack-16.1-enterprise.json", "mappings_explorer/cri_profile.json", "Apache-2.0"),
    Source("me_nist", f"{ME}/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/"
           "nist_800_53-rev5_attack-16.1-enterprise.json", "mappings_explorer/nist_800_53.json", "Apache-2.0"),
    # security-kg subset. ENGAGE, ExploitDB and LOLBAS are deliberately excluded (licence terms).
    Source("skg_cwe", f"{HF}/cwe.parquet", "securitykg/cwe.parquet", "MITRE CWE terms of use"),
    Source("skg_capec", f"{HF}/capec.parquet", "securitykg/capec.parquet", "MITRE CAPEC terms of use"),
]


def fetch_all(force: bool = False, log=print) -> dict:
    manifest_path = SOURCES / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    with httpx.Client(timeout=120, follow_redirects=True) as client:
        for src in SOURCES_LIST:
            dest: Path = SOURCES / src.path
            if dest.exists() and not force:
                log(f"  {src.name:13} cached")
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            resp = client.get(src.url)
            resp.raise_for_status()
            dest.write_bytes(resp.content)
            manifest[src.name] = {
                "url": src.url,
                "path": src.path,
                "licence": src.licence,
                "sha256": hashlib.sha256(resp.content).hexdigest(),
                "bytes": len(resp.content),
                "fetched_at": datetime.now(UTC).isoformat(timespec="seconds"),
            }
            log(f"  {src.name:13} {len(resp.content) / 1e6:6.1f} MB")
        sh_dir = SOURCES / "securityhub"
        if force or not (sh_dir / "pci-standard.md").exists():
            from agentsec.kg import securityhub

            n = securityhub.fetch(sh_dir, client, log=log)
            manifest["securityhub"] = {"url": securityhub.DOCS, "path": "securityhub/", "pages": n,
                                       "licence": "AWS documentation (cite, do not redistribute)",
                                       "fetched_at": datetime.now(UTC).isoformat(timespec="seconds")}
        else:
            log("  securityhub   cached")
    manifest_path.write_text(json.dumps(manifest, indent=2))
    return manifest
