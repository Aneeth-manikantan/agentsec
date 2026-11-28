# Knowledge Graph Feasibility Check

*Run on 27 November 2026 against live data. Scripts are in `scripts/`, downloaded data in `data/`.*

## 1. Verdict

**Building the knowledge graph is feasible.** The IDs line up across sources, all the sources we need are downloadable, and the data is small enough to query on a laptop without a graph database.

**There is no single existing graph that holds everything.** The best base is **security-kg** (24 security sources, rebuilt weekly, Apache 2.0). It has no fintech compliance at all: no PCI DSS, DORA or SOC 2. We add that layer ourselves.

**The biggest finding is about compliance.** The obvious chain, attack technique → NIST control → PCI DSS, is technically possible but useless: every attack technique ends up linked to about 300–400 PCI DSS test items across nearly all of PCI DSS. The precise link is **scanner check → PCI DSS requirement** (Prowler), and that one has gaps we must fill ourselves.

## 2. Existing All-in-One Graphs

| Graph | Covers | Fintech compliance | Freshness | Licence | Verdict |
| --- | --- | --- | --- | --- | --- |
| **security-kg** (S0UGATA) | ATT&CK, CAPEC, CWE, CVE, CPE, D3FEND, ATLAS, CAR, ENGAGE, F3 (fraud), EPSS, KEV, Vulnrichment, GHSA, OSV, EUVD, Sigma, ExploitDB, MISP, LOLBAS, LOLDrivers, Atomic Red Team, Nuclei, NIST 800-53 (via Mappings Explorer) | None | Rebuilt weekly. Last data 23 Nov 2026 | Apache 2.0 code. Per-source licences listed | **Best base.** Parquet triples, queried with DuckDB |
| **cybersec-kg** (samyama-ai) | OSV, NVD, KEV, EPSS, CWE, CAPEC, ATT&CK, D3FEND, Sigma, NIST CSF 2.0, NIST 800-53 | None (NIST only) | Updated 16 Nov 2026 | Apache 2.0 | Tied to its own graph engine (Samyama), 0 stars, very new. Not a safe foundation |
| **BRON** (MIT) | ATT&CK, CAPEC, CWE, CVE, CPE, D3FEND | None | Last code push Nov 2025, a year old | MIT | Superseded by security-kg for our purposes |

**Licence caution for security-kg.** Some of its sources are not fit for a commercial product: ENGAGE (the website terms restrict use to internal or non-commercial purposes), ExploitDB (GPLv2+) and LOLBAS (GPL-3.0). Load only the sources we need.

## 3. What Was Downloaded

| Source | Version found | Size | Notes |
| --- | --- | --- | --- |
| ATT&CK Enterprise (STIX 2.1) | **v20.1**, 5 Nov 2026 | 55 MB | 706 active techniques. 104 apply to IaaS (cloud) |
| D3FEND ontology (JSON-LD) | 1.6.0, 31 Aug 2026 | 4.8 MB | 7,688 nodes |
| NIST 800-53 rev 5 (OSCAL) | 5.2.0, 22 Oct 2026 | 10 MB | 324 controls, 872 enhancements |
| CISA KEV | 27 Nov 2026 (today) | 1.9 MB | 1,808 actively exploited CVEs |
| Prowler: PCI DSS 4.0, NIST 800-53, SOC 2 (AWS), DORA | Current `master` | ~1.1 MB | PCI DSS file is `prowler/compliance/aws/pci_4.0_aws.json` |
| Mappings Explorer: NIST 800-53 → ATT&CK | Built on ATT&CK 16.1 | 2 MB | 5,410 mappings |
| Mappings Explorer: **AWS services → ATT&CK** | Built on ATT&CK **19.1**, 6 Nov 2026 | 0.6 MB | 531 mappings (for example S3, IAM, GuardDuty) |
| Mappings Explorer: **KEV CVEs → ATT&CK** | Built on ATT&CK 16.1, July 2025 | 1.2 MB | 1,183 mappings |
| Mappings Explorer: **CRI Profile → ATT&CK** | v2.1, ATT&CK 16.1 | 1.5 MB | 2,152 mappings. The CRI Profile is a cybersecurity framework built for the financial sector |
| security-kg (selected Parquet files) | 23 Nov 2026 | ~5 MB | ATT&CK, CAPEC, CWE, D3FEND, KEV, NIST 800-53 |
| OSV + EPSS | Live API queries | — | 4 sample packages |

**New finds during this check:**
- the **AWS service → ATT&CK** mapping, which tells us which AWS features protect against or detect which techniques
- the **CRI Profile** mapping, a financial-sector framework that fits the fintech niche

## 4. Do the IDs Line Up?

### 4.1 ATT&CK technique IDs

ATT&CK is now at v20.1, but most mappings were built on older versions. IDs from those versions have since been revoked (replaced), so they need to be remapped.

| Source | Built on | Unique technique IDs | Still active | Revoked |
| --- | --- | --- | --- | --- |
| Mappings Explorer: AWS | 19.1 | 228 | 228 | 0 |
| Mappings Explorer: NIST 800-53 | 16.1 | 566 | 549 | 16 (1 unknown) |
| Mappings Explorer: KEV | 16.1 | 155 | 152 | 3 |
| Mappings Explorer: CRI Profile | 16.1 | 430 | 416 | 14 |
| security-kg NIST triples | 16.1 | 384 | 370 | 13 (1 deprecated) |

**Fix:** ATT&CK publishes a "revoked-by" link for each replaced ID. For example, `T1562.008` (disable cloud logs) is now `T1685.002`. Remapping through these links solves the drift.

**Coverage gap:** 21 of the 104 current cloud techniques have no NIST 800-53 mapping. Examples: `T1069.003` (Cloud Groups discovery), `T1496` (Resource Hijacking), `T1213.006` (Databases).

**D3FEND** contains 1,557 attack IDs, but many come from other catalogues: ATT&CK ICS (`T0…`), ATLAS (`AML.…`), and space-systems IDs (`EX-`, `IA-` and so on). Its Enterprise IDs match ATT&CK. Its NIST 800-53 mapping is not in the main ontology file and needs a separate download (not done yet).

### 4.2 NIST 800-53 control IDs

Each source writes control IDs differently: OSCAL uses `ac-2.1`, Mappings Explorer uses `AC-02`, and Prowler uses `ac_2_1` or `ac_17_b`. After normalising them to one format:

- Mappings Explorer: 109 of 109 controls match the official catalogue
- Prowler: 203 of 206 match. The remaining 3 are minor Prowler oddities

**The IDs line up once normalised.** This is solvable with a small normalisation function.

## 5. Does the Compliance Chain Work?

### Route 1: Attack technique → NIST 800-53 → Prowler check → PCI DSS

| Attack technique | NIST controls | Prowler checks | PCI DSS test items reached |
| --- | --- | --- | --- |
| T1530 Data from Cloud Storage | 32 | 89 | 426 |
| T1078.004 Valid Cloud Accounts | 24 | 80 | 374 |
| T1098.001 Additional Cloud Credentials | 15 | 76 | 393 |
| T1552.005 Instance Metadata API | 14 | 77 | 401 |
| T1562.008 Disable Cloud Logs (revoked → T1685.002) | 7 | 53 | 302 |

**Verdict: technically connected, practically useless.** Generic controls like AC-2 (account management) and AC-3 (access enforcement) link to nearly everything. Every attack lands on almost all 12 PCI DSS requirements. An auditor can't use "this attack violates 400 test items." Use this route for **context only**, never as evidence.

### Route 2: Prowler check → PCI DSS (direct)

| Prowler check | PCI DSS test items | PCI requirements | DORA article |
| --- | --- | --- | --- |
| `s3_bucket_public_access` | 23 | 1, 3, 10, A1, A3 | Art. 9 |
| `cloudtrail_multi_region_enabled` | 13 | 5, 10, A1 | Art. 17 |
| `ec2_instance_imdsv2_enabled` | 1 | 8 | Art. 9 |
| `iam_policy_allows_privilege_escalation` | **0** | — | Art. 30 |
| `iam_aws_attached_policy_no_administrative_privileges` | **0** | — | Art. 30 |

**Verdict: precise, but with gaps exactly where attacks happen.** The two checks most central to cloud attack paths, privilege escalation and admin policies, have no PCI DSS mapping in Prowler. PCI requirement 7 (restricting access) only maps to 23 checks. We need a **small curated mapping of our own** for the gaps. Agents can propose it, and a human reviews it.

**Coverage numbers:**

| | |
| --- | --- |
| Prowler checks mapped to PCI DSS 4.0 | 208 (1,507 of 1,679 PCI test items have at least one check) |
| Checks mapped to both PCI DSS and NIST 800-53 | 64 |
| Checks mapped to DORA | 542 |
| Checks mapped to SOC 2 | 171 |

### DORA

Prowler maps DORA **only at article level**: 18 articles, with Article 9 alone linked to 146 checks. That's fine for "which article is relevant", too coarse for precise evidence. DORA evidence will lean on our own mapping or on the technical detail in RTS 2024/1774.

## 6. Does the Dependency Chain Work?

We tested 4 packages: Log4j 2.14.1 (Maven), Guzzle 7.4.0 (PHP), lodash 4.17.15 (npm) and requests 2.25.0 (Python).

| Step | Result |
| --- | --- |
| Package + version → OSV advisories | **Works.** Every package returned advisories with fixed versions |
| Advisory → CVE | **Works**, but the same CVE appears under several advisory IDs (for example a GHSA and a PYSEC ID). We must de-duplicate by CVE |
| CVE → EPSS | **Works.** 31 of 31 CVEs had a score dated today |
| CVE → KEV | **Works.** 2 of 31 were in KEV (Log4Shell CVE-2021-44228 and CVE-2021-45046) |
| CVE → ATT&CK technique | **Only for KEV CVEs.** Mappings Explorer covers 419 of 1,808 KEV entries. The other 29 CVEs had no technique link |

**Finding:** the PHP library Guzzle 7.4.0 had **many 2026 CVEs** (for example CVE-2026-67354 and CVE-2026-69246). This supports the concern that AI is finding library bugs faster.

**Gap:** for most CVEs, the link to an attack technique has to come from the chain CVE → CWE → CAPEC → ATT&CK (available in security-kg, not tested yet) or from the agent's own judgement.

## 7. Size and Storage

Everything we need, except the full CVE and CPE tables, is under 100 MB. security-kg's full combined graph is 302 MB, and its CVE and CPE tables are 115 MB and 78 MB.

**Recommendation:** Parquet files queried with **DuckDB**, no graph database for the MVP. security-kg shows that multi-hop graph queries work this way.

## 8. Recommended Design

1. **Base layer:** security-kg, loading only the sources we need and are allowed to use commercially.
2. **Our own layers on top:**
   - Prowler checks → PCI DSS 4.0 / NIST 800-53 / SOC 2 / DORA (**the main compliance link**)
   - Mappings Explorer: AWS services → ATT&CK, KEV → ATT&CK, CRI Profile → ATT&CK
   - ATT&CK revoked-by remapping, so old mappings point to current IDs
   - A normalisation function for control IDs
3. **Compliance evidence comes from Route 2** (deterministic check → requirement). Route 1 is context only.
4. **A curated gap mapping** for attack-relevant checks with no PCI DSS link (privilege escalation, admin policies, and so on), proposed by agents and reviewed by a human.

## 9. Not Tested Yet

- security-kg's CVE → CWE → CAPEC → ATT&CK chain, and how many CVEs it covers
- D3FEND's separate NIST 800-53 mapping file
- Whether the CRI Profile has published links to DORA or PCI DSS
- Reachability (does the code call the vulnerable function). That's a code-analysis problem, not a knowledge-graph one
- The licence fine print for each security-kg source we plan to keep

## 10. Reproduce

```bash
cd feasibility
uv venv .venv && uv pip install --python .venv/bin/python duckdb
.venv/bin/python -I scripts/inspect_sources.py data
.venv/bin/python -I scripts/test_joins.py data
.venv/bin/python -I scripts/test_dependency_chain.py data
```

## Sources

- [security-kg on GitHub](https://github.com/S0UGATA/security-kg) and [on Hugging Face](https://huggingface.co/datasets/s0u9ata/security-kg)
- [cybersec-kg on GitHub](https://github.com/samyama-ai/cybersec-kg)
- [BRON on GitHub](https://github.com/ALFA-Group/BRON)
- [Mappings Explorer on GitHub](https://github.com/center-for-threat-informed-defense/mappings-explorer)
- [Prowler on GitHub](https://github.com/prowler-cloud/prowler)
- [ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data)
- [D3FEND ontology resources](https://d3fend.mitre.org/resources/ontology)
- [NIST OSCAL content](https://github.com/usnistgov/oscal-content)
- [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [OSV API](https://osv.dev/)
- [FIRST EPSS API](https://www.first.org/epss/)
