# Compliance-Aware Agentic Security for Fintech: Project Definition

*Agreed on 27 November 2026. Builds on `compliance-aware-agentic-security-idea-brief.md`.*

## 1. What We Are Building

A system of AI agents that reads a fintech company's infrastructure code, finds the ways an attacker could break in, fixes them, and shows which compliance requirements were broken and are now met.

**Compliance is the frame of the whole product.** It decides what the attackers go after, which findings matter most, and what the final report looks like. The attack and defence work exists to produce compliance evidence a fintech can hand to an auditor.

**Positioning:** compliance-aware, verified remediation for fintech infrastructure.

## 2. Scope

| Item | Decision |
| --- | --- |
| Niche | Regulated fintech |
| Input | Terraform and Kubernetes code. Start with Terraform on AWS, add Kubernetes manifests and Helm after |
| Second input | Application dependencies (lockfiles, container images). See section 6 |
| First compliance framework | PCI DSS v4.0. DORA second, SOC 2 third |
| MVP mode | Code only. Nothing is deployed. Agents reason over the code plus the knowledge graph |
| Output | Attack paths, fix pull requests, compliance evidence report |

## 3. How It Works

```
                ┌────────────────────── Knowledge graph ──────────────────────┐
                │ attack techniques · weaknesses · vulnerabilities · defences   │
                │ · compliance controls (PCI DSS, DORA, SOC 2)                  │
                │ kept fresh by a one-way signed threat feed                     │
                └───────┬──────────────────┬──────────────────┬────────────────┘
                        │                  │                  │
Terraform/K8s code → Attacker agent → Defender agent → Compliance agent → Report + fix PRs
                        ↑                  │
                        └── re-attack ─────┘   (loop until the attack path is gone)
```

1. **Attacker agent** reads the code and queries the knowledge graph for known techniques that fit what it sees. It writes an attack report: each attack path step by step, with the exact file and line each step relies on.
2. **Defender agent** reads the attack report, changes the code to close each path, and opens a pull request.
3. **Re-attack.** The attacker reads the fixed code and tries again. If the path is gone, the fix holds.
4. **Compliance agent** maps each finding and fix to the controls it breaks and satisfies, and produces the evidence report.

## 4. Compliance (The Frame)

### 4.1 What the compliance layer does

- Defines the **attacker goals** for the sector. For fintech: reach card data, reach payment systems, steal encryption keys, become admin.
- Sets the **priority** of findings. A path into the card-data environment outranks everything else.
- **Maps** each finding and fix to specific requirements.
- Produces **evidence, not certification**: "requirement X was violated by this path, fixed in this pull request, confirmed by this check, on this date." Claiming certification creates legal risk.

### 4.2 Compliance packs

The engine stays the same across sectors. Each sector gets a swappable compliance pack containing:

1. The control catalogue (requirement IDs and short references)
2. Mappings from attack techniques, checks and fixes to those controls
3. Attacker goals for the sector
4. Priority rules
5. The report template auditors in that sector expect

Fintech is the first pack. Healthcare (HIPAA, GDPR) could be a later pack on the same engine.

### 4.3 Fintech frameworks

| Framework | What it is | How easy to map to code |
| --- | --- | --- |
| **PCI DSS v4.0.1** | Security requirements for any system that handles card data | Easiest. Requirements are concrete and checkable |
| **DORA** (Regulation (EU) 2022/2554) | EU law requiring financial firms to manage IT risk, test resilience and handle incidents. Technical detail is in Delegated Regulation (EU) 2024/1774 (ICT risk management) | Harder. Legal text with no official control list |
| **SOC 2** | Auditor criteria (AICPA Trust Services Criteria) that fintech customers often demand | Vaguest. Companies define their own controls. A 2027 revision was proposed in October 2026 |

### 4.4 Where to get the compliance knowledge

| Source | Where | Format | Licence and notes |
| --- | --- | --- | --- |
| **PCI DSS v4.0.1** | pcisecuritystandards.org (click-through licence) | PDF only. No official machine-readable version found | Copyrighted. No right to modify or redistribute. **Cite requirement numbers, never ship the text.** The customer has their own copy |
| **DORA and RTS 2024/1774** | EUR-Lex | Legal text (HTML, PDF) | EU law, free to use |
| **SOC 2 Trust Services Criteria** | aicpa-cima.com (free account) | PDF | Copyrighted. Reuse terms unclear |
| **NIST SP 800-53 rev 5** | GitHub `usnistgov/oscal-content` | OSCAL JSON, XML, YAML | Public. Acts as the **hub**: most mappings go through it |
| **Prowler compliance mappings** | GitHub `prowler-cloud/prowler`, folder `prowler/compliance/` | JSON. DORA file is `dora_2022_2554.json`. PCI DSS file name not confirmed | Apache 2.0. Maps Prowler's AWS checks to PCI DSS v4.0 and DORA. **Main shortcut for mapping** |
| **AWS Config PCI DSS 4.0 conformance pack** | AWS documentation | Tables of AWS Config rules to PCI DSS requirements | Public docs. A second source to cross-check Prowler |
| **D3FEND to NIST 800-53** | d3fend.mitre.org | OWL, TTL, JSON-LD | Royalty-free, including commercial use |
| **Mappings Explorer** | ctid.mitre.org | JSON | Maps ATT&CK to NIST 800-53. Lags behind the newest ATT&CK versions |
| **DORA to NIST 800-53 mapping** | Open Security Architecture | Web tables | Third party. Reports about 66% coverage. Verify against the legal text |
| **DORA to SCF mapping (STRM)** | Secure Controls Framework store | Excel | Third party, small fee. Commercial terms for products built on SCF are unclear. Avoid as a dependency |
| **CIS Controls to DORA** | ETSI TR 104 169 | PDF | Alternative route if not using NIST |
| **CIS Benchmarks** | cisecurity.org | PDF | Free licence is **non-commercial only**. A product needs a paid CIS Product Vendor membership |

### 4.5 The mapping chain

```
Attack technique (ATT&CK) → Defence (D3FEND) → NIST 800-53 control → PCI DSS requirement / DORA article
Scanner check (Prowler)   ────────────────────────────────────────→ PCI DSS requirement / DORA article
```

### 4.6 Closing the compliance gaps (researched 27 November 2026)

The feasibility check (section 10) found that compliance is the hard part: the precise link (scanner check → PCI DSS) has gaps exactly where attacks happen, and DORA is mapped only at article level.

**What exists to help:**

| Resource | What it gives | Notes |
| --- | --- | --- |
| Prowler | Scanner check → PCI DSS 4.0 | Apache 2.0. Already tested |
| AWS Security Hub, PCI DSS v4.0.1 standard | About 140 automated checks → PCI DSS requirements | AWS says the PCI SSC validated the standard |
| AWS Config conformance pack, PCI DSS 4.0 | AWS Config rules → PCI DSS requirements | AWS documentation |
| Powerpipe "AWS Compliance" mod (Turbot) | Full PCI DSS v4.0 benchmark for AWS | Apache 2.0 |
| PCI SSC: PCI DSS v4.0.1 → NIST CSF 2.0 | Official mapping from the PCI council | Plus NIST's own CSF 2.0 → 800-53 links. Broad, so context only |
| CRI Profile v2.1 mapping workbook | CRI Profile → **DORA** | MITRE CTID already maps ATT&CK → CRI Profile. **Licence may be non-commercial (unconfirmed)** |
| CIS Controls v8.1 → DORA, ETSI TR 104 169 | Alternative DORA mappings | Fallback if CRI licensing blocks us |
| NIST IR 8477 (2024) | Standard method for writing mappings: a relationship type plus a written reason for each link | Makes our own mappings defensible to auditors |

**The gap is real even at AWS.** Security Hub maps its admin-privilege checks (IAM.1, IAM.2) only to the old PCI DSS v3.2.1 requirement 7.2.1, with no v4.0.1 link. That old mapping is our starting point: these checks belong under PCI DSS requirement 7 (least privilege), and the exact v4.0.1 number must be confirmed against the standard text.

**The plan:**

1. **Combine the four check → PCI DSS mappings.** Two or more sources agree: high confidence. One source: medium. Sources conflict: flagged for review.
2. **Fill the gaps with our own mapping, using the NIST IR 8477 method.** The agent drafts each missing link by reading the requirement text, with a relationship type and a reason. A human approves it. The gaps are small (mostly the IAM privilege checks), so this is tens of links. AWS's v3.2.1 → 7.2.1 mapping is the seed.
3. **DORA through the CRI Profile** if its licence allows it. Otherwise the CIS Controls or ETSI mappings, plus our own mapping at the level of RTS 2024/1774.
4. **The official PCI DSS → NIST CSF → 800-53 chain is for context and sanity checks only**, never evidence on its own.
5. **Validation:** a sample of mappings checked by someone who knows PCI DSS (ideally a QSA). Measure agreement with a chance-corrected score, not raw accuracy. Research shows plain accuracy can hide near-random results, and AI drafting is more accurate when it reads the actual requirement text.
6. **Every finding carries its source and confidence**, for example "PCI DSS 7.2.x, from AWS + Prowler, high confidence". Evidence, never certification.

**Still to verify:** the exact PCI DSS v4.0.1 requirement numbers for the privilege checks, the CRI Profile licence, and how far the four mappings actually agree.

## 5. Attacker and Defender

### 5.1 Attacker knowledge

| Source | Use |
| --- | --- |
| MITRE ATT&CK (cloud techniques are in the Enterprise domain) | Catalogue of attacker techniques. STIX 2.1 JSON in GitHub `mitre-attack/attack-stix-data` |
| AWS attack catalogues (Datadog's Stratus Red Team, Rhino Security Labs' IAM privilege-escalation methods) | Concrete, step-by-step AWS attacks. The most practical source for this niche |
| CWE and CAPEC | Weakness types and attack patterns. More useful on the dependency side |
| BRON | Ready-made graph linking ATT&CK, CAPEC, CWE, CVE and D3FEND. MIT licence (confirm the LICENSE file) |

### 5.2 Code-verified attack paths (MVP)

Without deployment, an attack path is the agent's reasoning, which can be wrong. False alarms destroy trust, so every path must:

- Cite the exact file and line for each step
- Be confirmed by a deterministic check where possible (for example, Prowler or Checkov confirms the bucket is public, or a policy analyser confirms the role has the permission)
- Survive a second, sceptical agent that challenges it

In the MVP these are called **code-verified attack paths**. "Exploit-verified" is reserved for a later version that deploys a copy into a sandbox account and attacks it for real.

### 5.3 Defender

- Uses D3FEND and the compliance pack to choose the right fix
- Delivers every fix as a **pull request**, never as a direct change
- Checks each fix with `terraform validate`, `terraform plan` and the scanners, then hands it back to the attacker for a re-attack

## 6. Dependency Vulnerabilities

### 6.1 Why it matters

AI is finding bugs in libraries faster than ever. NVD gave up on analysing every CVE in April 2026 and now enriches only the highest-risk ones. A system that matches each alert against the company's actual code is needed more than ever.

### 6.2 Trusted sources only

Act only on **reviewed** advisories. AI has also produced a flood of fake or low-quality bug reports, so raw mailing-list and social media posts are early warnings, never triggers.

| Source | Role |
| --- | --- |
| **OSV** | Main source. Exact affected versions, matched against lockfiles. Free API |
| **GitHub Security Advisories** | Reviewed advisories (CC-BY 4.0, attribution needed) |
| **Linux distro trackers** (Debian, Ubuntu, Alpine) | Vulnerabilities in container images |
| **CISA KEV** | Confirmed active exploitation, so top priority |
| **EPSS** | Daily probability of exploitation, for ranking |
| **NVD** | Secondary only, because of the enrichment change |

### 6.3 What happens when an alert arrives

1. **Match.** Do we use the affected package and version? (lockfile check through OSV)
2. **Reachability.** Does our code call the vulnerable part?
3. **Prioritise.** Is it in KEV? What is its EPSS score? Does it sit on a path to card data?
4. **Decide** using the policy below.
5. **Record** the evidence: date flagged, decision, date fixed.

### 6.4 Policy

| Situation | Action |
| --- | --- |
| Not reachable | Document it ("affected version present, vulnerable code not called"). Upgrade on the normal schedule |
| Reachable, patch exists | **Patch:** upgrade the package as a pull request with tests |
| Reachable, no patch yet | **Isolate** at the infrastructure level: tighten security groups or Kubernetes network policies, remove internet exposure, add a WAF rule, cut the service's permissions, or turn off the vulnerable feature in config. Delivered as a Terraform or Kubernetes pull request |
| Isolation not possible | **Patch the library ourselves**, as a last resort, with tests, removed as soon as the official fix ships |

**Rules:**

- **A human always approves.** Isolating a payment service can mean downtime, and DORA is about staying available. Every isolation proposal states its business impact.
- **The service or container is the unit we isolate**, not a part of the code inside it.
- **Every decision is evidence.** PCI DSS requirement 6.3.3 expects critical patches within one month, and the recorded dates prove it was met.

### 6.5 How it connects to the IaC side

When a bug is exploited before any advisory exists, nothing can flag it. Least privilege and network separation from the IaC module limit how much damage one vulnerable library can do. That is why both modules belong in one product.

## 7. Knowledge Graph

Most sources are not graphs. We build the graph by loading them and linking them.

| Source form | Examples | Role in the graph |
| --- | --- | --- |
| Graphs and ontologies | BRON, D3FEND, ATT&CK | Ready-made nodes and links |
| Catalogues | CWE, CAPEC, NIST 800-53, Stratus Red Team | Nodes |
| Mapping tables | Prowler mappings, Mappings Explorer, AWS Config conformance pack, DORA mappings | Edges |
| Feeds | OSV, GitHub Security Advisories, KEV, EPSS, distro trackers, NVD | Fresh data attached to nodes |
| Documents | PCI DSS, DORA, SOC 2 text, attack write-ups | Text search, not the graph |

This is GraphRAG: the graph for structured links, text search for documents.

**Base layer:** security-kg, which already links 24 security sources, with our own fintech compliance layer on top. Storage is Parquet queried with DuckDB. See section 10.

Later, the public graph is joined to a graph of the customer's own environment (resources, identities, network paths, packages) through package identifiers and CVEs. In the MVP, agents read the code directly.

## 8. Model Routing

### 8.1 Why we need a router

The MVP runs on the Claude API, and Anthropic offers several models with very different capabilities and prices. The most capable model costs **80 times** more per token than the cheapest. Running the most expensive model on every task would make continuous scanning, re-attacking after every fix and re-checking on every new advisory far too costly. So we need a **decent router** that sends each task to the cheapest model that can do it reliably.

### 8.2 The models (Anthropic API prices, as of November 2026)

| Model | Price per million tokens (input / output) | Strength |
| --- | --- | --- |
| Claude Haiku 5.5 | $0.10 / $0.50 | Fast and very cheap. Simple, high-volume tasks |
| Claude Sonnet 5.5 | $2 / $10 | Everyday coding and agent work |
| Claude Opus 5.5 | $4 / $20 | Strong reasoning. Anthropic's default model |
| Claude Fable 5.2 | $8 / $40 | The most capable widely released model, for the hardest reasoning and long agent tasks |

*Claude Mythos 5.2 has the same capabilities and price as Fable 5.2, but is only available to verified organisations.*

### 8.3 Routing rule: by task type and uncertainty

Route by **task type and uncertainty, never by guessed severity.** Severity is only known after the analysis, and attack paths are made of low-severity pieces, so routing by severity would hide exactly the chains we're looking for.

| Tier | Component | Work |
| --- | --- | --- |
| 0 | No model | Deterministic scanners (Prowler, Checkov, tfsec, Trivy, Semgrep), lockfile matching through OSV, KEV and EPSS lookups, knowledge-graph queries |
| 1 | Haiku 5.5 | Parsing code and advisories, summarising, matching versions, de-duplicating advisories, formatting reports |
| 2 | Sonnet 5.5 or Opus 5.5 | Reading code for weak spots, proposing fixes, mapping findings to controls, checking reachability, the sceptical review of attack paths |
| 3 | Fable 5.2 | Chaining findings into multi-step attack paths across files, hard exploit reasoning, resolving disagreements |

**Escalation rules:**

- A task moves up a tier when the model is unsure, or when two models disagree.
- Anything touching identity and permissions, network exposure, or data storage starts at tier 2 or higher.
- Attack-path chaining always runs at tier 3.

### 8.4 Notes

- **Effort is a second lever.** Each model has an effort setting (low to max). A stronger model at low effort can match a weaker model at high effort. Before building a multi-model cascade, compare against simply running one capable model at lower effort.
- **Caches are per model.** Prompt caching saves cost on repeated context, but a cache only works within one model. Too many hops between models lose that saving.
- **Judge cost per completed task, not per request.** A cheap model that needs several retries isn't cheaper.
- **Refusals are a real risk for this product.** Claude's safety classifiers can decline requests in categories such as `cyber`. Attacker agents describe attacks, so some requests may be refused. The router must handle a refusal (for example by retrying through Anthropic's server-side fallback, or by rephrasing the task as defensive analysis), and we should measure how often it happens.
- Cost probably isn't the first bottleneck. A full repo scan with a top model costs tens of euros, while a manual pentest costs €10,000 to €30,000. The router matters most once the system rescans continuously.

## 9. Test Material

| Purpose | Material |
| --- | --- |
| IaC misconfigurations | TerraGoat (deliberately vulnerable Terraform, nothing to deploy) |
| Attack paths with known answers | CloudGoat scenario code, read without deploying. Each scenario has a known solution |
| Dependencies | A deliberately vulnerable application (to be chosen) |

## 10. Feasibility Check (27 November 2026)

We downloaded the sources and tested them with real data. Full report: [feasibility-report.md](feasibility-report.md) (scripts and downloaded data stayed in the local feasibility folder).

### 10.1 Verdict

- **Building the knowledge graph is feasible.** IDs line up across sources, every source is downloadable, and the data is small enough to query on a laptop without a graph database.
- **No existing graph holds everything.** The best base is **security-kg**. Fintech compliance (PCI DSS, DORA, SOC 2) is missing from all of them, so we add it ourselves.
- **Compliance evidence must come from scanner checks**, not from the chain attack technique → NIST control → PCI DSS, which is far too broad.

### 10.2 Existing all-in-one graphs

| Graph | Covers | Fintech compliance | Freshness | Licence | Verdict |
| --- | --- | --- | --- | --- | --- |
| **security-kg** | 24 sources: ATT&CK, CAPEC, CWE, CVE, CPE, D3FEND, ATLAS, CAR, ENGAGE, F3 (fraud), EPSS, KEV, Vulnrichment, GitHub advisories, OSV, EUVD, Sigma, ExploitDB, MISP, LOLBAS, LOLDrivers, Atomic Red Team, Nuclei, NIST 800-53 | None | Rebuilt weekly. Last data 23 Nov 2026 | Apache 2.0, per-source licences listed | **Best base.** Parquet triples, queried with DuckDB |
| **cybersec-kg** | OSV, NVD, KEV, EPSS, CWE, CAPEC, ATT&CK, D3FEND, Sigma, NIST CSF 2.0, NIST 800-53 | None (NIST only) | Updated 16 Nov 2026 | Apache 2.0 | Tied to its own graph engine, 0 stars, very new. Not a safe foundation |
| **BRON** | ATT&CK, CAPEC, CWE, CVE, CPE, D3FEND | None | Last code push Nov 2025 | MIT | Superseded by security-kg |

**Licence caution:** three security-kg sources aren't fit for a commercial product: ENGAGE (the website terms restrict use to internal or non-commercial purposes), ExploitDB (GPLv2+) and LOLBAS (GPL-3.0). Load only the sources we need.

### 10.3 What was downloaded

| Source | Version found | Size |
| --- | --- | --- |
| ATT&CK Enterprise (STIX 2.1) | **v20.1**, 5 Nov 2026. 706 active techniques, 104 for cloud (IaaS) | 55 MB |
| D3FEND ontology | 1.6.0, 31 Aug 2026 | 4.8 MB |
| NIST 800-53 rev 5 (OSCAL) | 5.2.0, 22 Oct 2026. 324 controls, 872 enhancements | 10 MB |
| CISA KEV | 27 Nov 2026. 1,808 exploited CVEs | 1.9 MB |
| Prowler: PCI DSS 4.0, NIST 800-53, SOC 2 (AWS), DORA | Current. PCI DSS file: `prowler/compliance/aws/pci_4.0_aws.json` | ~1.1 MB |
| Mappings Explorer: NIST 800-53 → ATT&CK | ATT&CK 16.1. 5,410 mappings | 2 MB |
| Mappings Explorer: **AWS services → ATT&CK** (new find) | ATT&CK 19.1, 6 Nov 2026. 531 mappings | 0.6 MB |
| Mappings Explorer: **KEV CVEs → ATT&CK** (new find) | ATT&CK 16.1. 1,183 mappings | 1.2 MB |
| Mappings Explorer: **CRI Profile → ATT&CK** (new find) | v2.1. 2,152 mappings. The CRI Profile is a cybersecurity framework built for the financial sector | 1.5 MB |
| security-kg (selected files) | 23 Nov 2026 | ~5 MB |
| OSV and EPSS | Live API queries | — |

### 10.4 Do the IDs line up?

**ATT&CK technique IDs: yes, with remapping.** ATT&CK is at v20.1, but most mappings were built on v16.1, and about 3% of their technique IDs have since been revoked. For example, `T1562.008` (disable cloud logs) is now `T1685.002`. ATT&CK publishes a "revoked-by" link for each, so we remap automatically.

| Source | Built on | Technique IDs | Still active | Revoked |
| --- | --- | --- | --- | --- |
| Mappings Explorer: AWS | 19.1 | 228 | 228 | 0 |
| Mappings Explorer: NIST 800-53 | 16.1 | 566 | 549 | 16 (1 unknown) |
| Mappings Explorer: KEV | 16.1 | 155 | 152 | 3 |
| Mappings Explorer: CRI Profile | 16.1 | 430 | 416 | 14 |
| security-kg NIST triples | 16.1 | 384 | 370 | 13 (1 deprecated) |

- **Coverage gap:** 21 of the 104 current cloud techniques have no NIST 800-53 mapping. Examples: `T1069.003` (Cloud Groups discovery), `T1496` (Resource Hijacking), `T1213.006` (Databases).
- **D3FEND** contains 1,557 attack IDs, many from other catalogues (ATT&CK ICS, ATLAS, space systems). Its Enterprise IDs match ATT&CK. Its NIST mapping is a separate download.

**NIST 800-53 control IDs: yes, after normalising.** Each source writes them differently (`ac-2.1`, `AC-02`, `ac_2_1`, `ac_17_b`). After normalisation, 109 of 109 Mappings Explorer controls and 203 of 206 Prowler controls match the official catalogue.

### 10.5 Does the compliance chain work?

**Route 1, attack technique → NIST 800-53 → Prowler check → PCI DSS: connected, but useless as evidence.**

| Attack technique | NIST controls | Prowler checks | PCI DSS test items reached |
| --- | --- | --- | --- |
| T1530 Data from Cloud Storage | 32 | 89 | 426 |
| T1078.004 Valid Cloud Accounts | 24 | 80 | 374 |
| T1098.001 Additional Cloud Credentials | 15 | 76 | 393 |
| T1552.005 Instance Metadata API | 14 | 77 | 401 |
| T1562.008 Disable Cloud Logs (now T1685.002) | 7 | 53 | 302 |

Generic controls like AC-2 and AC-3 link to everything, so every attack lands on almost all 12 PCI DSS requirements. Use this route for context only.

**Route 2, Prowler check → PCI DSS directly: precise, with gaps where attacks happen.**

| Prowler check | PCI DSS test items | PCI requirements | DORA article |
| --- | --- | --- | --- |
| `s3_bucket_public_access` | 23 | 1, 3, 10, A1, A3 | Art. 9 |
| `cloudtrail_multi_region_enabled` | 13 | 5, 10, A1 | Art. 17 |
| `ec2_instance_imdsv2_enabled` | 1 | 8 | Art. 9 |
| `iam_policy_allows_privilege_escalation` | **0** | — | Art. 30 |
| `iam_aws_attached_policy_no_administrative_privileges` | **0** | — | Art. 30 |

- 208 Prowler checks map to PCI DSS 4.0, and 1,507 of its 1,679 test items have at least one check. 64 checks map to both PCI DSS and NIST 800-53. 542 map to DORA and 171 to SOC 2.
- **The two checks most central to cloud attack paths (privilege escalation, admin policies) have no PCI DSS mapping.** PCI requirement 7 (restricting access) only maps to 23 checks. We need a small **curated gap mapping**, proposed by agents and reviewed by a human.
- **DORA is mapped only at article level** (18 articles; Article 9 alone has 146 checks). That's too coarse for precise evidence, so DORA will need our own mapping or the technical detail in RTS 2024/1774.

### 10.6 Does the dependency chain work?

Tested with Log4j 2.14.1 (Maven), Guzzle 7.4.0 (PHP), lodash 4.17.15 (npm) and requests 2.25.0 (Python).

| Step | Result |
| --- | --- |
| Package + version → OSV advisories | Works, with fixed versions for every advisory |
| Advisory → CVE | Works, but the same CVE appears under several advisory IDs. De-duplicate by CVE |
| CVE → EPSS | Works. 31 of 31 CVEs scored, dated today |
| CVE → KEV | Works. 2 of 31 in KEV (Log4Shell CVE-2021-44228 and CVE-2021-45046) |
| CVE → ATT&CK technique | Only for KEV CVEs. Mappings Explorer covers 419 of 1,808 KEV entries. The other 29 CVEs had no technique link |

- The PHP library Guzzle 7.4.0 had many 2026 CVEs, which supports the concern that AI is finding library bugs faster.
- For most CVEs, the technique link must come from CVE → CWE → CAPEC → ATT&CK (in security-kg, not tested yet) or from the agent's own judgement.

### 10.7 Size and storage

Everything needed except the full CVE and CPE tables is under 100 MB (security-kg's full graph is 302 MB). **Parquet files queried with DuckDB, no graph database for the MVP.**

### 10.8 Resulting design

1. **Base layer:** security-kg, loading only the sources we need and may use commercially.
2. **Our own layers on top:**
   - Prowler checks → PCI DSS 4.0 / NIST 800-53 / SOC 2 / DORA (the main compliance link)
   - Mappings Explorer: AWS → ATT&CK, KEV → ATT&CK, CRI Profile → ATT&CK
   - ATT&CK revoked-by remapping
   - Control-ID normalisation
3. **Compliance evidence comes from Route 2.** Route 1 is context only.
4. **A curated gap mapping** for attack-relevant checks without a PCI DSS link, proposed by agents and reviewed by a human.

### 10.9 Not tested yet

- security-kg's CVE → CWE → CAPEC → ATT&CK chain and its coverage
- D3FEND's separate NIST 800-53 mapping file
- Whether the CRI Profile links to DORA or PCI DSS
- Reachability (a code-analysis problem, not a knowledge-graph one)
- The licence fine print for each security-kg source we keep

## 11. Open Decisions

1. ~~Model setup for the MVP~~ **Decided:** the MVP uses the Claude API. Offline or customer-cloud deployment is decided later.
2. ~~Dependency module~~ **Decided:** the dependency module is part of the MVP.
3. **First language for dependencies:** reachability tooling is per language. Go is easiest to do well (`govulncheck`). Python or Node are more common.
4. **Success criteria:** for example, finds most known attack paths, few false alarms, every fix passes `terraform validate` and `plan`.
5. ~~Graph storage~~ **Decided by the feasibility check:** Parquet + DuckDB on top of security-kg. Python for the code.
6. ~~Prowler PCI DSS file name~~ **Confirmed:** `prowler/compliance/aws/pci_4.0_aws.json`. BRON is no longer needed.
7. **Router thresholds:** how "unsure" is measured (for example, the model's own stated confidence, or disagreement between two runs), and how often attacker requests are refused.

## Sources

**Compliance**

- [PCI SSC policies](https://www.pcisecuritystandards.org/about_us/policies)
- [DORA delegated regulation 2024/1774 on EUR-Lex](https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj)
- [EBA: RTS on ICT risk management framework](https://eba.europa.eu/activities/single-rulebook/regulatory-activities/operational-resilience/regulatory-technical-standards-ict-risk-management-framework-and-simplified-ict-risk-management?version=2024)
- [AICPA 2017 Trust Services Criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022)
- [AICPA 2027 TSC exposure drafts](https://www.aicpa-cima.com/resources/download/aicpa-exposure-drafts-proposed-2027-soc-2-trust-services-criteria-and-description-criteria)
- [NIST OSCAL content](https://github.com/usnistgov/oscal-content)
- [Prowler compliance framework docs](https://docs.prowler.com/developer-guide/security-compliance-framework)
- [Prowler: auditing against DORA](https://prowler.com/blog/audit-your-cloud-against-dora-with-prowler)
- [AWS Config: PCI DSS 4.0 best practices](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-pci-dss-v4-including-global-resource-types.html)
- [Open Security Architecture: DORA coverage](https://opensecurityarchitecture.org/frameworks/dora/coverage)
- [SCF DORA STRM](https://securecontrolsframework.com/content/strm/scf-strm-dora.pdf)
- [SCF commercial licence](https://securecontrolsframework.com/commercial-license)
- [ETSI TR 104 169](https://www.etsi.org/deliver/etsi_tr/104100_104199/104169/01.01.01_60/tr_104169v010101p.pdf)
- [CIS non-member terms of use](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products)

**Attack and defence**

- [ATT&CK data and tools](https://attack.mitre.org/resources/attack-data-and-tools/)
- [D3FEND terms of use](https://d3fend.mitre.org/tou)
- [D3FEND ontology resources](https://d3fend.mitre.org/resources/ontology)
- [BRON licence record](https://science.ecosyste.ms/projects/102307)

**Vulnerabilities**

- [NIST updates NVD operations (April 2026)](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth)
- [OSV data sources](https://google.github.io/osv.dev/data)
- [GitHub Advisory Database README](https://raw.githubusercontent.com/github/advisory-database/main/README.md)
- [CVE2CAPEC README (GPLv3)](https://raw.githubusercontent.com/Galeax/CVE2CAPEC/main/README.md)
- [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS API](https://www.first.org/epss/)

**Feasibility check**

- [security-kg on GitHub](https://github.com/S0UGATA/security-kg) and [on Hugging Face](https://huggingface.co/datasets/s0u9ata/security-kg)
- [cybersec-kg on GitHub](https://github.com/samyama-ai/cybersec-kg)
- [BRON on GitHub](https://github.com/ALFA-Group/BRON)
- [Mappings Explorer on GitHub](https://github.com/center-for-threat-informed-defense/mappings-explorer)
- [Prowler on GitHub](https://github.com/prowler-cloud/prowler)
- [ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data)

**Closing the compliance gaps**

- [AWS Security Hub: PCI DSS standard](https://docs.aws.amazon.com/securityhub/latest/userguide/pci-standard.html)
- [AWS Security Hub: IAM controls](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.md)
- [AWS Audit Manager: PCI v4](https://docs.aws.amazon.com/audit-manager/latest/userguide/pci-v4.md)
- [Powerpipe AWS PCI DSS v4.0 benchmark](https://hub.powerpipe.io/mods/turbot/steampipe-mod-aws-compliance/controls/benchmark.pci_dss_v40)
- [PCI SSC: mapping PCI DSS v4.0.1 to NIST CSF 2.0](https://blog.pcisecuritystandards.org/mapping-pci-dss-v4.0.1-to-the-nist-cybersecurity-framework-2.0)
- [CTID: threat-informed defense for the financial sector](https://ctid.mitre.org/blog/2025/06/16/threat-informed-defense-for-the-financial-sector/)
- [CRI Profile guide (DORA mapping, licence claim)](https://nhimg.org/cri-profile-guide)
- [CIS Controls v8.1 mapping to DORA](https://www.cisecurity.org/insights/white-papers/cis-controls-v8-1-mapping-to-dora)
- [NIST IR 8477](https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8477.pdf)
- [CSA: validating LLM-generated control mappings](https://cloudsecurityalliance.org/blog/2026/07/02/validating-llm-generated-control-mappings-beyond-aggregate-accuracy)
