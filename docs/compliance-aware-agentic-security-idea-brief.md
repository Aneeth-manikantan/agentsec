# Compliance-Aware Agentic Security: Idea Brief

*Brainstorm notes from 25 October 2026. Prepared for Aneeth as a starting point for further research.*

## 1. The Core Thesis

AI in cybersecurity is a large and growing opportunity, but it is crowded at the generic level. The winning move is to own a narrow, painful problem rather than build "AI for security" in general.

Supporting views from the industry:

- **Security Boulevard (Sept 2026):** the two biggest threats in cybersecurity are AI, and not having AI.
- **SentinelOne (2026 outlook):** the value lies in closing the gap between what frontier AI can do and what security teams actually deploy. Security has to become AI-native.
- **Palo Alto Networks via HBR:** 2026 starts the largest cryptographic migration in history (post-quantum), driven by government mandates.

## 2. The Landscape: Problems Today and Tomorrow

### Problems today

| Problem | Source | Notes |
| --- | --- | --- |
| Deepfake fraud | Fortinet, citing Pindrop | Deepfake call fraud up 1,300% year over year |
| AI-generated phishing and adaptive malware | Kiteworks | 73% of security pros already see AI-powered threats |
| Faster attacks | Cynet, DeepStrike | AI shrinks the time from finding a flaw to exploiting it |
| Legacy systems, budgets, skills gaps | Check Point | These block adoption of AI defences |

### Problems tomorrow

- **Agentic attackers and agents as targets.** SentinelOne describes attackers running coding agents with humans almost out of the loop. Enterprises' own AI agents become a new attack surface.
- **Post-quantum migration.** A huge, mandated crypto overhaul.
- **Identity and remote access.** Splashtop expects more AI-driven impersonation of remote sessions.
- **Supply chain vulnerabilities.** Every week there are new package vulnerabilities, often found by AI and quickly exploited.

## 3. The Proposed System

### 3.1 Concept

A multi-agent framework that is given an enterprise's full infrastructure code and repositories.

1. **Attacker agents and sub-agents** work as a group. They compete and talk to each other, pull from external knowledge, try different methods and look for exploitable flaws.
2. **They produce an attack report** that shows how the system could be infiltrated.
3. **Defender agents** use that report to fix and mitigate the flaws in the repository.
4. **Compliance agents** make sure findings and fixes line up with the relevant regulations and controls.

### 3.2 Key design decisions so far

- **Don't rely only on what the model already knows.** Use a retrieval layer built on curated, structured security knowledge that agents query dynamically.
- **Fully offline, self-hosted sandbox.** Enterprises won't hand over source code, so the customer deploys the system on their own infrastructure.
- **Live threat awareness.** The system takes in new package vulnerabilities and exploitation trends, so findings reflect what attackers are doing this week.

### 3.3 Resolving the offline vs live-intel tension

A fully offline system can't learn about yesterday's vulnerability. The proposed fix:

- **One-way, signed threat feed.** The sandbox pulls in signed updates (new CVEs, advisories, exploit data, compliance control updates). Nothing ever leaves.
- Code stays in, only threat data comes in. Enterprises already accept this pattern for antivirus and EDR signature updates.
- For fully air-gapped sites, updates can be delivered as offline bundles.

## 4. Knowledge Layer: Sources and Graphs

### 4.1 Structured sources (use these before scraping blogs)

**Attacks and weaknesses**

- MITRE ATT&CK: adversary tactics and techniques
- CWE: weakness types
- CAPEC: attack patterns

**Vulnerabilities and exploitation signals**

- NVD and the CVE list
- OSV: open-source package vulnerabilities, good for mapping to dependencies
- GitHub Security Advisories
- CISA KEV: vulnerabilities known to be actively exploited
- EPSS: probability that a vulnerability gets exploited

**Compliance**

- NIST 800-53
- ISO 27001
- PCI DSS
- CIS Benchmarks
- NIST OSCAL: a machine-readable format for controls

### 4.2 Existing knowledge graphs to build on

| Resource | What it covers | Status (live check, 25 Oct 2026) | Verdict |
| --- | --- | --- | --- |
| [BRON](https://github.com/ALFA-group/BRON) (MIT ALFA group) | ATT&CK, CAPEC, CWE, CVE and CPE, now also D3FEND, Engage, CAR and ATLAS. Public graph database at bron.alfa.csail.mit.edu | Maintained. Recent releases fixed CWE parsing, ATT&CK-to-CAPEC links and CPE matching, with some breaking changes. Uses its own custom data model (ArangoDB), not a standard ontology | Best all-in-one starting point. Pin versions and expect to run the pipeline yourself |
| [SEPSES CSKG](https://sepses.ifs.tuwien.ac.at/index.php/cyber-kg/) (TU Wien) | CAPEC, CPE, CVE, CVSS and CWE as RDF | Says it is continuously updated, but has no ATT&CK coverage, and a 2025 paper still used its October 2019 dump | Useful reference for an RDF schema, not the backbone |
| [MITRE D3FEND](https://d3fend.mitre.org/) | Ontology of defensive techniques mapped to ATT&CK, plus its own mapping to NIST 800-53 rev 5 | Very active. Ontology build March 2026, GitHub updated 1 Oct 2026, OT extension December 2025 | Strong. Use for defender agents and as a second bridge from attacks to controls |
| [Mappings Explorer](https://ctid.mitre.org/mappings) (Center for Threat-Informed Defense) | Maps ATT&CK to NIST 800-53 and other security capabilities | Behind. NIST 800-53 is mapped only to ATT&CK 14.1 and older, the site runs ATT&CK 15.1, and CVE mappings are at ATT&CK 9.0 | Good bridge to controls, but expect gaps for newer techniques |
| [CVE2CAPEC](https://github.com/Galeax/CVE2CAPEC) (Galeax) | CVE to CWE, CAPEC, ATT&CK, D3FEND and ATLAS | Updated daily. Shown at Black Hat Europe 2025 Arsenal | New find. Best option for fresh links from CVEs to techniques |
| NIST OSCAL | Machine-readable control catalogues | Not re-checked in this round | Still the right format for compliance controls |

**Verdict after live research:** no single graph covers attacks, vulnerabilities and compliance while also staying current. A practical stack is BRON or CVE2CAPEC for the chain from CVE through CWE and CAPEC to ATT&CK, D3FEND for defences and its NIST mapping, Mappings Explorer for wider control coverage, and OSCAL for control text. Plan to own an ingestion pipeline that pulls directly from MITRE, NVD and OSV and rebuilds the links, as the [ATT&CK-to-CVE Neo4j paper](https://monowarhasan.info/papers/attack2cve_GTA3_25.pdf) does. The lag in mapping to the latest ATT&CK version is the main gap, and a place where your product could add value.

### 4.3 Retrieval architecture

- **GraphRAG, not just RAG.** Use the knowledge graph for structured relationships (CVE to CWE to ATT&CK technique to compliance control) and vector retrieval for unstructured material (write-ups, advisories, blogs).
- **What you build and own:** a graph of the customer's own environment, meaning services, packages, cloud resources, identities and network paths. You join it to the public graph through package identifiers (CPE and PURL) and CVEs.
- That joined graph is the core of the product. It lets agents reason about attack paths through this specific environment.

## 5. Competitive Landscape

### 5.1 Already doing autonomous or multi-agent attacking

- **ThreatBook RedAgents** (launched 16 Oct 2026): runs several AI pentest agents in parallel against one target. Very close to the attacker swarm idea.
- **XBOW:** autonomous pentesting, often used for point-in-time tests.
- **Horizon3 NodeZero:** internal networks and Active Directory.
- **Pentera:** validation across an enterprise's production environment.
- **Open source:** 39+ projects by April 2026 (AppSec Santa), including Shannon, BlacksmithAI, T3MP3ST and CyberStrikeAI.
- **Research signal:** teams of specialised agents beat single agents by about 4.3x (HPTSA). This supports the design, but it's common knowledge.

### 5.2 Already doing find-and-fix

- **DARPA AI Cyber Challenge:** systems that find and patch bugs automatically.
- **Google Big Sleep** (finding vulnerabilities) and **CodeMender** (fixing them).
- **Snyk, Dependabot, Socket:** alerts on vulnerable packages, plus some automated fixes.

### 5.3 Where this idea is different

1. **White-box, infrastructure-as-code first.** Most commercial agents attack running systems from the outside. Reading all of the infrastructure code allows deeper tracing of attack paths.
2. **Compliance in the loop.** No one was found combining attack, fix and compliance in one product. This is the most defensible angle.
3. **Attackers that compete.** Fairly new, though T3MP3ST explores similar ground.
4. **Proving exploitability, not just flagging.** Existing scanners are noisy. Proving a vulnerability is reachable and exploitable in this environment, and mapping it to the control it breaks, cuts the noise.

### 5.4 Positioning

Lead with **"compliance-aware, exploit-verified remediation"**, not "AI attackers". The attacker swarm is the engine, not the pitch.

## 6. Risks and Hard Problems

- **Code access and trust.** Self-hosting helps, but security teams will still scrutinise what the agents can do inside their network.
- **Weaker offline models.** Models you can run locally are worse at complex exploit reasoning than frontier models. Mitigate with good tools, retrieval and narrow scope.
- **Hardware cost.** GPUs on-site mean higher prices and slower sales cycles.
- **False positives.** These quickly destroy trust. Exploit verification is essential.
- **Breaking production.** Auto-fixes that break infrastructure are a serious risk. Deliver fixes as pull requests with tests, never as direct changes.
- **Safety of offensive agents.** Agents must stay in a sandbox against replicas or code, never live systems, unless explicitly authorised.
- **Compliance accuracy.** Wrong compliance claims create legal exposure. Present them as evidence and mappings, not certification.

## 7. Picking a Niche

The goal is a narrow entry point that uses the system's differentiators: white-box infra code, compliance mapping and exploit verification.

### Candidate niches

**A. Compliance-aware Terraform/Kubernetes security for regulated fintech (PCI DSS, DORA, SOC 2)**

- Scope: infrastructure-as-code repos only (Terraform, Helm, Kubernetes manifests, cloud IAM).
- Output: verified attack paths, fix pull requests and evidence mapped to controls, ready for auditors.
- Why: fintechs face real audit pressure, IaC is well structured for agents, and DORA has raised the stakes in the EU.

**B. Exploit-verified dependency triage for air-gapped environments (defence, government, critical infrastructure)**

- Scope: when a new package CVE drops, prove whether it is reachable in the customer's code and produce a fix.
- Why: the offline requirement is a must-have here, not a nice-to-have, and Snyk-style SaaS tools struggle in these settings.
- Downside: slow, hard procurement.

**C. Healthcare cloud infrastructure and HIPAA**

- Similar to A, but focused on HIPAA safeguards and patient-data flows.
- Why: highly regulated, under-served and under-staffed.

**D. Securing enterprise AI agents and MCP configurations**

- Scope: scan repos for agent setups, tool permissions, prompt-injection exposure and data leakage paths. Map to emerging AI regulations such as the EU AI Act and ISO 42001.
- Why: brand-new attack surface with few established players.
- Downside: compliance frameworks are still taking shape.

### Initial recommendation

**Niche A is the strongest starting point.** It is narrow, the inputs are structured (IaC), the buyer has budget and a clear pain point (audits), and compliance in the loop is a real differentiator there. Niche D is a strong second bet for later.

## 8. Suggested Next Steps

1. **Validate the niche.** Talk to 10 to 15 security or platform engineers at regulated companies about their audit and IaC pain.
2. **Check the knowledge graph sources.** Confirm how current BRON, SEPSES and Mappings Explorer are, and what licences they use.
3. **Prototype small.** One attacker agent, one defender agent and one compliance agent against a deliberately vulnerable Terraform repo (for example TerraGoat or CloudGoat).
4. **Benchmark offline models.** Compare local models with frontier models on exploit reasoning to see how big the gap is.
5. **Study the closest competitors in depth.** ThreatBook RedAgents, XBOW and the IaC scanners (Checkov, Wiz, Prisma Cloud) to find clear white space.
6. **Design the update channel.** Signed, one-way threat and compliance feed with an offline bundle option.

## 9. Additions from the 27 November 2026 Discussion

### 9.1 Future scope: advisory-driven triage and mitigation

**Status:** future scope, not part of the first product. It runs on top of the signed threat feed in section 3.3, so it needs no new architecture.

**Idea.** When a new vulnerability is disclosed in a library (for example the recent AI-found bug in a PHP library), the system checks whether it affects the customer, proves whether it is reachable, and opens a pull request that fixes or mitigates it.

**Reliable sources, fastest to slowest.** Use structured advisories, not news, which is the slowest and noisiest layer.

- Earliest but messy: the oss-security mailing list, project security pages and commits
- Main layer: GitHub Security Advisories, OSV and Linux distro security trackers. These come in structured form with affected version ranges.
- Slower: NVD, which has had a backlog since 2024
- Exploitation signals: CISA KEV and EPSS

**Why it's worth having.** AI is finding bugs faster, so the number of new CVEs will keep rising and alert fatigue will get worse. The value is cutting the noise. For example: "47 new CVEs this week, 2 affect you, here is the proof and the fix."

**How it must differ from existing tools.** Dependabot, Renovate, Snyk and Socket already turn advisories into version-bump pull requests, many of them for free. This feature is only worth building if it adds:

1. Proof that the vulnerable code is reachable and exploitable in this specific environment
2. Mitigation when no patch exists yet, such as a WAF rule, turning a feature off, network isolation or a config change
3. Compliance evidence, for example that a DORA or PCI DSS patching deadline was met

**Caveats.**

- Library bugs live in application dependencies (such as `composer.lock`) and container images, not in Terraform. Doing this fully means scanning application code, which is a much bigger scope than niche A. Within niche A, the IaC layer can only offer compensating controls.
- The feature fits niche B (air-gapped dependency triage) better than niche A.
- The PHP example shows the threat is real, but it does not point to a buyer. PHP is used on about three quarters of websites whose server language is known (W3Techs), not 95%, and much of that is WordPress. Those users are mostly small businesses and agencies, not regulated fintechs, and they are unlikely to pay for a self-hosted product.
- Fixes are delivered as pull requests only. Dependency bumps, especially major versions, can break the build.

### 9.2 Model routing by task type and uncertainty

**Idea.** Don't run the largest model across the whole infrastructure. A router assigns each piece of work to the cheapest component that can do it reliably.

**Rejected: routing by severity.**

- Severity is the result of analysis, not an input to it. A small model has to read the code to judge severity, and when it misjudges, the large model never sees the issue. That is a silent false negative, the worst failure for a security product.
- Attack paths are chains of low-severity issues. For example, an over-broad IAM role, a public bucket and a missing log setting can add up to a breach. Routing each low-severity item to a small model destroys the cross-file reasoning that makes this product different.

**Adopted: routing by task type and uncertainty.**

| Tier | Work |
| --- | --- |
| No model | Deterministic scanners (Checkov, tfsec, Trivy, Semgrep) for known patterns. They are cheap and fully predictable |
| Small model | Parsing, summarising advisories, matching versions, writing reports |
| Large model | Tracing attack paths across files, reasoning about exploits, writing fixes |

**Escalation rules.**

- If a small model is unsure, the task goes to the large model.
- If two models disagree, the task goes to the large model.
- Anything touching identity and permissions, network exposure or data storage always goes to the large model.

**Notes.**

- Cost is probably not the bottleneck at first. A full repo scan with a top model costs about tens of euros, while a manual pentest costs €10,000 to €30,000. Prove quality first.
- Routing becomes important once the system rescans continuously on every new advisory (9.1). That is where the two ideas connect.

### 9.3 Open questions

1. **Niche scope.** Does adding application dependencies change the niche, or does the product stay IaC only (niche A) and leave 9.1 for later?
2. **Deployment model.** Frontier models (for example the Claude tiers) cannot run on a customer's own servers. They are reached through an API, or through Bedrock or Vertex inside the customer's cloud account. The choice is:
   - Strict air gap: route between local open models, which are weaker at exploit reasoning
   - Run inside the customer's own cloud account: frontier models are available, which addresses the weak-offline-model risk in section 6. This may be acceptable for fintechs, but probably not for niche B.

### 9.4 Extra next steps

7. **Measure the routing gap.** On TerraGoat, compare a small-model-first pipeline with escalation against a large-model-only run. Count missed attack paths, not just cost.
8. **Test advisory triage.** Replay a few past advisories against a sample repo and check whether reachability proof cuts the noise compared with Dependabot.

## Sources (knowledge graph check)

- [BRON on GitHub](https://github.com/ALFA-group/BRON) and [releases](https://github.com/ALFA-group/BRON/releases)
- [SEPSES Cybersecurity Knowledge Graph](https://sepses.ifs.tuwien.ac.at/index.php/cyber-kg/)
- [ATT&CK-KG paper, CEUR (notes that SEPSES lacks ATT&CK)](https://ceur-ws.org/Vol-2980/paper363.pdf)
- [MITRE D3FEND version page](https://d3fend.mitre.org/version/) and [D3FEND to NIST 800-53 mapping](https://d3fend.mitre.org/mappings/nist/5/)
- [MITRE D3FEND for OT announcement](https://www.mitre.org/news-insights/news-release/mitre-extends-d3fend-ontology-operational-technology-cybersecurity)
- [Mappings Explorer](https://ctid.mitre.org/mappings) and [CTID blog on mapping versions](https://ctid.mitre.org/blog/2024/12/13/best-defense-is-a-security-capability-mapped-to-attack/)
- [CVE2CAPEC on GitHub](https://github.com/Galeax/CVE2CAPEC)
- [ATT&CK to CVE: automated knowledge graph (GTA3 2025)](https://monowarhasan.info/papers/attack2cve_GTA3_25.pdf)
