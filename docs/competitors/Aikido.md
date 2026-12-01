# Competitor: Aikido Security

*Researched 1 December 2026 from Aikido's website and press coverage. Aikido presented at the hackathon. Everything below is from their marketing pages and news articles; their numbers are their own claims and are not independently verified.*

## 1. In Short

Aikido is an all-in-one security platform for software teams. It scans code, libraries, cloud setups and running apps, and since 2026 it uses **AI agents that attack your software, confirm what is really exploitable, fix it and re-test**. That is very close to what we are building.

**Bottom line:** most of our MVP already exists at Aikido, more mature and at scale. We should **not** compete with them as a full platform. Our realistic difference is **deep, traceable compliance evidence** (PCI DSS / DORA) and **transparency**, plus a few of their ideas adapted to our size (section 7).

## 2. The Company

| | |
| --- | --- |
| Founded | 2022, in Ghent, Belgium (also an office in San Francisco) |
| Funding | $60M Series B in January 2026, at a **$1 billion valuation**, led by DST Global |
| Growth | 5× revenue and nearly 3× customers in a year (their claim) |
| Users | "100,000+ teams"; their site also says "50k+ orgs" and "200k+ orgs" in different places |
| Known customers | **Revolut** (a fintech), Deel, Raisin, Visma, the Premier League, Niantic, SoundCloud |
| Certifications | SOC 2 Type II, ISO 27001, ISO 42001, CREST accredited (pentesting), FedRAMP Moderate |

## 3. What They Offer

Aikido's product has four parts:

| Part | What it does |
| --- | --- |
| **Aikido Code** | Scans source code and libraries: vulnerable libraries (SCA), insecure code (SAST), leaked secrets, malware in packages, code quality, AI pull-request review, SBOMs, and patched "CVE-free" versions of libraries |
| **Aikido Cloud** | Scans cloud setups: cloud misconfigurations (CSPM), infrastructure-as-code (Terraform etc.), virtual machines, container images, data stores (DSPM), and **cloud attack paths** |
| **Aikido Attack** | Attacks your software: **AI pentesting**, continuous pentesting, network and mobile pentesting, DAST, attack-surface monitoring, API scanning, on-premise pentesting |
| **Aikido Protect** | Protects running systems: runtime protection, bot protection, malware protection on developer laptops |

They also have **Aikido Agents** (Detect, Fix, Deploy, Verify) and an **MCP server** (`aikido-mcp`), so developers can use Aikido from AI coding tools.

## 4. Their Key Features in Detail

### AI pentesting ("Aikido Attack" and "Aikido Infinite")

- **"Hundreds of autonomous agents"** test apps, APIs and infrastructure.
- They can work **white-box** (reading code and API specs, the default), grey-box or black-box. Black-box costs more.
- **Proof:** separate agents **re-exploit every finding against the live target** to confirm it's real. Unproven findings are dropped.
- **Human in the loop:** when a finding could be escalated further, the agent pauses and shows the full attack analysis.
- **Safety controls:** you choose which domains may be attacked; pre-flight checks; a "panic button".
- They also test AI systems: MCP servers, RAG, agent tools and memory.
- **Aikido Infinite** (launched February 2026): pentesting runs **on every software change**. It discovers risks, confirms they're exploitable, fixes where safe, and re-tests.
- They claim "almost 100% of AI pentests find actual vulnerabilities", and that in early comparisons the AI matched or beat human testers.

### Fixing (AutoFix)

- Fixes vulnerable libraries, insecure code, infrastructure code and container issues.
- Fixes arrive as **ready-to-merge pull requests**, with a preview, created in one click. Pentest fixes come with one-click re-testing.
- For libraries they upgrade to a safe version, or swap in their own patched version with "same APIs, no breaking changes".
- Agents can also deploy the fix to staging and run a smoke test.
- Customer quote: Raisin gets "200 AutoFixes a month".

### Infrastructure as code and cloud

- Scans Terraform, CloudFormation, Kubernetes manifests, Helm, Azure ARM/Bicep (Pulumi coming).
- Typical checks: public storage buckets, `0.0.0.0/0` security groups, unencrypted databases, too much IAM access, public VMs. Custom rules are supported.
- Runs in CI (GitHub Actions, GitLab, Jenkins), pre-commit hooks and the IDE. Scans take seconds.
- In the cloud: live misconfiguration scanning plus **cloud attack paths**, showing how internet exposure reaches EC2, RDS and S3.

### Vulnerable libraries

- About 15 languages and package managers (JavaScript, Python, Java, .NET, Ruby, PHP, Go, Rust, Swift, C/C++ and more).
- **Four-level reachability:** is the library used, is the vulnerable function used, is it used at runtime, and (new) an **AI agent that checks each CVE against how your code actually uses the package**.
- Malware detection (12,000+ known malicious packages), licence risks, SBOM export (CycloneDX, SPDX).
- Claims "99% fewer false positives".

### Compliance

- Their own pentest reports are "audit-ready" for SOC 2, ISO 27001 and HIPAA. Report types: auditor, management, customer, post-remediation, and attestation letters.
- They state they provide **compliance reports for PCI DSS, DORA and NIS2**, and "evidence for technical controls". There is a dedicated **"Aikido for Fintech"** page and a banking and insurance page.
- **Unclear from their site:** whether findings are mapped to **specific requirements** (for example "this broke PCI DSS 7.2.1, because…"), or whether reports are general.

### Self-hosting

- The default is cloud SaaS. No agents need installing; it connects through APIs.
- **Aikido Machine:** a 4U server with enterprise GPUs, installed in your own data centre. It runs the AI pentesting and scanning on-premise and works **air-gapped**. Updates come via a separate machine or one whitelisted domain.
- Priced as one annual software fee; the hardware is bought separately. No public price.

### Pricing

| Offer | Price (from their site) |
| --- | --- |
| Platform | Free tier available; paid tiers not checked |
| Typical AI pentest | About €3,500 / $4,000 per assessment (one app and its main APIs), free re-testing for 6 months |
| Sized pentest | €45 to €25,000+, depending on repositories, endpoints and roles |
| Continuous pentesting | Custom price, credit-based, scales with app size |
| Aikido Machine (on-prem) | Not public |

## 5. Aikido Compared With Our Project

| | Our MVP | Aikido |
| --- | --- | --- |
| AI attacker agents | 4 attackers in parallel, reading code | Hundreds of agents |
| Proof that it's real | A sceptic AI checks the claim against the **code** | Agents **re-exploit against the live system** (stronger proof) |
| Joining small problems into one route | Yes (our "chaining" step) | Cloud attack paths (live cloud); route-building in pentests |
| Fixing | Defender writes the change, retries up to 3 times | AutoFix pull requests, patched libraries |
| Re-testing the fix | Attacker re-tries on the fixed code | Re-test against the live system, plus staging smoke tests |
| Infrastructure code | Terraform on AWS | Many formats, plus live cloud scanning |
| Vulnerable libraries | Python; "is the bad code used?" check | ~15 languages, four-level reachability, malware |
| Runs on every change | Not yet | Yes ("Infinite") |
| Self-hosted / offline | Planned | Yes (Aikido Machine, air-gapped) |
| PCI DSS / DORA | Every step linked to **specific requirements**, with the source, a confidence level and a human review status | PCI DSS and DORA reports; depth of mapping unclear |
| Transparency | Open knowledge graph, mappings and reasoning you can inspect | Closed product |
| Maturity | Working prototype on practice projects | Production product with paying fintech customers |

### Where we are behind

- **Proof:** they attack the live system; we only reason over code.
- **Breadth:** languages, file formats, live cloud, runtime, mobile, APIs.
- **Product:** pull requests, CI integration, dashboards, certifications, customers, funding.

### Where we might still be different (needs checking)

1. **Depth of the compliance evidence.** Ours goes down to "this step broke PCI DSS 7.2.1, here's the reason, here's the source, it's medium confidence, and an expert has or hasn't approved it". Theirs looks like "compliance reports" and "evidence for technical controls". If their reports are general, auditor-grade traceability is a real gap.
2. **Transparency.** Our knowledge graph and mappings are open and inspectable, which matters to auditors and researchers.
3. **Lightweight self-hosting.** Their on-prem option is a GPU server. Ours can run on a laptop with an API, or a small local model.
4. **Code-only, before deployment.** We chain infrastructure mistakes and library flaws into one route from code alone, before anything is deployed. They may do this in white-box mode too, which is worth asking.

## 6. Questions to Ask Aikido

1. Do your DORA and PCI DSS reports map each finding to a **specific requirement**, with the reasoning? Or are they general reports?
2. Does your AI pentest **chain** infrastructure-code mistakes and library flaws into one attack route **before deployment**, from code only?
3. What does the on-premise Aikido Machine cost? What do smaller regulated fintechs do if they can't buy one?
4. Would you integrate with, or be interested in, an external compliance-evidence layer that takes your findings and produces auditor-grade evidence?

## 7. What We Can Borrow (Realistic for Us)

The aim is to borrow only what fits our size and **makes our difference visible**, not to copy their platform.

### Quick wins: small effort, big effect on a demo

| Inspired by | Our version | Effort |
| --- | --- | --- |
| "99% fewer false positives" as a headline number | **Measure our noise cut:** the scanner gives 215 warnings on TerraGoat, while the agents confirm a handful of real attack routes. Turn that into one clear number | Very small |
| AutoFix pull requests | Turn the fixes we already produce into **real git branches and pull requests**, with the evidence in the description | Small |
| Cloud attack path pictures | Draw each attack route as a **diagram in the report** (internet → Lambda → role → bucket) | Small |
| Reports for different readers | **Three views:** a one-page management summary; an **auditor view grouped by PCI DSS requirement**; a before-and-after-the-fix report | Small to medium |
| SBOM export | Export each app's library list in CycloneDX format, as evidence for DORA | Small |
| Malware detection | Flag OSV's known **malicious packages** (`MAL-` IDs) as critical | Small |

### Medium: makes it feel like a real product

| Inspired by | Our version | Effort |
| --- | --- | --- |
| Aikido Infinite (test on every change) | A **GitHub Action** that runs the agents on pull requests touching Terraform or `requirements.txt`, **only on what changed and its neighbours** (the knowledge graph knows the neighbours), with a small budget | Medium |
| The AI "exploitability" check for libraries | A small, cheap AI step per library flaw: "given how this code calls the library, can the flaw really be triggered?", with a written reason | Small to medium |
| Scope control, panic button, human approval | A settings file: which folders and resources are in scope, the budget, and which changes need human approval | Small |
| `aikido-mcp` | **Our knowledge graph as an MCP server**, so developers can ask from their AI coding tool: "which PCI DSS rules does this change touch?" | Medium |

### Later: needs infrastructure

| Inspired by | Our version | Effort |
| --- | --- | --- |
| Re-exploiting against the live target | **Sandbox replay:** deploy the code into a throwaway AWS account (or LocalStack) and let the attacker actually try the route. That turns "code-verified" into "exploit-verified" | Large |

### Not realistic for us: skip

- Hundreds of agents attacking live websites, APIs and mobile apps
- Live cloud-account scanning and runtime protection
- Fifteen programming languages
- A hardware appliance
- Malware protection on developer laptops

## 8. Recommendation

1. **Don't build a second Aikido.** They have the money, breadth and customers.
2. **Sharpen our difference:** traceable, requirement-level compliance evidence, transparent and reviewable. If Aikido's reports turn out to be general, this could even work **on top of** tools like Aikido.
3. **Borrow these next** (a few days together):
   1. the noise-cut number
   2. the auditor report grouped by PCI DSS requirement, with attack path diagrams
   3. real pull requests
   4. the knowledge graph as an MCP server
4. **Ask Aikido the questions in section 6.** Their answers decide whether our compliance angle is a real gap or whether we need to pivot.

## Sources

**Aikido's website**
- [Homepage](https://www.aikido.dev/)
- [AI pentesting](https://www.aikido.dev/attack/aipentest)
- [Aikido Infinite](https://www.aikido.dev/attack/infinite?1c2c7792_page=1)
- [Aikido Machine (on-premise)](https://www.aikido.dev/attack/aikido-machine)
- [Infrastructure-as-code scanning](https://www.aikido.dev/cloud/infrastructure-as-a-code-iac)
- [Open-source dependency scanning](https://www.aikido.dev/code/open-source-dependency-scanning-sca)
- [Vulnerability management](https://www.aikido.dev/use-cases/vulnerability-management)
- [Aikido for fintech](https://www.aikido.dev/industries/aikido-for-fintech)
- [Banking and insurance](https://www.aikido.dev/industries/banking-insurance)
- [DORA compliance guide](https://www.aikido.dev/learn/compliance/compliance-frameworks/dora-compliance)
- [Press kit](https://www.aikido.dev/company/press-kit)

**Press coverage**
- [Help Net Security: Aikido Infinite](https://www.helpnetsecurity.com/2026/02/24/aikido-infinite-introduces-continuous-self-remediating-ai-penetration-testing/)
- [SiliconANGLE: Aikido Infinite](https://siliconangle.com/2026/02/24/aikido-security-unveils-infinite-automated-self-securing-software-solution/)
- [The New Stack: self-securing software](https://thenewstack.io/aikido-self-securing-software/)
- [GlobeNewswire: Aikido Infinite announcement](https://www.globenewswire.com/news-release/2026/02/26/3245430/0/en/Aikido-Security-Introduces-Aikido-Infinite-Delivering-the-Industry-s-First-Self-Securing-Software-Solution.html)
- [SiliconANGLE: $60M Series B](https://siliconangle.com/2026/01/14/aikido-security-raises-60m-series-b-1b-valuation-unify-application-security/)
- [SecurityWeek: $60M at $1B valuation](https://www.securityweek.com/aikido-security-raises-60-million-at-1-billion-valuation/)
- [Sifted: unicorn valuation](https://www.sifted.eu/articles/aikido-security-hits-unicorn-valuation-with-60m-series-b-raise/)
