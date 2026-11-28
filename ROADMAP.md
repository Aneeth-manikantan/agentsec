# Development Plan

*28 November 2026, after the first live agent run.*

## Where we are

Milestones M0–M4 are built, and a first cut of the agent team runs end to end on Amazon Bedrock (Qwen3-235B).

**First live run (TerraGoat, `out/team/20261128-000212/`):**

| | Result |
| --- | --- |
| Attacker agents | 3 in parallel (identity, data, network), 9 attack paths proposed |
| Sceptic agents | 5 confirmed, 4 rejected |
| Defender agents | 4 fixes attempted: 1 blocked the path on re-attack, 2 only partly fixed it, 1 could not be applied (its edit text didn't match the file) |
| Compliance | Every path got PCI DSS / DORA links, but too many (up to 97 per path). The privilege-escalation path has no PCI DSS link at all |
| Cost | 127 model calls, ~680k input tokens, ~21k output tokens, about 2.5 minutes |

**What the run taught us:**

1. **Compliance links per path are too noisy.** They include every scanner finding on every resource the path touches, not just the steps that matter. This is the same problem as the broad NIST route in the feasibility check.
2. **Sceptics are inconsistent.** One rejected a hard-coded-credentials path that another sceptic confirmed in a near-identical path.
3. **Defender edits are fragile.** One edit failed because its `find` text didn't match the file exactly, and two fixes didn't fully close the path.
4. **Input tokens dominate.** Each agent resends its whole conversation every turn. Tool output needs to be smaller.
5. **The privilege-escalation → PCI DSS gap is real**, exactly as the feasibility check predicted.

## Progress log

| Date | Item | State |
| --- | --- | --- |
| 28 Nov | A1 per-step compliance from cited, scanner-confirmed checks, aggregated to PCI DSS requirement level | Done |
| 28 Nov | A2 defender ↔ re-attack loop, up to 3 rounds with feedback, whitespace-tolerant edits | Done |
| 28 Nov | Token budget (`--token-budget` / `AGENTSEC_TOKEN_BUDGET`): per-agent allowances checked before each call, graceful hand-in | Done. The first budgeted run (150k) overshot by 13% and starved sceptics and defenders; fixed in `dc85260`, not yet re-run |

| 28 Nov | Sceptics get the cited code in their prompt; unused budget rolls over; default budget 450k | Done. 450k run: 400k used, 9 paths, 7 confirmed, 2 rejected, 0 uncertain, 4 of 4 fixes blocked |
| 28 Nov | B1 AWS Security Hub as a second source (140 PCI DSS v4.0.1 controls parsed from the AWS docs) | Done. 11 check→requirement links on TerraGoat now reach high confidence |
| 28 Nov | B2 `agentsec map-gaps`: agent drafts NIST IR 8477 links for unlinked checks | Done. 69 draft links for 39 of 40 checks, 26.7k tokens. Privilege escalation → PCI DSS 7.2.1 (draft) |
| 28 Nov | B3 `agentsec review`: human accept / reject / edit, recorded with name and date | Done. **No mappings reviewed yet: needs a human** |
| 28 Nov | D1 `agentsec eval`: CloudGoat ground truth (5 scenarios) and scoring | **Baseline: route found in 3 of 5** (Qwen3, 150k per scenario, 577k total). See `eval/results/2026-11-28-baseline-qwen3.md` |

| 28 Nov | Sceptic context: cited blocks in full, linked resources (attachments, provisioners) and loaded files (`file()`, `file://`) for sceptics and re-attacks | Done (`iac/context.py`). Not yet re-evaluated |
| 28 Nov | Chaining: confirmed paths one reference apart are grouped; a chainer agent joins them into one route, a sceptic checks it, and confirmed chains are fixed first | Done. Not yet re-evaluated |

| 28 Nov | **C** Dependencies in the agent team: workloads linked to their code (`data.archive_file` → Lambda), dependency scan before the attack, a 4th "application" attacker when reachable flaws exist, defenders upgrade the pinned version (patch) or isolate in Terraform, deterministic re-check of the pin, PCI DSS 6.3.1 / 6.3.3 / 6.4.1 and DORA Art. 9 evidence (draft), report section with flagged dates | Done and tested live on finapp (3 runs, ~140k tokens each). Run 1: route found, sceptics wrongly rejected 3 dependency paths, no 6.3.x evidence. Run 2 (after giving sceptics the dependency context and auto-linking CVE evidence): 8 of 8 confirmed, 0 wrongly rejected, but 0 of 4 fixes held (defenders guessed file contents on a too-thin budget). Run 3 (defenders get the current code; chains replace their pieces; fixes sized to budget): **route found 4/4, 5 of 5 confirmed, the chained route fixed in 1 round by upgrading PyYAML 5.3.1 → 5.4 (re-checked as resolved), re-attack blocked**. Not covered yet: the "isolate" branch (no scenario without a fix) |

| 28 Nov | **GraphRAG / complete knowledge graph**: one `node`/`edge` graph in knowledge.duckdb (5,293 nodes, 16,341 links across ATT&CK, KEV, CWE, CAPEC, Mappings Explorer, Prowler, Security Hub, NIST, CRI, PCI DSS, DORA, our crosswalk and gap mappings); each run joins the repository's own resources (references, failing checks, vulnerable code, resource type → AWS service → typical techniques); agents get a graph summary per resource in their prompt plus `graph_neighbourhood`, `graph_paths` and `search_knowledge` (BM25, offline) tools; `agentsec kg graph` / `kg search` for humans | Done (74 tests). Not yet evaluated |

**What the baseline says to fix next:**
1. ~~**Sceptic context:**~~ (done) give sceptics the resources linked to the cited ones (attachments, `file()` JSON, provisioners), not just the cited lines. That alone caused the rollback miss: 6 correct paths across the eval were wrongly rejected.
2. ~~**Cross-identity chaining:**~~ (done) attackers find the pieces (leaked keys, then what those keys can do) but don't join them into one path. Add a "chain" step that merges confirmed paths sharing a credential or resource.
3. Then **A4** (two sceptics with a tie-breaker), re-run `agentsec eval`, and compare with the baseline.

**Found while building B2:** Prowler's DORA mapping links IAM privilege-escalation checks to DORA **Article 30**, which is about contractual provisions with ICT third-party providers. That looks wrong. Treat Prowler's DORA links with caution until reviewed (B5).

**Budgeted run, 150k (`out/team/20261128-001328/`):** 7 paths, 3 confirmed, 2 fixed and blocked on re-attack, 1 stopped by the budget. Compliance per path dropped from up to 97 links to requirement-level lists. Sceptic and defender quality was low in this run, because the attackers used about 92% of the budget.

## Phase A: Make the agent team reliable

| # | Task | Done when |
| --- | --- | --- |
| A1 | Link compliance only to the scanner checks cited as evidence in each step, shown per step | No path has more than ~10 compliance links, and each one traces to a specific step |
| A2 | Defender retry loop: if an edit fails to apply or the re-attack still succeeds, send the error back and try again (up to 3 rounds) | Every confirmed path ends either blocked or explicitly "needs human" |
| A3 | `terraform validate` on every fix (needs a one-time AWS provider download, about 100 MB) | Fixes are checked by Terraform itself, not only by the HCL parser |
| A4 | Two sceptics per path; if they disagree, a third decides (the router's escalation rule) | Sceptic agreement is measured and logged |
| A5 | Merge duplicate paths across attackers, and score each attacker (paths confirmed, paths fixed) | The "competing attackers" from the brief, measured |
| A6 | Token budget: smaller tool outputs, trimmed history, a budget per agent | Input tokens per run roughly halved |
| A7 | Fix all confirmed paths, not just the top 4 | No confirmed path left unfixed |

## Phase B: Close the Terraform → compliance gap (the core of the product)

| # | Task | Done when |
| --- | --- | --- |
| B1 | Add AWS Security Hub's PCI DSS v4.0.1 checks as a second independent source | Links agreed by Prowler and AWS reach "high" confidence |
| B2 | Gap mappings: the 27 checks with no Prowler equivalent, plus privilege escalation, mapped directly to PCI DSS and DORA by an agent using the NIST IR 8477 method | Each draft has a relationship type, a reason and a requirement number |
| B3 | Review workflow: `agentsec review` lists draft links and records approve or reject, with the reviewer's name | No link is used as evidence without a review status |
| B4 | Scale the crosswalk from TerraGoat's 95 checks to all Checkov AWS checks (automatic shortlist, agent draft, human review) | Coverage report: % of Checkov AWS checks with a reviewed link |
| B5 | DORA through the CRI Profile, if its licence allows it. Otherwise CIS Controls or ETSI | DORA links at RTS 2024/1774 level, not just article level |

*Needs from you: the PCI DSS v4.0.1 PDF (free from the PCI SSC after accepting the licence, internal use only) and a reviewer with PCI DSS knowledge for B3.*

## Phase C: Bring dependencies into the agent team

| # | Task |
| --- | --- |
| C1 | Feed reachable dependency vulnerabilities to the attackers as possible entry points (e.g. a vulnerable library on an internet-facing EC2 instance) |
| C2 | For the "isolate" policy decision, the defender proposes the isolation as a Terraform change (security group, WAF rule, reduced IAM permissions) |
| C3 | Dependency fixes as upgrade edits to the lockfile, with evidence dates for PCI DSS 6.3.3 |

## Phase D: Measure it

| # | Task |
| --- | --- |
| D1 | Ground truth from CloudGoat scenarios (each has a known attack path): does the team find it? |
| D2 | Metrics per run: paths found, false alarms (rejected or wrong), fixes that hold, tokens per confirmed path |
| D3 | Compare models on the same runs: Qwen3 on Bedrock vs Claude (Bedrock or Anthropic API), to size the model gap from the brief |
| D4 | Agreement between compliance mappings and a human reviewer, using a chance-corrected score |

## Phase E: Towards a product

| # | Task |
| --- | --- |
| E1 | Output real pull requests: a git branch per fix, with the evidence in the PR description |
| E2 | Kubernetes manifests and Helm charts as a second input |
| E3 | Auditor-ready report (PDF), grouped by PCI DSS requirement |
| E4 | Run in CI on every change to the infrastructure repo |
| E5 | Self-hosted deployment, with the one-way signed update feed for the knowledge graph |

## Suggested order

A1 → A2 → B1 → B2 → B3 → D1 → A4–A7 → C → B4–B5 → E.

A1 and A2 make each run trustworthy. B1–B3 build the compliance layer that is the product's real value. D1 gives a ground truth to measure everything else against.
