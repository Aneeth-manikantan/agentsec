# Roadmap

*Last updated 28 November 2026. The plain-language overview is in [docs/project-scope.md](docs/project-scope.md).*

## Where we are

The MVP pipeline works end to end on test projects, using Qwen3-235B on Amazon Bedrock:

knowledge graph → scanners and dependency scan → 4 parallel attackers → sceptics → chaining → defenders (up to 3 rounds) → re-attack → PCI DSS / DORA evidence report.

Every run has a hard token budget (default 450k) and a live log.

**Next step:** run the full evaluation (6 scenarios) to measure everything built since the 3-of-5 baseline.

## Status by phase

| Phase | Item | Status |
| --- | --- | --- |
| **Foundation** | M0 setup · M1 knowledge layer · M2 Terraform scan + compliance mapper · M3 Python dependency module · M4 agent runtime and router | ✅ Done |
| **A. Reliable agent team** | A1 compliance only from cited, scanner-confirmed evidence, per step | ✅ Done |
| | A2 defender ↔ re-attack loop, up to 3 rounds with feedback | ✅ Done |
| | Token budget: per-agent allowances, graceful hand-in, 450k default, live log | ✅ Done |
| | Sceptics and re-attacks see linked resources and loaded files, not just cited lines | ✅ Done |
| | Chaining: connected confirmed paths joined into one route | ✅ Done |
| | Defenders get the current code; chains replace their pieces; fixes sized to the budget | ✅ Done |
| | A3 `terraform validate` on every fix (needs a one-time provider download) | ⏳ Later |
| | A4 two sceptics per path with a tie-breaker | ⏸ Parked: only if the evaluation shows sceptics contradicting each other |
| | A5 score attackers · A6 trim token use · A7 fix every confirmed path | ⏳ Later |
| **B. Compliance layer** | B1 AWS Security Hub as a second source (140 PCI DSS v4.0.1 controls) | ✅ Done |
| | B2 `agentsec map-gaps`: AI-drafted links for unlinked checks (NIST IR 8477) | ✅ Done (69 drafts) |
| | B3 `agentsec review`: human accept / reject / edit | ✅ Built. ❗ **No mappings reviewed yet: needs a person** |
| | B4 crosswalk for all Checkov AWS checks (now: TerraGoat's 95) | ⏳ Later |
| | B5 DORA through the CRI Profile (check its licence first) | ⏳ Later |
| **C. Dependencies in the team** | Workload ↔ code linking, dependency scan, "application" attacker, patch or isolate, CVE evidence (PCI DSS 6.3.x) | ✅ Done, tested live on finapp |
| | The "isolate" branch (no fix available) | ❗ Not tested yet: needs a scenario without a fix |
| **GraphRAG** | One connected knowledge graph (5,293 nodes, 16,341 links), joined to each scanned repository; graph summary in prompts; graph and search tools | ✅ Done |
| | Paths stop at requirements; retired techniques hidden from search | ✅ Done |
| | Graph tested end to end: no broken links, every node named, sub-techniques linked to parents, tools accept bare IDs and explain bad input, CLI commands checked. Live run on finapp: the repository's 6 resources joined to the graph (5,418 nodes), agents called `graph_neighbourhood` 8× and `graph_paths` 1× next to the other knowledge tools; 9 of 9 paths confirmed, chained route fixed in 2 rounds | ✅ Verified |
| **Report** (ideas from [competitors/Aikido.md](docs/competitors/Aikido.md)) | "At a glance" noise cut (warnings on a confirmed route vs all warnings) · Mermaid diagram per attack route · auditor view by requirement, with status per weakness (`fixed` / `route blocked, weakness open` / `open`) | ✅ Done |
| | Software list (`agentsec sbom`, CycloneDX 1.6, schema-validated; also written on every `attack` run) for PCI DSS 6.3.2 · known-malware flag from OSV `MAL-` records (decision `remove`, critical, whatever the reachability) · every fix saved as a patch file (`fixes/`, or `fixes/unverified/` when the re-attack was not blocked) | ✅ Done |
| **D. Measurement** | D1 `agentsec eval` on CloudGoat + finapp | ✅ Built. Baseline 3 of 5. ▶ **Re-run next** |
| | D3 compare Qwen3 with Claude on the same evaluation | ⏳ After the re-run |
| **E. Product** | Pull requests, Kubernetes, auditor PDF, CI, self-hosting, signed update feed | ⏳ After the MVP |

## Results so far

| Run | What it showed |
| --- | --- |
| First TerraGoat run (no budget) | 9 paths, 5 confirmed, 1 of 4 fixes held. Compliance links far too noisy (up to 97 per path) |
| TerraGoat at 450k | 400k used. 7 of 9 confirmed, 0 uncertain, 4 of 4 fixes held |
| **CloudGoat baseline** (5 scenarios, 150k each) | **Real route found in 3 of 5.** Misses: correct paths wrongly rejected by sceptics (missing context), and a route found only in pieces. Both causes have since been fixed. Details: `eval/results/2026-11-28-baseline-qwen3.md` |
| finapp, 3 runs (phase C) | Final run: full route found (4 of 4 key resources), 5 of 5 confirmed, chained route fixed in one round by upgrading PyYAML 5.3.1 → 5.4, re-attack blocked |

## Open issues to remember

- **Prowler's DORA mapping looks wrong in places.** It links IAM privilege-escalation checks to DORA Article 30 (contracts with ICT third-party providers). Treat Prowler's DORA links with caution until reviewed.
- **The AI-drafted mappings are overconfident.** The gap agent rated most links 0.9 or higher, some of them weak (for example X-Ray tracing → PCI DSS 10.2.1). That's why they stay low confidence until reviewed.
- **`mappings/resource_types.yaml` is our own curated draft**, linking resource types to AWS services and typical attacks. It needs review too.
- **Code only.** No live exploitation, and bugs that live only in application logic (like the SSRF in CloudGoat's ec2_ssrf) are out of reach of a Terraform review.

## MVP finish line

1. ▶ Evaluation re-run, recorded next to the baseline
2. Human review of at least a sample of the compliance mappings
3. README with a one-command demo and an honest "known limitations" section
4. One example evidence report kept in the repository
