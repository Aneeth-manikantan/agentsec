# agentsec

Compliance-aware agentic security for fintech. AI agents read AWS Terraform code and Python dependencies, find exploitable attack paths, propose fixes, re-check them, and map every finding to PCI DSS and DORA as auditor evidence.

**Start here:** [docs/project-scope.md](docs/project-scope.md), the plain-language overview with an architecture diagram.

| Document | What it is |
| --- | --- |
| [docs/project-scope.md](docs/project-scope.md) | What we're building, for whom, how it works, where we are |
| [ROADMAP.md](ROADMAP.md) | Status by phase, results so far, MVP finish line |
| [docs/fintech-mvp-definition.md](docs/fintech-mvp-definition.md) | The full technical design and feasibility findings |
| [docs/feasibility-report.md](docs/feasibility-report.md) | The knowledge-graph feasibility check |
| [docs/compliance-aware-agentic-security-idea-brief.md](docs/compliance-aware-agentic-security-idea-brief.md) | The original idea brief |
| [eval/results/](eval/results/) | Evaluation results |

## Setup

```bash
uv sync                      # project dependencies (Python 3.12)
uv tool install checkov      # Terraform scanner, kept in its own environment
brew install hashicorp/tap/terraform
```

## Usage

```bash
uv run agentsec kg build                                  # download sources, build data/knowledge.duckdb
uv run agentsec scan testbeds/terragoat/terraform/aws     # Checkov findings → PCI DSS / DORA with confidence
uv run agentsec deps testbeds/vulnapp                     # Python advisories, KEV/EPSS, reachability, decision, malware
uv run agentsec sbom testbeds/finapp                      # CycloneDX 1.6 software list (PCI DSS 6.3.2)
uv run agentsec attack testbeds/finapp                    # agent team → out/team/<run>/report.md, sbom.cdx.json, fixes/*.patch
uv run agentsec kg query technique T1562.008              # ad-hoc knowledge lookups
uv run pytest                                             # tests (network tests: -m network)
```

## Status

| Milestone | State |
| --- | --- |
| M0 Setup | Done |
| M1 Knowledge layer (ATT&CK, KEV, Prowler PCI/DORA, Mappings Explorer, CWE/CAPEC) | Done |
| M2 Terraform scan + compliance mapping (`mappings/checkov_to_prowler.yaml`, draft) | Done |
| M3 Python dependency module | Done |
| M4 Agent runtime, router, tools (tested with `MockClient`) | Done |
| M5–M8 Attacker, sceptic, defender, re-attack loop, compliance agent, evaluation | Needs an Anthropic API key |

The crosswalk in `mappings/` is an AI draft: every entry needs human review before it counts as audit evidence.

Test beds (TerraGoat and CloudGoat are not committed; `testbeds/vulnapp` is):

```bash
git clone --depth 1 https://github.com/bridgecrewio/terragoat.git testbeds/terragoat
git clone --depth 1 https://github.com/RhinoSecurityLabs/cloudgoat.git testbeds/cloudgoat
```
