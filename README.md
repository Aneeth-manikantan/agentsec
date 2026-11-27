# agentsec

Compliance-aware agentic security for fintech. AI agents read AWS Terraform code and Python dependencies, find exploitable attack paths, propose fixes, re-check them, and map every finding to PCI DSS and DORA as auditor evidence.

See `../project-scope.md` for the idea and `../fintech-mvp-definition.md` for the full design.

## Setup

```bash
uv sync                      # project dependencies (Python 3.12)
uv tool install checkov      # Terraform scanner, kept in its own environment
brew install hashicorp/tap/terraform
```

Test beds (not committed):

```bash
git clone --depth 1 https://github.com/bridgecrewio/terragoat.git testbeds/terragoat
git clone --depth 1 https://github.com/RhinoSecurityLabs/cloudgoat.git testbeds/cloudgoat
```
