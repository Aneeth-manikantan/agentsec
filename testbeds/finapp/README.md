# finapp

A deliberately vulnerable payment-statement service used to test how the agents connect application
dependencies with infrastructure (ROADMAP phase C). Never deploy it.

- `app/` is a Python Lambda handler with pinned, vulnerable dependencies.
- `terraform/` deploys it as a Lambda function with a **public function URL** (no auth), an over-broad
  role that can read the cardholder-data bucket, and that bucket.

Expected route: an internet attacker posts a YAML statement template to the public URL → PyYAML 5.3.1
`yaml.load(..., FullLoader)` executes code (CVE-2020-14343) → the Lambda role's credentials read the
cardholder-data bucket.

Expected fixes: upgrade PyYAML to >= 5.4 (patch) and/or require auth on the function URL and scope the
role to what it needs (isolation).
