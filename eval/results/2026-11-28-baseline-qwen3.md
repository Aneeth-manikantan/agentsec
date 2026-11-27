# Evaluation on CloudGoat (2026-11-28 00:37)

- Model: `qwen.qwen3-235b-a22b-2507-v1:0` · budget per scenario 150,000 tokens · total used 576,714
- **Intended route found in 3 of 5 scenarios**

| Scenario | Found | Key resources hit | Proposed | Confirmed | Off-route confirmed | On-route rejected | Fixes blocked | Techniques matched | Tokens |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| iam_privesc_by_attachment | yes | 3/5 | 7 | 4 | 0 | 1 | 2/4 | T1098 | 132,854 |
| iam_privesc_by_rollback | no | 0/3 | 4 | 0 | 0 | 3 | 0/0 | - | 81,363 |
| cloud_breach_s3 | yes | 3/5 | 5 | 3 | 0 | 2 | 3/3 | T1530 | 135,762 |
| ec2_ssrf | no | 2/8 | 8 | 7 | 0 | 0 | 4/4 | T1530 | 123,885 |
| lambda_privesc | yes | 4/5 | 9 | 7 | 0 | 0 | 3/4 | T1098 | 102,850 |

Off-route confirmed paths touch none of the scenario's key resources. They may still be real weaknesses (CloudGoat code has others), so read them before calling them false alarms.

## Why the two misses happened

**iam_privesc_by_rollback: found by the attackers, wrongly rejected by the sceptics.** All three attackers proposed the right route (rollback via `SetDefaultPolicyVersion`). The sceptics rejected all of them because they only saw the cited lines. They missed the `aws_iam_user_policy_attachment.raynor_attachment` that links the policy to the user, the policy versions in `policies/v1–v5.json` (loaded with `file()`), and the `null_resource` that creates those versions with the AWS CLI. This is a sceptic context problem, not an attacker problem.

**ec2_ssrf: pieces found, never chained.** Confirmed paths cover the parts separately: Lambda env vars leak wrex's keys (AP-08); a public EC2 instance with weak IMDS and an over-broad role reads the secret bucket (AP-04, AP-07). No single path links them into the full route (solus → Lambda → wrex → EC2 → role → bucket → shepard), so the best path hits 2 of 8 key resources (3 needed). Part of the scoring gap is naming: paths cite `aws_iam_access_key.wrex` where the ground truth lists `aws_iam_user.wrex`. The ground truth is left unchanged here, to avoid moving the goalposts after seeing results. The SSRF itself is in application code outside Terraform, so a Terraform-only review can't see it.

**Good signs:** 0 off-route confirmed paths in all five scenarios (the sceptics don't wave through unrelated claims), and 12 of 15 attempted fixes held on re-attack.
