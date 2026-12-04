# cloudgate: stop risky AWS settings before they go live

Companies build their AWS setups with **Terraform**, code that describes servers,
storage and permissions. One wrong line, like a bucket set to `public-read` or a
permission set to `*`, can expose data to the whole internet.

**cloudgate** reads Terraform code and blocks a pull request when it finds the
mistakes attackers use most. It explains each problem in plain words and says how to fix it.

```
$ python -m cloudgate examples/insecure
[CRIT] CG001 S3 bucket readable by the whole internet
       aws_s3_bucket.uploads  (main.tf:13)
       what: acl = "public-read"
       fix:  Remove the public ACL (use acl = "private") and keep S3 Block Public Access on.
[HIGH] CG007 IAM policy allows privilege escalation
       aws_iam_user_policy.deployer  (main.tf:61)
       what: method 3: Pass a role to a new EC2 instance (iam:PassRole + ec2:RunInstances)
       fix:  Remove the listed permissions, or limit Resource to specific ARNs and add conditions.
...
18 problems: 6 critical, 6 high, 4 medium, 2 low        (exit code 1 = merge blocked)
```

## Why these checks

- In the ISC2 2025 survey of 16,029 security workers, cloud security was the
  second most-needed skill (36%), after AI (41%).
- Most cloud breaches start with **identity (IAM) mistakes and wrong settings**, not
  clever new attacks. So most rules target permissions, public access and open ports.
- **Privilege escalation** (rule CG007) checks all 21 methods from Rhino Security Labs'
  AWS research. It names the exact method, e.g. *"method 20: iam:PassRole + cloudformation:CreateStack"*,
  so a reviewer sees *why* a permission is dangerous.

## Results

| Test | What it shows |
|---|---|
| **34 unit tests** | Every rule catches a hand-written bad example and stays quiet on a good one |
| **Held-out test** on CloudGoat (30 vulnerable AWS scenarios, 253 files), scanned once with frozen rules | cloudgate found 112 problems, Checkov 73, both 60. I checked every disagreement by hand. cloudgate had **1 real miss**, and Checkov **missed 11 real problems** that cloudgate caught, including 2 privilege-escalation paths |
| **Development test** on TerraGoat | After one fix: 24 found by cloudgate, 23 by Checkov, 23 by both |
| **Simulated deploy** | The fixed example deploys with Terraform to a simulated AWS: 14 resources created, then removed |

Full details, every disagreement, and the one fix made afterwards: [eval/REVIEW.md](eval/REVIEW.md).

**Fair comparison note:** Checkov is a much larger tool with over 1,000 checks. The comparison only uses
the Checkov checks that test the same 15 problems. Agreement between two tools is not proof
that nothing was missed.

## The 15 rules

| ID | Severity | Problem |
|---|---|---|
| CG001 | critical | S3 bucket readable by the whole internet |
| CG002 | high | S3 Block Public Access turned off |
| CG003 | critical | S3 bucket policy allows anyone (Principal `*`), including fake "protection" via the Referer header |
| CG004 | high | SSH or RDP open to the internet |
| CG005 | critical | All ports open to the internet |
| CG006 | critical | IAM policy gives full admin (`*` on `*`) |
| CG007 | high | IAM policy allows privilege escalation (21 known methods) |
| CG008 | low | Permissions attached directly to an IAM user |
| CG009 | critical | IAM role can be assumed by anyone |
| CG010 | medium | Disk or database not encrypted at rest |
| CG011 | high | Database reachable from the internet |
| CG012 | medium | EC2 allows old instance metadata (IMDSv1) |
| CG013 | critical | Secret (password, AWS key) written in plain text |
| CG014 | medium | CloudTrail logging weakened |
| CG015 | low | KMS key rotation off |

## Run it

```bash
pip install -r requirements.txt
python -m cloudgate path/to/terraform                 # readable report
python -m cloudgate . --format sarif --output r.sarif  # for GitHub code scanning
python -m cloudgate . --fail-on critical --skip CG008  # tune strictness
python -m pytest -q tests                              # run the tests
# Install Checkov (for eval/) in its own virtualenv: it ships a fork of the same HCL parser.
bash deploy/simulate.sh                                # deploy to a simulated AWS (needs Terraform + moto)
```

## How it fits into GitHub

`.github/workflows/cloudgate.yml` runs on every pull request:

1. **test**: the unit tests, plus a check that the insecure example really gets blocked.
2. **gate**: scans the code, uploads the report to the repo's *Security > Code scanning* tab,
   and fails the pull request on any high or critical problem.
3. **simulated-deploy**: deploys the secure example to moto (a simulated AWS). No account needed.

## Run it on real AWS (optional, free)

`.github/workflows/aws-plan.yml` logs in to a real AWS account using **OIDC**:
GitHub hands out a short-lived token, so no AWS password or key is stored anywhere.
It then runs `terraform plan`, which only *reads* from AWS and creates nothing.

One-time setup in the AWS console:

1. **IAM > Identity providers > Add provider**: OpenID Connect, URL
   `https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`.
2. **IAM > Roles > Create role > Web identity**: pick that provider, then attach the `ReadOnlyAccess` policy.
   Name it `github-cloudgate-plan`.
3. Edit the role's **trust policy** so only this repo's `main` branch can use it:
   ```json
   "Condition": {
     "StringEquals": {
       "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
       "token.actions.githubusercontent.com:sub": "repo:cosst6/cloud:ref:refs/heads/main"
     }
   }
   ```
4. In GitHub, go to **Settings > Secrets and variables > Actions**, and add a secret named `AWS_ROLE_ARN`
   with the role's ARN.
5. Go to **Actions > real AWS plan (manual) > Run workflow**.

## Limits (honest list)

- AWS and Terraform only. Modules from other repos aren't downloaded, and variables aren't
  resolved. A setting hidden behind a variable is skipped rather than guessed.
- 15 rules is a focused set, not a full benchmark like CIS. Use it alongside a broad tool.
- CG010 can't see account-wide "EBS encryption by default". If you've turned that on,
  skip the rule for disks.
- In the simulated deploy, CloudTrail is skipped, because moto doesn't understand the request name Terraform uses for it.

## Layout

```
cloudgate/   scanner: hclutil.py (read .tf), rules.py (15 rules), iam.py (policy logic), report.py, cli.py
tests/       34 tests + a bad/good example for every rule
examples/    the same small app written insecurely and securely
deploy/      simulated AWS deploy (moto)
eval/        Checkov comparison script, results, and hand review
```

Sources: ISC2 2025 Cybersecurity Workforce Study; Rhino Security Labs, "AWS IAM Privilege
Escalation – Methods and Mitigation"; GitHub Docs, "Configuring OpenID Connect in Amazon Web Services".
