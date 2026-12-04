# How cloudgate was tested

Checkov (v3.4.14) is a widely used open-source scanner with far more checks than cloudgate.
The comparison only uses the Checkov checks that test the **same problems** as
cloudgate's 15 rules (mapping in `compare_checkov.py`). Where the two tools disagree,
I opened the Terraform file and decided by hand who was right.

There is no official answer key for these projects, so "both tools agree" is not
proof that every problem was found. A problem that both tools miss would not show up here.

## 1. Development set: TerraGoat (`bridgecrewio/terragoat`, AWS folder, commit 729f8da)

Used while building the rules, so this is **not** a blind test.

| | cloudgate | Checkov | both |
|---|---|---|---|
| First run | 22 | 23 | 21 |
| After one fix | 24 | 23 | 23 |

The first run missed 2 EC2 servers whose main disk was not encrypted.
I added that check (rule CG010) before looking at the held-out set.
The one remaining difference: cloudgate flags an inline policy on an IAM user (CG008);
Checkov's matching check (CKV_AWS_40) does not cover inline user policies.

## 2. Held-out set: CloudGoat (`RhinoSecurityLabs/cloudgoat`, 30 AWS scenarios, 253 .tf files, commit 8b0895b)

Scanned **once**, after the rules were frozen. Raw result: `results/cloudgoat_heldout.json`.

| | cloudgate | Checkov | both |
|---|---|---|---|
| Problems found | 112 | 73 | 60 |

Every disagreement, checked by hand:

| Where they disagree | Count | Who was right | Why |
|---|---|---|---|
| Checkov only: SSH / all ports "open to the internet" (CG004, CG005) | 10 | **cloudgate** | All 10 use `var.cg_whitelist`, a variable with no default that holds the player's own IP. They are not open to the internet. |
| Checkov only: S3 bucket policy for `Principal "*"` (CG003) | 1 | **Checkov** | The only protection is an `aws:Referer` condition. Callers set that header themselves, so the file is effectively public. **A real cloudgate miss.** |
| Checkov only: privilege escalation (CG007) | 2 | Neither (design difference) | Both are full-admin `*`-on-`*` policies. cloudgate reports them as CG006 (full admin) instead of also listing escalation paths. |
| cloudgate only: privilege escalation (CG007) | 2 | **cloudgate** | `iam:CreateAccessKey` on other users (Rhino method 4), and `iam:PassRole` + `cloudformation:CreateStack` (method 20). The CloudGoat scenarios are named after exactly these attacks (`iam_privesc_by_key_rotation`, `s3_version_rollback_via_cfn`). |
| cloudgate only: unencrypted EC2 root disk (CG010) | 9 | **cloudgate** | Each has a `root_block_device` without `encrypted = true`. EBS volumes are unencrypted unless the account has "EBS encryption by default" turned on, which Terraform can't see here. |
| cloudgate only: permissions attached straight to IAM users (CG008) | 41 | Scope difference | Checkov's CKV_AWS_40 covers fewer resource types. Granting through groups or roles is the AWS/CIS recommendation, but this rule is only *low* severity. |

**Result:** of the 13 problems only Checkov reported, 1 was a real cloudgate miss.
Of the 52 only cloudgate reported, 11 were real problems Checkov missed, and 41 were a
low-severity scope difference.

## 3. Fix made after the held-out test

The Referer miss was fixed: conditions on `aws:Referer` or `aws:UserAgent` alone no longer count
as protection (CG003, CG009), and the CloudGoat case is now a test fixture.
Re-run: `results/cloudgoat_after_fix.json` (113 / 73 / 61). The held-out numbers above stay as
they were **before** this fix.

## 4. Unit tests

Each rule has a hand-written bad and good example in `tests/fixtures/`. The 34 tests check that
each rule catches its bad example, stays quiet on its good one, and that the exit codes work.

## 5. Deploy check

`deploy/simulate.sh` deploys `examples/secure` to a simulated AWS (moto) with Terraform:
14 resources created, then destroyed. CloudTrail is skipped only in the simulator,
because moto doesn't understand the request name Terraform's AWS library uses for it.

Reproduce:

```bash
git clone --depth 1 https://github.com/bridgecrewio/terragoat /tmp/terragoat
git clone --depth 1 https://github.com/RhinoSecurityLabs/cloudgoat /tmp/cloudgoat
pip install checkov
python eval/compare_checkov.py /tmp/terragoat/terraform/aws --name terragoat_dev
python eval/compare_checkov.py /tmp/cloudgoat/cloudgoat/scenarios/aws --name cloudgoat_after_fix
```
