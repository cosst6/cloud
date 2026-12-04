"""The checks. Each rule looks at the parsed Terraform and returns findings."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from . import iam
from .hclutil import Block, Project, as_list, blocks_of, decode_policy, truthy, val

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    why: str
    fix: str


@dataclass
class Finding:
    rule: Rule
    address: str
    file: str
    line: int
    detail: str

    def as_dict(self) -> dict:
        return {
            "rule": self.rule.id, "severity": self.rule.severity, "title": self.rule.title,
            "resource": self.address, "file": self.file, "line": self.line,
            "detail": self.detail, "fix": self.rule.fix,
        }


RULES = {r.id: r for r in [
    Rule("CG001", "S3 bucket readable by the whole internet", "critical",
         "A public ACL lets anyone download the bucket's files.",
         'Remove the public ACL (use acl = "private") and keep S3 Block Public Access on.'),
    Rule("CG002", "S3 Block Public Access turned off", "high",
         "Block Public Access is the safety net that stops a mistaken policy or ACL from exposing data.",
         "Set block_public_acls, block_public_policy, ignore_public_acls and restrict_public_buckets to true."),
    Rule("CG003", "S3 bucket policy allows anyone (Principal *)", "critical",
         "A bucket policy with Principal '*' and no condition opens the bucket to every AWS user and the internet.",
         "Name the exact accounts or roles in Principal, or add a Condition (e.g. aws:SourceVpce)."),
    Rule("CG004", "SSH or RDP open to the internet", "high",
         "Port 22/3389 open to 0.0.0.0/0 is constantly scanned and brute-forced.",
         "Allow only your office/VPN range, or use AWS Systems Manager Session Manager instead of open ports."),
    Rule("CG005", "All ports open to the internet", "critical",
         "Every service on the machine becomes reachable by anyone.",
         "Open only the ports the app needs (e.g. 443) and only to the sources that need them."),
    Rule("CG006", "IAM policy gives full admin (* on *)", "critical",
         "If this identity's keys leak, the attacker controls the whole AWS account.",
         "Replace '*' with the specific actions and resources the job needs (least privilege)."),
    Rule("CG007", "IAM policy allows privilege escalation", "high",
         "These permissions let a limited identity give itself more power (Rhino Security Labs methods 1-21).",
         "Remove the listed permissions, or limit Resource to specific ARNs and add conditions."),
    Rule("CG008", "Permissions attached directly to an IAM user", "low",
         "Per-user policies are hard to review; AWS recommends granting through groups or roles.",
         "Attach the policy to an IAM group or role and put the user in the group."),
    Rule("CG009", "IAM role can be assumed by anyone", "critical",
         "A trust policy with Principal '*' lets any AWS account take on this role.",
         "Trust only specific accounts, services or roles, and add an sts:ExternalId condition for third parties."),
    Rule("CG010", "Disk or database not encrypted at rest", "medium",
         "Unencrypted volumes and snapshots expose data if copied or shared.",
         "Set encrypted = true (EBS) or storage_encrypted = true (RDS), ideally with a KMS key."),
    Rule("CG011", "Database reachable from the internet", "high",
         "publicly_accessible = true gives the database a public address.",
         "Set publicly_accessible = false and reach it from inside the VPC."),
    Rule("CG012", "EC2 allows old instance metadata (IMDSv1)", "medium",
         "IMDSv1 can be abused through SSRF bugs to steal the instance's credentials.",
         'Add metadata_options { http_tokens = "required" } to force IMDSv2.'),
    Rule("CG013", "Secret written in plain text", "critical",
         "Anything in a .tf file ends up in git history and state files.",
         "Use a variable marked sensitive, AWS Secrets Manager, or manage_master_user_password = true for RDS."),
    Rule("CG014", "CloudTrail logging weakened", "medium",
         "Without multi-region trails and log validation, attacker activity can go unseen or be tampered with.",
         "Set is_multi_region_trail = true and enable_log_file_validation = true."),
    Rule("CG015", "KMS key rotation off", "low",
         "Rotating keys yearly limits how much data one leaked key version can unlock.",
         "Set enable_key_rotation = true."),
]}


def _f(rule_id: str, b: Block, detail: str, line: int | None = None) -> Finding:
    return Finding(RULES[rule_id], b.address, b.file, line or b.line, detail)


# ---------- S3 ----------
PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}


def check_s3(p: Project) -> list[Finding]:
    out = []
    for b in p.of_type("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = val(b.body.get("acl"))
        if isinstance(acl, str) and acl in PUBLIC_ACLS:
            out.append(_f("CG001", b, f'acl = "{acl}"'))
    flags = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
    for b in p.of_type("aws_s3_bucket_public_access_block"):
        off = [k for k in flags if truthy(b.body.get(k)) is False or k not in b.body]
        if off:
            out.append(_f("CG002", b, "off or missing: " + ", ".join(off)))
    for b in p.of_type("aws_s3_bucket_policy"):
        pol = decode_policy(b.body.get("policy"), p)
        for st in iam.statements(pol):
            if iam._allow(st) and iam.public_principal(st) and not iam.protective_condition(st):
                acts = st.get("Action")
                out.append(_f("CG003", b, f"Principal '*' allowed {acts}"))
                break
    return out


# ---------- Network ----------
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
WORLD = {"0.0.0.0/0", "::/0"}


def _port_range(rule: dict):
    proto = str(val(rule.get("protocol"), val(rule.get("ip_protocol"), "")))
    fp, tp = val(rule.get("from_port")), val(rule.get("to_port"))
    try:
        fp, tp = int(fp), int(tp)
    except (TypeError, ValueError):
        fp = tp = None
    return proto, fp, tp


def _check_ingress(b: Block, rule: dict, out: list, line=None):
    cidrs = set(as_list(rule.get("cidr_blocks"))) | set(as_list(rule.get("ipv6_cidr_blocks")))
    for k in ("cidr_ipv4", "cidr_ipv6"):
        if rule.get(k) is not None:
            cidrs.add(val(rule.get(k)))
    open_to = cidrs & WORLD
    if not open_to:
        return
    proto, fp, tp = _port_range(rule)
    src = "/".join(sorted(open_to))
    if proto in ("-1", "all") or (fp == 0 and tp in (0, 65535)):
        out.append(_f("CG005", b, f"all ports open to {src}", line))
        return
    if fp is None:
        return
    hit = [n for port, n in ADMIN_PORTS.items() if fp <= port <= tp]
    if hit:
        out.append(_f("CG004", b, f"{'/'.join(hit)} (ports {fp}-{tp}) open to {src}", line))


def check_network(p: Project) -> list[Finding]:
    out = []
    for b in p.of_type("aws_security_group"):
        for rule in blocks_of(b.body, "ingress"):
            _check_ingress(b, rule, out)
    for b in p.of_type("aws_security_group_rule"):
        if val(b.body.get("type")) == "ingress":
            _check_ingress(b, b.body, out)
    for b in p.of_type("aws_vpc_security_group_ingress_rule"):
        _check_ingress(b, b.body, out)
    return out


# ---------- IAM ----------
POLICY_TYPES = ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def check_iam(p: Project) -> list[Finding]:
    out = []
    for b in p.of_type(*POLICY_TYPES):
        pol = decode_policy(b.body.get("policy"), p)
        if pol is None:
            continue
        if iam.is_admin(pol):
            out.append(_f("CG006", b, "Allow * on Resource *"))
        for num, name, perms in iam.privesc_paths(pol):
            out.append(_f("CG007", b, f"method {num}: {name} ({' + '.join(perms)})"))
    referenced = set()
    for b in p.blocks:
        for attr in ("policy", "assume_role_policy"):
            v = val(b.body.get(attr)) if isinstance(b.body, dict) else None
            if isinstance(v, str):
                referenced.update(re.findall(r"data\.aws_iam_policy_document\.([\w-]+)\.json", v))
    for b in p.blocks:
        if b.kind == "data" and b.type == "aws_iam_policy_document" and b.name not in referenced:
            pol = decode_policy("${data.aws_iam_policy_document.%s.json}" % b.name, p)
            if pol and iam.is_admin(pol):
                out.append(_f("CG006", b, "Allow * on Resource *"))
            for num, name, perms in iam.privesc_paths(pol or {}):
                out.append(_f("CG007", b, f"method {num}: {name} ({' + '.join(perms)})"))
    for b in p.of_type("aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment",
                       "aws_iam_group_policy_attachment", "aws_iam_policy_attachment"):
        if val(b.body.get("policy_arn")) == ADMIN_ARN:
            out.append(_f("CG006", b, "attaches AWS AdministratorAccess"))
    for b in p.of_type("aws_iam_user_policy", "aws_iam_user_policy_attachment"):
        out.append(_f("CG008", b, "policy attached straight to a user"))
    for b in p.of_type("aws_iam_policy_attachment"):
        if as_list(b.body.get("users")):
            out.append(_f("CG008", b, "policy attached straight to users"))
    for b in p.of_type("aws_iam_role"):
        pol = decode_policy(b.body.get("assume_role_policy"), p)
        for st in iam.statements(pol):
            if iam._allow(st) and iam.public_principal(st) and not iam.protective_condition(st):
                out.append(_f("CG009", b, "trust policy Principal '*'"))
                break
    return out


# ---------- Data at rest / databases / compute ----------
def check_storage_compute(p: Project) -> list[Finding]:
    out = []
    for b in p.of_type("aws_ebs_volume"):
        enc = b.body.get("encrypted")
        if enc is None or truthy(enc) is False:
            out.append(_f("CG010", b, "EBS volume: encrypted is not true"))
    for b in p.of_type("aws_instance", "aws_launch_configuration"):
        disks = blocks_of(b.body, "root_block_device") or [{}]   # no block = default, unencrypted
        disks += blocks_of(b.body, "ebs_block_device")
        if any(truthy(d.get("encrypted")) is not True and not d.get("snapshot_id") for d in disks):
            out.append(_f("CG010", b, "a root/EBS disk has encrypted not set to true"))
    for b in p.of_type("aws_db_instance", "aws_rds_cluster", "aws_neptune_cluster", "aws_docdb_cluster"):
        enc = b.body.get("storage_encrypted")
        if enc is None or truthy(enc) is False:
            out.append(_f("CG010", b, "storage_encrypted is not true"))
        if truthy(b.body.get("publicly_accessible")) is True:
            out.append(_f("CG011", b, "publicly_accessible = true"))
    for b in p.of_type("aws_instance", "aws_launch_template"):
        md = blocks_of(b.body, "metadata_options")
        tokens = val(md[0].get("http_tokens")) if md else None
        if tokens != "required":
            out.append(_f("CG012", b, f"http_tokens = {tokens!r} (needs 'required')"))
    for b in p.of_type("aws_cloudtrail"):
        bad = []
        if truthy(b.body.get("is_multi_region_trail")) is not True:
            bad.append("is_multi_region_trail")
        if truthy(b.body.get("enable_log_file_validation")) is not True:
            bad.append("enable_log_file_validation")
        if bad:
            out.append(_f("CG014", b, "not true: " + ", ".join(bad)))
    for b in p.of_type("aws_kms_key"):
        spec = val(b.body.get("customer_master_key_spec"), "SYMMETRIC_DEFAULT")
        if spec == "SYMMETRIC_DEFAULT" and truthy(b.body.get("enable_key_rotation")) is not True:
            out.append(_f("CG015", b, "enable_key_rotation is not true"))
    return out


# ---------- Secrets ----------
AWS_KEY = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")
SECRET_ATTRS = ("password", "master_password", "secret_key", "access_key")


def check_secrets(p: Project) -> list[Finding]:
    out = []
    for b in p.blocks:
        if b.kind not in ("resource", "provider"):
            continue
        for attr in SECRET_ATTRS:
            v = val(b.body.get(attr))
            if isinstance(v, str) and v and "${" not in v and not AWS_KEY.search(v):
                out.append(_f("CG013", b, f"{attr} is a literal value"))
    seen = set()
    for f in p.files:
        for i, text in enumerate(Path(f).read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if AWS_KEY.search(text) and (f, i) not in seen:
                seen.add((f, i))
                out.append(Finding(RULES["CG013"], f"{Path(f).name}:{i}", f, i, "AWS access key ID in file"))
    return out


CHECKS = [check_s3, check_network, check_iam, check_storage_compute, check_secrets]


def scan(p: Project) -> list[Finding]:
    found = [f for check in CHECKS for f in check(p)]
    found.sort(key=lambda f: (SEVERITY_ORDER[f.rule.severity], f.file, f.line))
    return found
