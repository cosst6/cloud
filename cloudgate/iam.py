"""IAM policy checks: admin access, privilege-escalation paths, public principals.

The 21 escalation methods come from Rhino Security Labs,
"AWS IAM Privilege Escalation - Methods and Mitigation".
A policy "has" a method when its Allow statements grant every permission
the method needs (wildcards such as "iam:*" or "*" count).
"""
from __future__ import annotations

from fnmatch import fnmatchcase

# (number, short name, permissions that must ALL be allowed)
PRIVESC_METHODS: list[tuple[int, str, list[str]]] = [
    (1, "Create a new policy version", ["iam:CreatePolicyVersion"]),
    (2, "Set default policy version", ["iam:SetDefaultPolicyVersion"]),
    (3, "Pass a role to a new EC2 instance", ["iam:PassRole", "ec2:RunInstances"]),
    (4, "Create an access key for another user", ["iam:CreateAccessKey"]),
    (5, "Create a console login for a user", ["iam:CreateLoginProfile"]),
    (6, "Change a user's console password", ["iam:UpdateLoginProfile"]),
    (7, "Attach a policy to a user", ["iam:AttachUserPolicy"]),
    (8, "Attach a policy to a group", ["iam:AttachGroupPolicy"]),
    (9, "Attach a policy to a role", ["iam:AttachRolePolicy"]),
    (10, "Write an inline policy on a user", ["iam:PutUserPolicy"]),
    (11, "Write an inline policy on a group", ["iam:PutGroupPolicy"]),
    (12, "Write an inline policy on a role", ["iam:PutRolePolicy"]),
    (13, "Add a user to a group", ["iam:AddUserToGroup"]),
    (14, "Rewrite a role's trust policy", ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"]),
    (15, "Pass a role to a new Lambda and run it",
     ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]),
    (16, "Pass a role to a new Lambda triggered by DynamoDB",
     ["iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"]),
    (17, "Replace an existing Lambda's code", ["lambda:UpdateFunctionCode"]),
    (18, "Pass a role to a Glue dev endpoint", ["iam:PassRole", "glue:CreateDevEndpoint"]),
    (19, "Update a Glue dev endpoint", ["glue:UpdateDevEndpoint"]),
    (20, "Pass a role to CloudFormation", ["iam:PassRole", "cloudformation:CreateStack"]),
    (21, "Pass a role to Data Pipeline",
     ["iam:PassRole", "datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition"]),
]


def _list(x) -> list:
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def statements(policy: dict | None) -> list[dict]:
    if not isinstance(policy, dict):
        return []
    return [s for s in _list(policy.get("Statement")) if isinstance(s, dict)]


def _allow(st: dict) -> bool:
    return str(st.get("Effect", "Allow")).lower() == "allow"


def _matches(pattern: str, action: str) -> bool:
    return fnmatchcase(action.lower(), str(pattern).lower())


def allowed_actions(policy: dict) -> list[str]:
    out = []
    for st in statements(policy):
        if _allow(st):
            out.extend(str(a) for a in _list(st.get("Action")))
    return out


def grants(policy: dict, action: str) -> bool:
    return any(_matches(p, action) for p in allowed_actions(policy))


def is_admin(policy: dict) -> bool:
    """Allow * on * (full admin)."""
    for st in statements(policy):
        if not _allow(st):
            continue
        acts = [str(a) for a in _list(st.get("Action"))]
        res = [str(r) for r in _list(st.get("Resource"))]
        if "*" in acts and "*" in res:
            return True
        if st.get("NotAction") and "*" in res:
            return True   # Allow everything except a few actions
    return False


def privesc_paths(policy: dict) -> list[tuple[int, str, list[str]]]:
    if is_admin(policy):
        return []  # already reported as full admin
    return [m for m in PRIVESC_METHODS if all(grants(policy, p) for p in m[2])]


def public_principal(st: dict) -> bool:
    p = st.get("Principal")
    if p == "*" or p == {"AWS": "*"}:
        return True
    if isinstance(p, dict):
        return any(v == "*" or (isinstance(v, list) and "*" in v) for v in p.values())
    return False


# Condition keys a caller can set to anything they like (AWS warns against
# relying on aws:Referer for access control), so they do not protect a public grant.
SPOOFABLE_KEYS = {"aws:referer", "aws:useragent"}


def protective_condition(st: dict) -> bool:
    cond = st.get("Condition")
    if not isinstance(cond, dict) or not cond:
        return False
    keys = set()
    for inner in cond.values():
        if isinstance(inner, dict):
            keys |= {str(k).lower() for k in inner}
        else:
            return True  # unknown shape (e.g. parsed from a policy document block): assume it protects
    return bool(keys - SPOOFABLE_KEYS)
