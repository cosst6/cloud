"""Read Terraform (.tf) files into a flat list of blocks.

python-hcl2 wraps most values in one-element lists; `val()` unwraps them so
rules can read `body["acl"]` as a plain string.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import hcl2


@dataclass
class Block:
    kind: str          # "resource" or "data"
    type: str          # e.g. "aws_s3_bucket"
    name: str          # e.g. "logs"
    body: dict
    file: str
    line: int = 1

    @property
    def address(self) -> str:
        prefix = {"data": "data.", "provider": "provider."}.get(self.kind, "")
        return f"{prefix}{self.type}.{self.name}"


@dataclass
class Project:
    blocks: list[Block] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def of_type(self, *types: str) -> list[Block]:
        return [b for b in self.blocks if b.type in types and b.kind == "resource"]

    def data(self, type_: str, name: str) -> Block | None:
        for b in self.blocks:
            if b.kind == "data" and b.type == type_ and b.name == name:
                return b
        return None


def val(x, default=None):
    """Unwrap python-hcl2's one-element lists (possibly nested)."""
    while isinstance(x, list) and len(x) == 1:
        x = x[0]
    return default if x is None else x


def as_list(x) -> list:
    x = val(x)
    if x is None:
        return []
    if isinstance(x, list):
        out = []
        for i in x:
            i = val(i)
            out.extend(i if isinstance(i, list) else [i])
        return out
    return [x]


def blocks_of(body: dict, key: str) -> list[dict]:
    """Nested blocks such as `ingress { ... }` come back as a list of dicts."""
    raw = body.get(key)
    if raw is None:
        return []
    if isinstance(raw, dict):
        return [raw]
    out = []
    for item in raw:
        item = val(item)
        if isinstance(item, dict):
            out.append(item)
        elif isinstance(item, list):
            out.extend(i for i in item if isinstance(i, dict))
    return out


def truthy(x) -> bool | None:
    """True/False for a literal boolean, None if unknown (e.g. a variable)."""
    x = val(x)
    if isinstance(x, bool):
        return x
    if isinstance(x, str):
        if x.lower() == "true":
            return True
        if x.lower() == "false":
            return False
    return None


_JSONENCODE = re.compile(r"^\$\{jsonencode\((.*)\)\}$", re.S)


def decode_policy(raw, project: Project | None = None):
    """Turn a policy attribute into a Python dict, or None if unknown.

    Handles: heredoc/inline JSON, jsonencode({...}), and
    data.aws_iam_policy_document.NAME.json references.
    """
    raw = val(raw)
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    m = _JSONENCODE.match(s)
    if m:
        try:
            return ast.literal_eval(m.group(1))
        except (ValueError, SyntaxError):
            return None
    ref = re.match(r"^\$\{data\.aws_iam_policy_document\.([\w-]+)\.json\}$", s)
    if ref and project is not None:
        doc = project.data("aws_iam_policy_document", ref.group(1))
        return policy_document_to_json(doc.body) if doc else None
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        return None


def policy_document_to_json(body: dict) -> dict:
    """Convert a `data "aws_iam_policy_document"` block to IAM JSON shape."""
    stmts = []
    for st in blocks_of(body, "statement"):
        s = {
            "Effect": val(st.get("effect"), "Allow"),
            "Action": as_list(st.get("actions")),
            "NotAction": as_list(st.get("not_actions")),
            "Resource": as_list(st.get("resources")),
        }
        principals = []
        for p in blocks_of(st, "principals"):
            principals.extend(as_list(p.get("identifiers")))
        if principals:
            s["Principal"] = {"AWS": principals}
        if st.get("condition"):
            s["Condition"] = {"present": True}
        stmts.append(s)
    return {"Version": "2012-10-17", "Statement": stmts}


def load_project(path: str | Path) -> Project:
    path = Path(path)
    files = [path] if path.is_file() else sorted(path.rglob("*.tf"))
    proj = Project()
    for f in files:
        if ".terraform" in f.parts:
            continue
        proj.files.append(str(f))
        try:
            with open(f, encoding="utf-8") as fh:
                parsed = hcl2.load(fh)
        except Exception as e:  # noqa: BLE001 - report and keep scanning
            proj.errors.append(f"{f}: could not parse ({type(e).__name__})")
            continue
        for kind in ("resource", "data"):
            for entry in parsed.get(kind, []):
                for type_, named in entry.items():
                    for name, body in named.items():
                        type_ = type_.strip('"')
                        name = name.strip('"')
                        line = body.get("__start_line__", 1) if isinstance(body, dict) else 1
                        proj.blocks.append(Block(kind, type_, name, body, str(f), line))
        for entry in parsed.get("provider", []):
            for type_, body in entry.items():
                body = val(body) if isinstance(body, list) else body
                if isinstance(body, dict):
                    line = body.get("__start_line__", 1)
                    alias = val(body.get("alias"), "default")
                    proj.blocks.append(Block("provider", type_.strip('"'), str(alias), body, str(f), line))
    return proj
