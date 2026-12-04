"""Every rule must flag its bad example and stay quiet on its good example."""
from pathlib import Path

import pytest

from cloudgate.cli import main
from cloudgate.hclutil import load_project
from cloudgate.rules import RULES, scan

FIX = Path(__file__).parent / "fixtures"

# How many problems of that rule each bad.tf contains (counted by hand).
EXPECTED_BAD = {
    "CG001": 2, "CG002": 2, "CG003": 2, "CG004": 3, "CG005": 2,
    "CG006": 3, "CG007": 4, "CG008": 2, "CG009": 1, "CG010": 4,
    "CG011": 1, "CG012": 2, "CG013": 2, "CG014": 1, "CG015": 1,
}


def ids(path):
    return [f.rule.id for f in scan(load_project(path))]


def test_every_rule_has_fixtures():
    assert set(EXPECTED_BAD) == set(RULES)
    for rid in RULES:
        assert (FIX / rid / "bad.tf").exists() and (FIX / rid / "good.tf").exists()


@pytest.mark.parametrize("rid", sorted(EXPECTED_BAD))
def test_bad_is_caught(rid):
    assert ids(FIX / rid / "bad.tf").count(rid) == EXPECTED_BAD[rid]


@pytest.mark.parametrize("rid", sorted(EXPECTED_BAD))
def test_good_is_clean(rid):
    assert rid not in ids(FIX / rid / "good.tf")


def test_privesc_names_the_method():
    found = scan(load_project(FIX / "CG007" / "bad.tf"))
    details = " ".join(f.detail for f in found)
    assert "method 15" in details and "method 7" in details


def test_exit_codes(tmp_path):
    assert main([str(FIX / "CG005" / "bad.tf")]) == 1                   # critical fails
    assert main([str(FIX / "CG015" / "bad.tf")]) == 0                   # low passes by default
    assert main([str(FIX / "CG015" / "bad.tf"), "--fail-on", "low"]) == 1
    assert main([str(FIX / "CG005" / "bad.tf"), "--skip", "CG005"]) == 0


def test_examples():
    root = Path(__file__).parent.parent / "examples"
    assert ids(root / "secure") == []
    assert len(ids(root / "insecure")) >= 10
