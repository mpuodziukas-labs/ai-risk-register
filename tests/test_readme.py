"""README numbers must match what the tools print, and the suite must collect from any directory."""
import csv
import os
import re
import subprocess
import sys

import mutants
from helpers import ROOT

README = os.path.join(ROOT, "README.md")


def readme():
    with open(README, encoding="utf-8") as fh:
        return fh.read()


def case_count():
    root = os.path.join(ROOT, "cases")
    return len([n for n in os.listdir(root) if os.path.isdir(os.path.join(root, n))])


def test_case_counts_in_readme_match_cases_folder():
    n = case_count()
    assert n > 0
    found = re.findall(r"cases: (\d+)/(\d+) match", readme())
    assert found, "README shows no 'cases: N/N match' line"
    assert all(a == b == str(n) for a, b in found), (found, n)


def test_case_count_in_verify_script_matches_cases_folder():
    with open(os.path.join(ROOT, "scripts", "verify.sh"), encoding="utf-8") as fh:
        text = fh.read()
    found = set(re.findall(r"cases: (\d+)/(\d+) match", text))
    assert found == {(str(case_count()),) * 2}, found


def test_evaluate_last_line_is_quoted_in_readme():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "evaluate.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-500:]
    last = r.stdout.strip().splitlines()[-1]
    assert last in readme()


def test_mutant_counts_in_readme_match_mutants_py():
    n = len(mutants.MUTANTS)
    text = readme()
    assert ("mutants: %d/%d killed" % (n, n)) in text
    assert ("%d of %d changes are caught" % (n, n)) in text
    assert ("each of %d planted engine defects" % n) in text


def test_passed_count_in_readme_matches_collected_tests():
    r = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-500:] + r.stderr[-500:]
    m = re.search(r"(\d+) tests? collected", r.stdout)
    assert m, r.stdout[-300:]
    claimed = re.findall(r"`(\d+) passed`", readme())
    assert claimed, "README shows no '`N passed`' claim"
    assert all(c == m.group(1) for c in claimed), (claimed, m.group(1))


def test_crosswalk_table_counts_match_crosswalk_tsv():
    counts = {}
    with open(os.path.join(ROOT, "crosswalk.tsv"), encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            key = (row["framework"], row["status"])
            counts[key] = counts.get(key, 0) + 1
    assert counts
    rows = {"SR 11-7": r"SR 11-7 \(attachment[^|]*\)", "EU AI Act": r"EU AI Act \(Art\. 9 and Annex IV\)",
            "SOC 2 TSC": r"SOC 2 TSC", "ISO 27001:2022 Annex A": r"ISO/IEC 27001:2022 Annex A"}
    for fw, label in rows.items():
        m = re.search(r"\| %s \| (\d+) \| (\d+) \|" % label, readme())
        assert m, fw
        assert (int(m.group(1)), int(m.group(2))) == (counts.get((fw, "GROUNDED"), 0),
                                                       counts.get((fw, "INFERRED"), 0)), fw
    assert sum(counts.values()) == sum(1 for _ in open(os.path.join(ROOT, "crosswalk.tsv"))) - 1


def test_suite_collects_from_a_foreign_directory(tmp_path):
    r = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", ROOT],
                       cwd=str(tmp_path), capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-500:] + r.stderr[-500:]
