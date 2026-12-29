"""Unit tests for the OWASP BenchmarkPython CSV scorer."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from scripts.benchmark_score import score_findings


def test_confusion_matrix_and_unmatched():
    expected = [
        {"case": "BenchmarkTest00001", "category": "sqli", "expected_vuln": "true", "cwe": "89"},
        {"case": "BenchmarkTest00002", "category": "sqli", "expected_vuln": "false", "cwe": "89"},
        {"case": "BenchmarkTest00003", "category": "sqli", "expected_vuln": "true", "cwe": "89"},
        {"case": "BenchmarkTest00004", "category": "cmdi", "expected_vuln": "false", "cwe": "78"},
    ]
    findings = [
        {"file": "testcode/BenchmarkTest00001.py", "category": "SQL INJECTION", "cwe": "CWE-89"},
        {"file": "testcode/BenchmarkTest00002.py", "category": "SQL INJECTION", "cwe": "CWE-89"},
        {"file": "helpers/db.py", "category": "SQL INJECTION", "cwe": "CWE-89"},
    ]
    report = score_findings(findings, expected)
    assert report["totals"]["tp"] == 1
    assert report["totals"]["fp"] == 1
    assert report["totals"]["fn"] == 1
    assert report["totals"]["tn"] == 1
    assert report["unmatched_findings"] == 1
    assert report["per_cwe"]["89"]["precision"] == 0.5
    assert report["per_cwe"]["89"]["recall"] == 0.5
