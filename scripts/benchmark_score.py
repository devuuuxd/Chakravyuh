"""Ground-truth benchmark scorer for OWASP BenchmarkPython expectedresults CSV.

Usage:
    py -3.14 scripts/benchmark_score.py --results scan.json --expected expectedresults-0.1.csv
"""
import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set, Tuple

_CASE_RE = re.compile(r"(BenchmarkTest\d+)", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)

_CATEGORY_TO_CWE = {
    "SQL INJECTION": "89",
    "SQLI": "89",
    "COMMAND_EXECUTION": "78",
    "COMMAND_EXECUTION_CAPABILITY": "78",
    "CMDI": "78",
    "XSS": "79",
    "PATH_TRAVERSAL": "22",
    "PATHTRAVERSAL": "22",
    "CRYPTO": "327",
    "HASH": "328",
    "WEAKRAND": "330",
    "SECURECOOKIE": "614",
    "TRUSTBOUND": "501",
    "XPATHI": "643",
    "LDAPI": "90",
}


def _extract_cwe(finding: Dict[str, Any]) -> str:
    for field in ("cwe", "category", "description", "rule_id"):
        val = str(finding.get(field) or "")
        m = _CWE_RE.search(val)
        if m:
            return m.group(1)
    cat = str(finding.get("category") or "").upper()
    return _CATEGORY_TO_CWE.get(cat, "")


def _extract_case_id(finding: Dict[str, Any]) -> str:
    file_path = str(finding.get("file") or "")
    m = _CASE_RE.search(file_path)
    return m.group(1) if m else ""


def load_expected_csv(csv_path: Path) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = [p.strip() for p in stripped.split(",")]
            if len(parts) < 4:
                continue
            case_name, category, is_vuln, cwe = parts[0], parts[1], parts[2].lower(), parts[3]
            if case_name.lower() in ("# test name", "test name"):
                continue
            rows.append(
                {
                    "case": case_name,
                    "category": category,
                    "expected_vuln": "true" if is_vuln == "true" else "false",
                    "cwe": re.sub(r"[^0-9]", "", cwe),
                }
            )
    return rows


def score_findings(
    findings: Iterable[Dict[str, Any]],
    expected_rows: List[Dict[str, str]],
) -> Dict[str, Any]:
    """Compare scanner findings against OWASP Benchmark expected rows."""
    expected_keys: Dict[Tuple[str, str], bool] = {
        (r["case"].lower(), r["cwe"]): (r["expected_vuln"] == "true")
        for r in expected_rows
    }

    detected_keys: Set[Tuple[str, str]] = set()
    unmatched: List[Dict[str, Any]] = []

    for f in findings:
        case_id = _extract_case_id(f)
        cwe = _extract_cwe(f)
        key = (case_id.lower(), cwe)
        if case_id and cwe and key in expected_keys:
            detected_keys.add(key)
        else:
            unmatched.append({"file": f.get("file"), "case": case_id, "cwe": cwe, "category": f.get("category")})

    per_cwe: Dict[str, Dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    totals = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}

    for key, is_vuln in expected_keys.items():
        cwe = key[1] or "unknown"
        flagged = key in detected_keys
        if is_vuln and flagged:
            bucket = "tp"
        elif not is_vuln and flagged:
            bucket = "fp"
        elif is_vuln and not flagged:
            bucket = "fn"
        else:
            bucket = "tn"
        per_cwe[cwe][bucket] += 1
        totals[bucket] += 1

    def _rates(d: Dict[str, int]) -> Dict[str, Any]:
        prec = d["tp"] / (d["tp"] + d["fp"]) if (d["tp"] + d["fp"]) else 0.0
        rec = d["tp"] / (d["tp"] + d["fn"]) if (d["tp"] + d["fn"]) else 0.0
        return {**d, "precision": round(prec, 4), "recall": round(rec, 4)}

    return {
        "totals": _rates(totals),
        "per_cwe": {k: _rates(v) for k, v in sorted(per_cwe.items())},
        "unmatched_findings": len(unmatched),
        "unmatched_sample": unmatched[:10],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Score Chakravyuh JSON output against OWASP Benchmark CSV.")
    parser.add_argument("--results", required=True, help="Path to Chakravyuh JSON result file")
    parser.add_argument("--expected", required=True, help="Path to expectedresults-0.1.csv")
    args = parser.parse_args()

    payload = json.loads(Path(args.results).read_text(encoding="utf-8"))
    findings = payload.get("findings", []) if isinstance(payload, dict) else []
    expected_rows = load_expected_csv(Path(args.expected))
    report = score_findings(findings, expected_rows)
    if isinstance(payload, dict) and payload.get("run_metadata"):
        report["run_metadata"] = payload["run_metadata"]
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
