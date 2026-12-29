"""Dependency and CI/CD Supply-Chain Analysis Engine.

Implements Fix I:
- Accurate supply-chain semantics (MUTABLE_REFERENCE / SUPPLY_CHAIN_HARDENING, not 'compromised dependency')
- Workflow occurrence aggregation under single root finding
"""
import json
import re
from pathlib import Path
from typing import List, Dict, Any, Optional

from firewall.finding import (
    SecurityFinding,
    FindingVerdict,
    FindingSeverity,
    AttackerControl,
    ReachabilityState,
    ExploitabilityState,
    SourceLocation,
    SinkLocation,
    generate_finding_id,
    generate_root_cause_id,
)

KNOWN_VULNERABLE_PACKAGES = {
    "requests": [
        {"version_range": "<2.31.0", "cve": "CVE-2023-32681", "severity": "MEDIUM", "desc": "Proxy-Authorization header leak on HTTPS redirect."}
    ],
    "urllib3": [
        {"version_range": "<1.26.18", "cve": "CVE-2023-45803", "severity": "HIGH", "desc": "Request body not stripped on HTTP redirect."}
    ],
    "cryptography": [
        {"version_range": "<41.0.6", "cve": "CVE-2023-49083", "severity": "MEDIUM", "desc": "NULL-dereference when loading PKCS#7 certificates."}
    ],
    "axios": [
        {"version_range": "<1.7.4", "cve": "CVE-2024-39338", "severity": "HIGH", "desc": "SSRF and confidential header leak."}
    ],
    "express": [
        {"version_range": "<4.19.2", "cve": "CVE-2024-29041", "severity": "MEDIUM", "desc": "Open redirect vulnerability via malformed URL."}
    ],
}

def _parse_version_tuple(version_str: str) -> Optional[tuple]:
    """Parse numeric dot-separated version prefix into a comparable tuple."""
    nums = re.findall(r"\d+", version_str)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:3])

def _is_version_affected(pkg_ver: str, version_range: str) -> bool:
    """Evaluate simple or comma-separated version constraints (e.g. '<2.31.0', '>=1.0,<2.31.0')."""
    if not pkg_ver or pkg_ver == "0.0.0":
        return True
    cur = _parse_version_tuple(pkg_ver)
    if cur is None:
        return True
    clauses = [c.strip() for c in version_range.split(",") if c.strip()]
    if not clauses:
        return True
    for clause in clauses:
        match = re.match(r"^\s*(<=|<|==|>=|>)\s*([0-9][0-9A-Za-z.\-]*)\s*$", clause)
        if not match:
            return True
        op, bound_str = match.group(1), match.group(2)
        bnd = _parse_version_tuple(bound_str)
        if bnd is None:
            return True
        width = max(len(cur), len(bnd))
        cur_p = cur + (0,) * (width - len(cur))
        bnd_p = bnd + (0,) * (width - len(bnd))
        if op == "<" and not (cur_p < bnd_p):
            return False
        if op == "<=" and not (cur_p <= bnd_p):
            return False
        if op == "==" and not (cur_p == bnd_p):
            return False
        if op == ">=" and not (cur_p >= bnd_p):
            return False
        if op == ">" and not (cur_p > bnd_p):
            return False
    return True

def analyze_dependencies(repo_path: Path) -> List[SecurityFinding]:
    """Scan dependency manifests and lockfiles for known vulnerabilities and mutable workflow pins."""
    findings: List[SecurityFinding] = []

    req_file = repo_path / "requirements.txt"
    if req_file.exists() and req_file.is_file():
        try:
            content = req_file.read_text(encoding="utf-8", errors="ignore")
            for idx, line in enumerate(content.splitlines(), 1):
                clean = line.strip().split("#")[0].strip()
                if not clean:
                    continue
                match = re.match(r'^([a-zA-Z0-9_\-]+)(?:[=<>~]+([0-9a-zA-Z\.\-]+))?', clean)
                if match:
                    pkg_name = match.group(1).lower()
                    pkg_ver = match.group(2) or "0.0.0"
                    if pkg_name in KNOWN_VULNERABLE_PACKAGES:
                        for adv in KNOWN_VULNERABLE_PACKAGES[pkg_name]:
                            if not _is_version_affected(pkg_ver, adv["version_range"]):
                                continue
                            finding_id = generate_finding_id(adv["cve"], "requirements.txt", idx, pkg_name)
                            root_id = generate_root_cause_id(adv["cve"], pkg_name, "requirements.txt", pkg_name, "DEPENDENCY_VULNERABILITY")
                            findings.append(SecurityFinding(
                                id=finding_id,
                                root_cause_id=root_id,
                                detector_id="dependency_analyzer",
                                verdict=FindingVerdict.POTENTIALLY_REACHABLE,
                                artifact_type="dependency_lockfile",
                                language="python",
                                cwe=adv["cve"],
                                severity=FindingSeverity[adv["severity"]],
                                confidence=0.85,
                                source=SourceLocation(file="requirements.txt", line=idx),
                                sink=SinkLocation(type="package_dependency", file="requirements.txt", line=idx, symbol=pkg_name),
                                finding_type="DEPENDENCY_VULNERABILITY",
                                detected_behavior="OUTDATED_VULNERABLE_PACKAGE",
                                policy_decision="REVIEW",
                                requested_tool=None,
                                actual_tool_action=None,
                                execution_status="NOT_ATTEMPTED",
                                exfiltration_risk="LOW",
                                data_flow=[f"Package: {pkg_name} {pkg_ver}"],
                                attacker_control=AttackerControl.POSSIBLE,
                                reachability=ReachabilityState.POSSIBLE,
                                execution_context="production",
                                exploitability=ExploitabilityState.POSSIBLE,
                                facts=[f"Dependency '{pkg_name}' version {pkg_ver} declared in requirements.txt."],
                                evidence=[f"Advisory {adv['cve']} matches declared version {pkg_ver}: {adv['desc']}"],
                                reason_not_false_positive=f"Package {pkg_name} has published advisory {adv['cve']}: {adv['desc']}",
                                description=f"Vulnerable dependency {pkg_name} ({adv['cve']}).",
                                reason=adv["desc"],
                                code_snippet=f"{idx:4d} | > {line}",
                                category="DEPENDENCY_VULNERABILITY",
                                action="NONE",
                                intent="NONE",
                                policy_rule="P-DEP-001",
                                explanation=f"Dependency {pkg_name} vulnerable to {adv['cve']}.",
                            ))
        except Exception:
            pass

    wf_dir = repo_path / ".github" / "workflows"
    if wf_dir.exists() and wf_dir.is_dir():
        for wf_file in wf_dir.glob("*.y*ml"):
            try:
                rel_path = str(wf_file.relative_to(repo_path)).replace("\\", "/")
                content = wf_file.read_text(encoding="utf-8", errors="ignore")
                unpinned_steps = []

                for idx, line in enumerate(content.splitlines(), 1):
                    uses_match = re.search(r'uses:\s*([a-zA-Z0-9_\-\./]+)@([a-zA-Z0-9_\-\.]+)', line)
                    if uses_match:
                        action_name = uses_match.group(1)
                        ref = uses_match.group(2)
                        is_sha_pinned = bool(re.match(r'^[0-9a-f]{40}$', ref, re.IGNORECASE))
                        if not is_sha_pinned and not action_name.startswith(("./", "docker://")):
                            unpinned_steps.append({
                                "line": idx,
                                "action": action_name,
                                "ref": ref,
                                "code": line.strip(),
                            })

                if unpinned_steps:
                    first = unpinned_steps[0]
                    finding_id = generate_finding_id("CWE-829", rel_path, first["line"], "unpinned_github_action")
                    root_id = generate_root_cause_id("CWE-829", "unpinned_github_action", rel_path, "ci_workflow", "SUPPLY_CHAIN")

                    findings.append(SecurityFinding(
                        id=finding_id,
                        root_cause_id=root_id,
                        detector_id="workflow_analyzer",
                        verdict=FindingVerdict.REACHABLE,
                        artifact_type="workflow",
                        language="yaml",
                        cwe="CWE-829",
                        severity=FindingSeverity.MEDIUM,
                        confidence=0.95,
                        source=SourceLocation(file=rel_path, line=first["line"]),
                        sink=SinkLocation(type="ci_workflow", file=rel_path, line=first["line"], symbol=first["action"]),
                        finding_type="SUPPLY_CHAIN",
                        detected_behavior="MUTABLE_REFERENCE",
                        policy_decision="REVIEW",
                        requested_tool=None,
                        actual_tool_action=None,
                        execution_status="NOT_ATTEMPTED",
                        exfiltration_risk="MEDIUM",
                        data_flow=[f"Workflow: {rel_path}", f"Unpinned actions count: {len(unpinned_steps)}"],
                        attacker_control=AttackerControl.POSSIBLE,
                        reachability=ReachabilityState.CONFIRMED,
                        execution_context="build",
                        exploitability=ExploitabilityState.POSSIBLE,
                        facts=[f"Workflow {rel_path} contains {len(unpinned_steps)} actions pinned to mutable tags/branches."],
                        evidence=[
                            f"Mutable reference '{s['ref']}' for action '{s['action']}' on line {s['line']}."
                            for s in unpinned_steps[:5]
                        ],
                        reason_not_false_positive="Supply-chain hardening policy recommends pinning GitHub Actions to immutable 40-character commit SHAs.",
                        description=f"Mutable GitHub Action reference in {rel_path} ({len(unpinned_steps)} occurrences).",
                        reason="Using mutable branch or tag refs allows upstream maintainer compromise to execute arbitrary code in CI.",
                        code_snippet=f"{first['line']:4d} | > {first['code']}",
                        category="SUPPLY_CHAIN",
                        action="NONE",
                        intent="NONE",
                        policy_rule="P-WORKFLOW-001",
                        explanation="Pin GitHub Actions to full 40-character commit SHAs for supply chain hardening.",
                        occurrences=[{"file": rel_path, "line": s["line"], "action": s["action"], "ref": s["ref"]} for s in unpinned_steps[1:]],
                    ))
            except Exception:
                pass

    return findings
