import json
import shutil
import subprocess
from pathlib import Path


def _run_tool(cmd: list[str], cwd: str) -> tuple[bool, str]:
    """Run a CLI scanner safely without shell interpolation."""
    executable = shutil.which(cmd[0])
    if not executable:
        return False, f"{cmd[0]} is not installed; skipped."

    try:
        proc = subprocess.run(
            [executable, *cmd[1:]],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"{cmd[0]} failed: {exc}"

    output = (proc.stdout or proc.stderr or "").strip()
    return True, output


def run_bandit(target_dir: str = ".") -> list[dict]:
    """Run Bandit JSON scan and normalize findings."""
    ok, raw = _run_tool(["bandit", "-r", target_dir, "-f", "json", "-q"], target_dir)
    if not ok or not raw:
        return []

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    findings: list[dict] = []
    for item in data.get("results", []):
        findings.append(
            {
                "tool": "bandit",
                "severity": str(item.get("issue_severity", "LOW")).lower(),
                "id": item.get("test_id", ""),
                "file": item.get("filename", ""),
                "line": item.get("line_number", 0),
                "message": item.get("issue_text", ""),
            }
        )
    return findings


def run_pip_audit(target_dir: str = ".") -> list[dict]:
    """Run pip-audit JSON scan and normalize vulnerability findings."""
    ok, raw = _run_tool(["pip-audit", "-f", "json"], target_dir)
    if not ok or not raw:
        return []

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []

    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    findings: list[dict] = []

    if not isinstance(deps, list):
        return findings

    for dep in deps:
        pkg = dep.get("name", "unknown")
        version = dep.get("version", "")
        for vuln in dep.get("vulns", []):
            findings.append(
                {
                    "tool": "pip-audit",
                    "severity": "high",
                    "id": vuln.get("id", ""),
                    "file": f"{pkg}=={version}".rstrip("="),
                    "line": 0,
                    "message": vuln.get("description", "Known dependency vulnerability."),
                }
            )
    return findings


def collect_security_findings(target_dir: str = ".") -> list[dict]:
    """Collect normalized deterministic findings from Bandit and pip-audit."""
    Path(target_dir)  # validates path type early
    return run_bandit(target_dir) + run_pip_audit(target_dir)
