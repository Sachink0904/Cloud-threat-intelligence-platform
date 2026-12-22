from pathlib import Path
import re

RULES = [
    {"id":"CLD001","title":"Public object storage","severity":"high","confidence":0.92,
     "tactic":"Initial Access","description":"Storage bucket appears to allow public access.",
     "remediation":"Disable public access at the bucket and account level; grant access through least-privilege identities."},
    {"id":"CLD002","title":"Remote administration exposed","severity":"high","confidence":0.95,
     "tactic":"Initial Access","description":"SSH or RDP ingress is open to every IPv4 address.",
     "remediation":"Restrict administrative ingress to a managed VPN, bastion, or approved source ranges."},
    {"id":"CLD003","title":"Privileged Kubernetes container","severity":"critical","confidence":0.98,
     "tactic":"Privilege Escalation","description":"A container is configured to run in privileged mode.",
     "remediation":"Remove privileged mode and grant only the specific Linux capabilities required."},
    {"id":"CLD004","title":"Kubernetes host network enabled","severity":"high","confidence":0.90,
     "tactic":"Defense Evasion","description":"A pod shares the host network namespace.",
     "remediation":"Disable hostNetwork unless a documented workload requirement exists."},
    {"id":"CLD005","title":"Container may run as root","severity":"medium","confidence":0.82,
     "tactic":"Privilege Escalation","description":"No non-root user is declared in the container build.",
     "remediation":"Create an unprivileged runtime user and use USER before the final command."},
    {"id":"CLD006","title":"Floating container image tag","severity":"medium","confidence":0.96,
     "tactic":"Supply Chain Compromise","description":"Image uses the mutable latest tag.",
     "remediation":"Pin a maintained image version or immutable digest and update it through dependency review."},
]

def _finding(rule_id, path, line_number, evidence):
    rule = next(r for r in RULES if r["id"] == rule_id)
    return {"rule_id":rule_id,"title":rule["title"],"severity":rule["severity"],
            "confidence":rule["confidence"],"tactic":rule["tactic"],
            "description":rule["description"],"remediation":rule["remediation"],
            "location":{"file":path,"line":line_number},"evidence":evidence}

def scan_text(path: str, content: str) -> list[dict]:
    findings = []
    lines = content.splitlines()
    suffix = Path(path).suffix.lower()
    for number, line in enumerate(lines, 1):
        clean = line.strip()
        if suffix == ".tf":
            if re.search(r"acl\s*=\s*['\"]public-read(?:-write)?['\"]", clean):
                findings.append(_finding("CLD001",path,number,clean))
            if re.search(r"from_port\s*=\s*22\b", clean) or re.search(r"from_port\s*=\s*3389\b", clean):
                window = "\n".join(lines[max(0,number-2):min(len(lines),number+4)])
                if re.search(r"0\.0\.0\.0/0", window):
                    findings.append(_finding("CLD002",path,number,window))
        if suffix in {".yaml",".yml"}:
            if re.search(r"privileged\s*:\s*true\b", clean):
                findings.append(_finding("CLD003",path,number,clean))
            if re.search(r"hostNetwork\s*:\s*true\b", clean):
                findings.append(_finding("CLD004",path,number,clean))
        if Path(path).name.lower() == "dockerfile":
            if re.match(r"^FROM\s+\S+:latest(?:\s|$)", clean, re.I):
                findings.append(_finding("CLD006",path,number,clean))
    if Path(path).name.lower() == "dockerfile" and not re.search(r"^USER\s+\S+", content, re.M):
        findings.append(_finding("CLD005",path,1,"No USER instruction found; runtime defaults may remain root."))
    return findings

def score_findings(findings: list[dict]) -> dict:
    weights = {"critical":10,"high":7,"medium":4,"low":1}
    raw = sum(weights.get(f["severity"],1) * f.get("confidence",0.5) for f in findings)
    return {"score":min(100,round(raw,1)),"finding_count":len(findings),
            "severity_counts":{s:sum(f["severity"]==s for f in findings)
                               for s in ("critical","high","medium","low")}}

def scan_paths(paths: list[str]) -> dict:
    findings = []
    for raw_path in paths:
        path = Path(raw_path)
        if not path.is_file():
            continue
        if path.stat().st_size > 1_000_000:
            continue
        try:
            findings.extend(scan_text(str(path),path.read_text(encoding="utf-8")))
        except UnicodeDecodeError:
            continue
    return {"summary":score_findings(findings),"findings":findings}
