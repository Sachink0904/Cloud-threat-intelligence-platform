# Rule catalogue

| Rule | Detection | Severity | ATT&CK tactic |
|---|---|---:|---|
| CLD001 | Public object-storage ACL | High | Initial Access |
| CLD002 | SSH/RDP ingress from 0.0.0.0/0 | High | Initial Access |
| CLD003 | Privileged Kubernetes container | Critical | Privilege Escalation |
| CLD004 | Kubernetes host network | High | Defense Evasion |
| CLD005 | Dockerfile without USER | Medium | Privilege Escalation |
| CLD006 | Docker image uses latest tag | Medium | Supply Chain Compromise |

Rules are heuristic indicators. Validate findings against the provider's effective configuration and your organisation's approved exceptions.
