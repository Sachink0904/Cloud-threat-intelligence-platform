# Cloud Threat Intelligence Platform

A lightweight security-engineering workbench that inspects infrastructure-as-code and container build files, prioritises findings, maps them to MITRE ATT&CK tactics, and produces evidence-backed remediation guidance.

[![CI](https://github.com/Sachink0904/Cloud-threat-intelligence-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/Sachink0904/Cloud-threat-intelligence-platform/actions/workflows/ci.yml)

## Problem

Cloud security teams receive noisy findings from scanners, configuration reviews, and deployment pipelines. A raw list of warnings does not explain which risks deserve attention or how to fix them. This project demonstrates a transparent analysis pipeline that keeps each finding tied to a file, line, rule, severity, and remediation.

## What it detects

- Terraform S3 buckets configured for public access.
- Terraform security groups exposing SSH or RDP to the internet.
- Kubernetes workloads using privileged containers or host networking.
- Kubernetes containers running as root by default.
- Dockerfiles using floating `latest` tags or switching to root.
- Risk scores with severity weighting, confidence, and ATT&CK tactic references.

## Architecture

```mermaid
flowchart LR
  A[Terraform / Kubernetes / Dockerfile] --> B[File discovery]
  B --> C[Rule engine]
  C --> D[Evidence-backed findings]
  D --> E[Risk prioritisation]
  E --> F[JSON report / REST API]
  E --> G[Remediation guidance]
```

The scanner is intentionally static and deterministic. It does not deploy resources, contact cloud APIs, exploit systems, or claim that a clean scan proves an environment is secure.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cloud-threat scan examples
```

Run the API:

```bash
uvicorn cloudguard.api:app --reload
```

Open http://127.0.0.1:8000/docs.

Run tests:

```bash
pytest
```

Docker:

```bash
docker compose up --build
```

## CLI example

```bash
cloud-threat scan examples --format json --output report.json
```

## API

- `GET /health`
- `POST /v1/scan` — submit a list of file paths and source text for analysis.
- `GET /v1/rules` — list built-in detection rules.

## Risk model

Severity weights are Critical 10, High 7, Medium 4, Low 1. A finding score is the severity weight multiplied by a confidence factor. The aggregate score is capped at 100 and is a prioritisation aid, not a calibrated probability of compromise. Every finding includes rule ID, evidence, location, rationale, and remediation.

## Security and scope

- Input is treated as untrusted text; the scanner reads only explicitly supplied files.
- No credentials are required and no cloud resources are modified.
- This is a demonstration rule pack, not a replacement for CSPM, IaC policy enforcement, image scanning, or a penetration test.
- Rules use simple syntax-aware heuristics and can miss indirect, dynamically generated, or provider-specific configurations.
- Never commit secrets, production configuration, or customer infrastructure details.

## Repository map

```
src/cloudguard/    scanner, rules, scoring, CLI, API
examples/          intentionally vulnerable synthetic fixtures
tests/             rule and API tests
docs/              rule catalogue and threat model
.github/           continuous integration
```

## Roadmap

- HCL/YAML parser-backed analysis and policy-as-code packs
- Cloud-provider inventory ingestion with read-only credentials
- Attack-path graph built from IAM and network relationships
- SARIF output and pull-request annotations
- Suppression workflow with expiry, ownership, and audit trail

## License

MIT. See [LICENSE](LICENSE).
