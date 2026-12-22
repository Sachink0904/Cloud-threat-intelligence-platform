from cloudguard.scanner import scan_text, score_findings

def test_detects_public_s3_acl():
    findings = scan_text("bucket.tf",'resource "aws_s3_bucket_acl" "x" { acl = "public-read" }')
    assert [f["rule_id"] for f in findings] == ["CLD001"]
    assert findings[0]["location"]["line"] == 1

def test_detects_privileged_and_host_network():
    findings = scan_text("deployment.yaml","securityContext:\n  privileged: true\nhostNetwork: true")
    assert {f["rule_id"] for f in findings} == {"CLD003","CLD004"}

def test_dockerfile_rules():
    findings = scan_text("Dockerfile","FROM python:latest\nCMD [\"python\", \"app.py\"]")
    assert {f["rule_id"] for f in findings} == {"CLD005","CLD006"}

def test_score_is_bounded_and_transparent():
    findings = scan_text("Dockerfile","FROM alpine:latest")
    score = score_findings(findings)
    assert 0 <= score["score"] <= 100
    assert score["finding_count"] == 2
