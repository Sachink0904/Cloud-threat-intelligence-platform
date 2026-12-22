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

def test_detects_public_ssh_ingress():
    terraform = """resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}"""
    findings = scan_text("network.tf", terraform)
    assert any(f["rule_id"] == "CLD002" for f in findings)
    finding = next(f for f in findings if f["rule_id"] == "CLD002")
    assert finding["location"]["line"] == 3
    assert "0.0.0.0/0" in finding["evidence"]

def test_does_not_flag_private_ssh_ingress():
    terraform = """resource "aws_security_group_rule" "ssh" {
  from_port   = 22
  cidr_blocks = ["10.0.0.0/8"]
}"""
    findings = scan_text("network.tf", terraform)
    assert not any(f["rule_id"] == "CLD002" for f in findings)
