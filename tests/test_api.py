from fastapi.testclient import TestClient
from cloudguard.api import app

def test_health():
    assert TestClient(app).get("/health").json()["status"] == "ok"

def test_scan_endpoint_returns_evidence_and_remediation():
    response = TestClient(app).post("/v1/scan",json={"files":[
        {"path":"Dockerfile","content":"FROM alpine:latest"}]})
    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["rule_id"] == "CLD006"
    assert finding["evidence"]
    assert finding["remediation"]
