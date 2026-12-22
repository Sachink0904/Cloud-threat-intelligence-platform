from fastapi import FastAPI
from pydantic import BaseModel, Field
from .scanner import RULES, scan_text, score_findings

app = FastAPI(title="Cloud Threat Intelligence Platform",version="0.1.0",
              description="Static, evidence-backed cloud configuration analysis.")

class SourceFile(BaseModel):
    path: str = Field(min_length=1,max_length=500)
    content: str = Field(max_length=1_000_000)

class ScanRequest(BaseModel):
    files: list[SourceFile] = Field(max_length=100)

@app.get("/health")
def health():
    return {"status":"ok","service":"cloud-threat-intelligence-platform"}

@app.get("/v1/rules")
def rules():
    return {"items":RULES}

@app.post("/v1/scan")
def scan(request: ScanRequest):
    findings = []
    for file in request.files:
        findings.extend(scan_text(file.path,file.content))
    return {"summary":score_findings(findings),"findings":findings}
