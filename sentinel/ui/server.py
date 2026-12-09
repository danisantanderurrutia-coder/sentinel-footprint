"""
FastAPI Server for Sentinel & Security Hub Visual Dashboard.
Powers Web Audits, Digital Footprint, Remediation Snippets, and Security Management.
"""
from __future__ import annotations
import os
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from sentinel.modules.auditor.headers import analyze_security_headers
from sentinel.modules.auditor.owasp_checks import check_sensitive_endpoints
from sentinel.modules.auditor.compliance import audit_privacy_compliance
from sentinel.modules.auditor.secrets import scan_local_secrets
from sentinel.modules.auditor.ssl_checker import inspect_tls_certificate
from sentinel.modules.auditor.dns_checker import analyze_dns_security
from sentinel.modules.auditor.knowledge_base import AUDITOR_KNOWLEDGE_BASE
from sentinel.modules.auditor.web_quality import (
    discover_web_fleet,
    audit_web_project,
    load_local_evaluations,
    save_local_evaluation,
    _resolve_github_owner,
)
from sentinel.modules.auditor.smoke_runner import run_smoke_load_test

from sentinel.modules.footprint.hibp import check_password_leak_k_anonymity, explain_k_anonymity
from sentinel.modules.footprint.gdpr_engine import generate_erasure_request_es, generate_erasure_request_en
from sentinel.modules.footprint.osint_scanner import scan_username_footprint, scan_subdomains_crtsh
from sentinel.modules.footprint.hygiene_manager import get_hygiene_checklist, toggle_hygiene_item
from sentinel.modules.footprint.tracker import (
    list_tracked_accounts,
    add_account_to_tracker,
    update_account_status,
    remove_tracked_account,
)
from sentinel.core.models import Finding, Severity

app = FastAPI(title="Sentinel Security Hub")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "templates", "index.html")

@app.get("/", response_class=HTMLResponse)
def get_dashboard_html():
    if not os.path.exists(TEMPLATE_PATH):
        raise HTTPException(status_code=404, detail="Template no encontrado")
    with open(TEMPLATE_PATH, "r", encoding="utf-8") as f:
        return f.read()

# ----------------- 1. WEB SECURITY & REMEDIATION -----------------

class WebAuditRequest(BaseModel):
    url: str

@app.post("/api/audit-web")
def api_audit_web(payload: WebAuditRequest):
    findings: List[Finding] = []
    
    # 1. Headers & Cookies
    hdr_findings, raw_headers = analyze_security_headers(payload.url)
    findings.extend(hdr_findings)
    
    # 2. Sensitive files (.git, .env, backups)
    active_findings = check_sensitive_endpoints(payload.url)
    findings.extend(active_findings)
    
    # 3. Privacy compliance
    comp_findings = audit_privacy_compliance(payload.url)
    findings.extend(comp_findings)

    # 4. SSL Inspection
    ssl_data = inspect_tls_certificate(payload.url)
    if not ssl_data.get("valid", False) and ssl_data.get("status") != "timeout":
        findings.append(Finding(
            id="TLS_INVALID_OR_EXPIRED",
            name=f"Certificado TLS/SSL Inválido ({ssl_data.get('status')})",
            severity=Severity.CRITICAL,
            category="Transport Security",
            target=payload.url,
            details=ssl_data.get("details", "Fallo de certificado TLS.")
        ))

    # 5. DNS Security (SPF / DMARC)
    dns_data = analyze_dns_security(payload.url)
    for w in dns_data.get("warnings", []):
        findings.append(Finding(
            id="DNS_SECURITY_WARNING",
            name="Protección DNS/Email Incompleta",
            severity=Severity.MEDIUM,
            category="DNS & Identity",
            target=payload.url,
            details=w
        ))

    crit = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in findings if f.severity == Severity.HIGH)
    med = sum(1 for f in findings if f.severity == Severity.MEDIUM)
    low = sum(1 for f in findings if f.severity == Severity.LOW)
    info = sum(1 for f in findings if f.severity == Severity.INFO)

    score = max(0, 100 - (crit * 30 + high * 15 + med * 8 + low * 3))

    return {
        "target": payload.url,
        "score": score,
        "total_findings": len(findings),
        "critical_count": crit,
        "high_count": high,
        "medium_count": med,
        "low_count": low,
        "info_count": info,
        "ssl_info": ssl_data,
        "dns_info": dns_data,
        "findings": [f.model_dump() for f in findings]
    }

class SecretsScanRequest(BaseModel):
    path: str = "."

@app.post("/api/scan-secrets")
def api_scan_secrets(payload: SecretsScanRequest):
    findings = scan_local_secrets(payload.path)
    return [f.model_dump() for f in findings]

# ----------------- 2. DIGITAL FOOTPRINT & OSINT -----------------

class UsernameScanRequest(BaseModel):
    username: str

@app.post("/api/footprint/username")
def api_scan_username(payload: UsernameScanRequest):
    results = scan_username_footprint(payload.username)
    return {
        "username": payload.username,
        "detected_count": len(results),
        "matches": results
    }

class SubdomainScanRequest(BaseModel):
    domain: str

@app.post("/api/footprint/subdomains")
def api_scan_subdomains(payload: SubdomainScanRequest):
    subdomains = scan_subdomains_crtsh(payload.domain)
    return {
        "domain": payload.domain,
        "count": len(subdomains),
        "subdomains": subdomains
    }

class PwnedCheckRequest(BaseModel):
    password: str

@app.post("/api/check-pwned")
def api_check_pwned(payload: PwnedCheckRequest):
    is_leaked, count, prefix = check_password_leak_k_anonymity(payload.password)
    return {
        "is_leaked": is_leaked,
        "count": count,
        "prefix": prefix
    }

class GdprRequest(BaseModel):
    name: str
    id_num: str
    email: str
    service: str
    user: Optional[str] = ""

@app.post("/api/gdpr-letter")
def api_gdpr_letter(payload: GdprRequest):
    letter = generate_erasure_request_es(
        full_name=payload.name,
        id_number=payload.id_num,
        email=payload.email,
        service_name=payload.service,
        username_or_account=payload.user or None
    )
    return {"letter": letter}

@app.get("/api/tracker")
def api_get_tracker():
    items = list_tracked_accounts()
    return [item.model_dump() for item in items]

class TrackerAddRequest(BaseModel):
    platform: str
    username: str
    notes: Optional[str] = ""

@app.post("/api/tracker/add")
def api_add_tracker(payload: TrackerAddRequest):
    item = add_account_to_tracker(payload.platform, payload.username, payload.notes or "")
    return item.model_dump()

class TrackerUpdateRequest(BaseModel):
    id: str
    status: str

@app.post("/api/tracker/update")
def api_update_tracker(payload: TrackerUpdateRequest):
    success = update_account_status(payload.id, payload.status)
    return {"success": success}

class TrackerRemoveRequest(BaseModel):
    id: str

@app.post("/api/tracker/remove")
def api_remove_tracker(payload: TrackerRemoveRequest):
    success = remove_tracked_account(payload.id)
    return {"success": success}

# ----------------- 3. DIGITAL HYGIENE & LEARNING -----------------

@app.get("/api/hygiene")
def api_get_hygiene():
    items = get_hygiene_checklist()
    done_count = sum(1 for i in items if i.get("done", False))
    total = len(items)
    score = int((done_count / total) * 100) if total > 0 else 0
    return {
        "score": score,
        "done_count": done_count,
        "total": total,
        "items": items
    }

class HygieneToggleRequest(BaseModel):
    id: str

@app.post("/api/hygiene/toggle")
def api_toggle_hygiene(payload: HygieneToggleRequest):
    updated = toggle_hygiene_item(payload.id)
    return {"success": True, "items": updated}

@app.get("/api/learning-hub")
def api_learning_hub():
    cards = []
    for card in AUDITOR_KNOWLEDGE_BASE.values():
        cards.append(card.model_dump())
    return cards

# ----------------- 4. WEB FLEET QUALITY AUDITOR (DOCUMENTS + GITHUB) -----------------

@app.get("/api/fleet")
def api_get_web_fleet(github_owner: Optional[str] = ""):
    owner = _resolve_github_owner(github_owner or "")
    fleet = discover_web_fleet(include_github_api=True, github_owner=owner)
    return {
        "owner": owner,
        "documents_root": os.path.expanduser("~/Documents"),
        "count": len(fleet),
        "projects": fleet,
    }

@app.get("/api/fleet/saved")
def api_get_saved_fleet_evaluations():
    return load_local_evaluations()

class FleetAuditRequest(BaseModel):
    project_id: Optional[str] = ""
    local_path: Optional[str] = ""
    live_url: Optional[str] = ""
    project_name: Optional[str] = ""
    site_profile: Optional[str] = "portfolio"
    render_dom: bool = False

@app.post("/api/fleet/audit")
def api_audit_fleet_project(payload: FleetAuditRequest):
    report = audit_web_project(
        local_path=payload.local_path or "",
        live_url=payload.live_url or "",
        project_name=payload.project_name or "",
        site_profile=payload.site_profile or "portfolio",
        render_dom=payload.render_dom,
    )
    pid = (payload.project_id or payload.project_name or report.get("project_name", "web")).lower().replace(" ", "-")
    save_local_evaluation(pid, report)
    return report

class FleetBatchAuditRequest(BaseModel):
    limit: int = 35
    github_owner: Optional[str] = ""
    site_profile: Optional[str] = "portfolio"

@app.post("/api/fleet/audit-all")
def api_audit_all_fleet(payload: FleetBatchAuditRequest):
    fleet = discover_web_fleet(include_github_api=True, github_owner=payload.github_owner or "")[: payload.limit]
    results = []
    for proj in fleet:
        report = audit_web_project(
            local_path=proj.get("local_path", ""),
            live_url=proj.get("pages_url", ""),
            project_name=proj.get("name", ""),
            site_profile=payload.site_profile or "portfolio",
        )
        save_local_evaluation(proj["id"], report, proj)
        results.append(report)
    avg_score = int(round(sum(r["overall_score"] for r in results) / len(results))) if results else 0
    return {
        "audited_count": len(results),
        "average_score": avg_score,
        "reports": results,
    }


class SmokeTestRequest(BaseModel):
    url: str
    total_requests: int = 20
    concurrency: int = 5
    timeout_s: float = 5.0


@app.post("/api/fleet/smoke-test")
def api_run_smoke_test(payload: SmokeTestRequest):
    try:
        return run_smoke_load_test(
            url=payload.url,
            total_requests=payload.total_requests,
            concurrency=payload.concurrency,
            timeout_s=payload.timeout_s,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
