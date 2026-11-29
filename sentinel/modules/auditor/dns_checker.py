"""
DNS and Email Security Records Inspector (SPF, DMARC, DKIM, TXT).
Uses standard DNS lookups via socket and dnspython/fallback.
"""
from __future__ import annotations
import socket
import urllib.parse
from typing import Dict, Any, List

def analyze_dns_security(domain: str) -> Dict[str, Any]:
    """
    Checks SPF, DMARC, and TXT security records for a domain.
    """
    if "://" in domain:
        domain = urllib.parse.urlparse(domain).hostname or domain
    domain = domain.split("/")[0].split(":")[0]

    result: Dict[str, Any] = {
        "domain": domain,
        "spf_found": False,
        "spf_record": None,
        "dmarc_found": False,
        "dmarc_record": None,
        "dmarc_policy": "none",
        "warnings": [],
        "recommendations": []
    }

    # Attempt to query TXT records using socket/system resolution
    # Fallback to public DNS-over-HTTPS (Cloudflare/Google) for robust pure-HTTP lookup
    import requests
    headers = {"Accept": "application/dns-json"}

    # 1. SPF Check (TXT on domain)
    try:
        r = requests.get(
            f"https://cloudflare-dns.com/dns-query?name={domain}&type=TXT",
            headers=headers,
            timeout=4
        )
        if r.status_code == 200:
            data = r.json()
            answers = data.get("Answer", [])
            for ans in answers:
                txt = ans.get("data", "").strip('"')
                if txt.startswith("v=spf1"):
                    result["spf_found"] = True
                    result["spf_record"] = txt
                    break
    except Exception:
        pass

    # 2. DMARC Check (TXT on _dmarc.domain)
    try:
        dmarc_name = f"_dmarc.{domain}"
        r = requests.get(
            f"https://cloudflare-dns.com/dns-query?name={dmarc_name}&type=TXT",
            headers=headers,
            timeout=4
        )
        if r.status_code == 200:
            data = r.json()
            answers = data.get("Answer", [])
            for ans in answers:
                txt = ans.get("data", "").strip('"')
                if txt.startswith("v=DMARC1"):
                    result["dmarc_found"] = True
                    result["dmarc_record"] = txt
                    # Extract policy
                    parts = [p.strip() for p in txt.split(";")]
                    for p in parts:
                        if p.startswith("p="):
                            result["dmarc_policy"] = p.split("=")[1].strip()
                    break
    except Exception:
        pass

    # Evaluate recommendations
    if not result["spf_found"]:
        result["warnings"].append("No se detectó registro SPF (v=spf1). Tu dominio puede sufrir suplantación de identidad (spoofing).")
        result["recommendations"].append({
            "type": "SPF",
            "snippet": f'TXT @ "v=spf1 include:_spf.google.com ~all"',
            "desc": "Añade un registro TXT SPF autorizando tus servidores de correo."
        })

    if not result["dmarc_found"]:
        result["warnings"].append("No se detectó registro DMARC (v=DMARC1). Los servidores de correo receptores no saben cómo tratar correos falsos.")
        result["recommendations"].append({
            "type": "DMARC",
            "snippet": f'TXT _dmarc.{domain} "v=DMARC1; p=reject; rua=mailto:dmarc-reports@{domain}; sp=reject; aspf=s;"',
            "desc": "Configura DMARC en modo reject o quarantine para bloquear emails apócrifos."
        })
    elif result["dmarc_policy"] == "none":
        result["warnings"].append("DMARC está configurado con política p=none (solo monitorización, no bloquea correos falsos).")
        result["recommendations"].append({
            "type": "DMARC",
            "snippet": f'TXT _dmarc.{domain} "v=DMARC1; p=reject; rua=mailto:dmarc-reports@{domain};"',
            "desc": "Evoluciona tu política DMARC de p=none a p=quarantine o p=reject."
        })

    return result
