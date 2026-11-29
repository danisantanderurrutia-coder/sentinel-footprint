"""
TLS/SSL Certificate and Transport Inspector.
Checks SSL certificate validity, issuer, expiration, days remaining, and TLS version.
"""
from __future__ import annotations
import socket
import ssl
import urllib.parse
from datetime import datetime, timezone
from typing import Dict, Any, Optional

def inspect_tls_certificate(target: str, timeout: int = 5) -> Dict[str, Any]:
    """
    Connect to target over TLS/443 and inspect peer certificate.
    """
    if "://" in target:
        parsed = urllib.parse.urlparse(target)
        hostname = parsed.hostname or target
    else:
        hostname = target.split("/")[0].split(":")[0]

    result: Dict[str, Any] = {
        "hostname": hostname,
        "valid": False,
        "issuer": "Desconocido",
        "subject": "Desconocido",
        "expires_at": None,
        "days_remaining": 0,
        "status": "error",
        "details": "",
        "version": None
    }

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
                
                result["version"] = version
                if cipher:
                    result["cipher"] = cipher[0]

                if not cert:
                    result["details"] = "No se pudo recuperar el certificado del servidor."
                    return result

                # Subject
                subj_dict = dict(x[0] for x in cert.get("subject", ()))
                result["subject"] = subj_dict.get("commonName", hostname)

                # Issuer
                issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                result["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Desconocido"

                # Expiration
                not_after_str = cert.get("notAfter")
                if not_after_str:
                    # Format: 'Jan 26 08:26:49 2027 GMT'
                    expires_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    now_dt = datetime.now(timezone.utc)
                    diff = expires_dt - now_dt
                    days_left = diff.days

                    result["expires_at"] = expires_dt.strftime("%Y-%m-%d %H:%M UTC")
                    result["days_remaining"] = days_left
                    result["valid"] = days_left > 0

                    if days_left <= 0:
                        result["status"] = "expired"
                        result["details"] = f"El certificado caducó hace {abs(days_left)} días."
                    elif days_left < 15:
                        result["status"] = "critical"
                        result["details"] = f"¡Caducidad inminente! Quedan sólo {days_left} días."
                    elif days_left < 30:
                        result["status"] = "warning"
                        result["details"] = f"Atención: El certificado caduca en {days_left} días."
                    else:
                        result["status"] = "secure"
                        result["details"] = f"Válido y seguro. Caduca en {days_left} días."

    except ssl.SSLCertVerificationError as e:
        result["details"] = f"Error de verificación SSL: {e.strerror}"
        result["status"] = "invalid"
    except socket.timeout:
        result["details"] = f"Tiempo de espera agotado al conectar con {hostname}:443."
        result["status"] = "timeout"
    except Exception as e:
        result["details"] = f"Error al analizar TLS: {str(e)}"
        result["status"] = "error"

    return result
