"""
Módulo xAgroTech para Jarvis Sentinel.
Audita de extremo a extremo la integridad del ecosistema AgriTwin (:7777 xGemeloDigital
y :7778 5E Quinto Elemento): contratos físicos v3.2.0, ausencia de fallbacks silenciosos,
cableado de modelado de incendios/hindcasts en UI y anti-snapshot-drift del Vault y Papers.
"""
from __future__ import annotations

import glob
import json
import os
import urllib.request
from typing import List

from sentinel.core.models import EducationalCard, Finding, Severity

DEFAULT_AGROTECH_ROOT = "/Users/danielsantander/Documents/Agrotech"
DEFAULT_5E_URL = "http://127.0.0.1:7778"
DEFAULT_CORE_URL = "http://127.0.0.1:7777"

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_get(url: str, timeout: int = 5):
    with _opener.open(url, timeout=timeout) as resp:
        return resp.status, resp.read()


def _http_json(url: str, timeout: int = 5) -> dict:
    status, body = _http_get(url, timeout=timeout)
    if status != 200:
        raise RuntimeError(f"HTTP {status} en {url}")
    return json.loads(body.decode("utf-8"))


def audit_xagrotech_ecosystem(
    agrotech_root: str = DEFAULT_AGROTECH_ROOT,
    url_5e: str = DEFAULT_5E_URL,
    url_core: str = DEFAULT_CORE_URL,
) -> List[Finding]:
    """Ejecuta la auditoría integral de contratos de xAgroTech y devuelve Findings nativos."""
    findings: List[Finding] = []
    agritwin_dir = os.path.join(agrotech_root, "agritwin")
    quinto_dir = os.path.join(agrotech_root, "quinto-elemento")

    # 1. Contrato Físico v3.2.0: /api/simulation/basin-scenarios (:7778)
    try:
        d = _http_json(f"{url_5e}/api/simulation/basin-scenarios?dt=2.5&rain=45&wind=58&shear=14&break_w=45")
        cc = d.get("clausius_clapeyron", {})
        kl = d.get("keyline_buffer", {})
        wu = d.get("wui_firebreak", {})
        nf = d.get("nocturnal_frost", {})
        bare = nf.get("bare") or {}
        mulch = nf.get("mulch") or {}

        problems = []
        if not (cc.get("amplified_peak_flow_m3s", 0) > 100 and cc.get("dynamic_isotherm_0c_msnm", 0) > 2200):
            problems.append("Clausius-Clapeyron sin amplified_peak_flow_m3s o dynamic_isotherm_0c_msnm válidos")
        if not (kl.get("reduction_pct", 0) > 0 and kl.get("q_mitigated_m3s", 0) > 0):
            problems.append("Keyline sin reduction_pct o q_mitigated_m3s válidos")
        if not (wu.get("fire_whirl_active") is True and wu.get("max_ember_travel_distance_m", 0) > 1000 and wu.get("operational_status")):
            problems.append("WUI Piro-Vórtice no activado o faltan claves canónicas")
        if not (bare.get("net_radiation_loss_wm2", 0) > 0 and mulch.get("t_skin_surface_c", -99) > bare.get("t_skin_surface_c", 99)):
            problems.append("Stefan-Boltzmann + Mulch inválido o ausente")

        if problems:
            findings.append(Finding(
                id="XAGRO-PHYS-001",
                name="Desajuste de contrato en /api/simulation/basin-scenarios",
                severity=Severity.HIGH,
                category="xAgroTech Physics Contract",
                target=f"{url_5e}/api/simulation/basin-scenarios",
                details="; ".join(problems),
                educational_card=EducationalCard(
                    title="Desconexión silenciosa entre motor puro y endpoint 5E",
                    concept="Los operadores físicos v3.2.0 (Clausius-Clapeyron, Keyline, Piro-Vórtice y Stefan-Boltzmann) deben exponer sus claves exactas sin caer en fallbacks.",
                    danger_scenario="La interfaz muestra '--' o valores por defecto mientras oculta alertas reales de crecida o salto de pavesas.",
                    remediation="Alinear las claves en quinto-elemento/server.cjs y quinto-elemento/ui/views-5e.js con basin-hydrology-engine.cjs y richards-monica-engine.cjs.",
                ),
            ))
        else:
            findings.append(Finding(
                id="XAGRO-PHYS-001",
                name="Contrato físico v3.2.0 verificado (CC + Keyline + Piro-Vórtice + Stefan-Boltzmann)",
                severity=Severity.INFO,
                category="xAgroTech Physics Contract",
                target=f"{url_5e}/api/simulation/basin-scenarios",
                details=(
                    f"Q_pico={cc['amplified_peak_flow_m3s']} m³/s · Iso0={cc['dynamic_isotherm_0c_msnm']} m · "
                    f"Keyline=-{kl['reduction_pct']}% · Vortex Ω={wu['vorticity_amplification_factor']}× "
                    f"({wu['max_ember_travel_distance_m']} m) · R_nl={bare['net_radiation_loss_wm2']} W/m²"
                ),
            ))
    except Exception as exc:
        findings.append(Finding(
            id="XAGRO-PHYS-001",
            name="5E Quinto Elemento (:7778) inaccesible en /api/simulation/basin-scenarios",
            severity=Severity.CRITICAL,
            category="xAgroTech Availability",
            target=f"{url_5e}/api/simulation/basin-scenarios",
            details=f"No se pudo consultar el simulador físico de cuenca: {exc}",
        ))

    # 2. Contrato de Heladas Stefan-Boltzmann + HAND (/api/simulation/frost)
    try:
        fg = _http_json(f"{url_5e}/api/simulation/frost?temp=2.0&rh=65")
        feats = fg.get("features", [])
        p0 = feats[0].get("properties", {}) if feats else {}
        if len(feats) < 50 or not (p0.get("net_radiation_loss_wm2", 0) > 0 and "dew_point_c" in p0):
            findings.append(Finding(
                id="XAGRO-FROST-002",
                name="Fallback lineal detectado en /api/simulation/frost",
                severity=Severity.HIGH,
                category="xAgroTech Physics Contract",
                target=f"{url_5e}/api/simulation/frost",
                details="El endpoint de heladas no está devolviendo net_radiation_loss_wm2 ni dew_point_c de calculateNocturnalRadiativeBalance.",
            ))
        else:
            findings.append(Finding(
                id="XAGRO-FROST-002",
                name="Motor de heladas Stefan-Boltzmann + HAND activo",
                severity=Severity.INFO,
                category="xAgroTech Physics Contract",
                target=f"{url_5e}/api/simulation/frost",
                details=f"{len(feats)} celdas evaluadas · T_skin={p0['t_skin_surface_c']}°C · R_nl={p0['net_radiation_loss_wm2']} W/m²",
            ))
    except Exception as exc:
        findings.append(Finding(
            id="XAGRO-FROST-002",
            name="Error consultando /api/simulation/frost",
            severity=Severity.HIGH,
            category="xAgroTech Availability",
            target=f"{url_5e}/api/simulation/frost",
            details=str(exc),
        ))

    # 3. Contrato UI Nivel 1 (sin claves obsoletas y con incendios/hindcasts/papers cableados)
    try:
        views_src = open(os.path.join(quinto_dir, "ui", "views-5e.js"), encoding="utf-8").read()
        server_src = open(os.path.join(quinto_dir, "server.cjs"), encoding="utf-8").read()

        forbidden = ["scaled_peak_flow_m3s", "containment_status", "simulateRadiativeFrost"]
        bad = [k for k in forbidden if k in views_src or k in server_src]
        required_hooks = [
            "loadHindcastBenchmarkInCuenca",
            "loadFloodBenchmarkInCuenca",
            "toggleFireFrontSimulation",
            "emulateHindcastOnActiveFarm",
            "toggleHeladasLayer",
            "PAPER_CIENTIFICO_AGRITWIN_IMPRIMIBLE.html",
            "INFORME_HINDCAST_REAL_IMPRIMIBLE.html",
            "INFORME_HINDCAST_REAL_INUNDACIONES_IMPRIMIBLE.html",
        ]
        missing_hooks = [h for h in required_hooks if h not in views_src]

        if bad or missing_hooks:
            findings.append(Finding(
                id="XAGRO-UI-003",
                name="Desconexión de UI o claves obsoletas en 5E",
                severity=Severity.HIGH,
                category="xAgroTech UI Contract",
                target=os.path.join(quinto_dir, "ui", "views-5e.js"),
                details=f"Claves obsoletas: {bad or 'ninguna'} | Ganchos faltantes: {missing_hooks or 'ninguno'}",
            ))
        else:
            findings.append(Finding(
                id="XAGRO-UI-003",
                name="UI Nivel 1 sincronizada (incendios, hindcasts, heladas y 3 Papers)",
                severity=Severity.INFO,
                category="xAgroTech UI Contract",
                target=os.path.join(quinto_dir, "ui", "views-5e.js"),
                details=f"0 claves obsoletas · {len(required_hooks)}/{len(required_hooks)} ganchos críticos conectados",
            ))
    except Exception as exc:
        findings.append(Finding(
            id="XAGRO-UI-003",
            name="No se pudo leer views-5e.js / server.cjs",
            severity=Severity.HIGH,
            category="xAgroTech UI Contract",
            target=quinto_dir,
            details=str(exc),
        ))

    # 4. Anti-Snapshot-Drift: Figuras 300 DPI + Scripts R + 3 Papers en Vault (:7778)
    try:
        uq_path = os.path.join(quinto_dir, "partials", "docs-uq.html")
        uq_html = open(uq_path, encoding="utf-8").read()
        fig_files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(agritwin_dir, "docs", "figures", "fig*.png")))
        r_files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(agritwin_dir, "scripts", "*.R")))
        missing_figs = [f for f in fig_files if f not in uq_html]
        missing_r = [r for r in r_files if r not in uq_html]

        http_errors = []
        for p in [
            "/docs/PAPER_CIENTIFICO_AGRITWIN_IMPRIMIBLE.html",
            "/docs/INFORME_HINDCAST_REAL_IMPRIMIBLE.html",
            "/docs/INFORME_HINDCAST_REAL_INUNDACIONES_IMPRIMIBLE.html",
        ]:
            try:
                st, _ = _http_get(url_5e + p)
                if st != 200:
                    http_errors.append(f"{p} (HTTP {st})")
            except Exception as e:
                http_errors.append(f"{p} ({e})")

        if missing_figs or missing_r or http_errors:
            findings.append(Finding(
                id="XAGRO-VAULT-004",
                name="Snapshot Drift detectado en The Vault (docs-uq.html / Papers)",
                severity=Severity.MEDIUM,
                category="xAgroTech Scientific Parity",
                target=uq_path,
                details=f"Figuras faltantes: {missing_figs} | Scripts R faltantes: {missing_r} | Errores HTTP Papers: {http_errors}",
            ))
        else:
            findings.append(Finding(
                id="XAGRO-VAULT-004",
                name="Paridad científica intacta (Atlas + Laboratorio R + 3 Papers)",
                severity=Severity.INFO,
                category="xAgroTech Scientific Parity",
                target=uq_path,
                details=f"{len(fig_files)}/{len(fig_files)} figuras 300 DPI · {len(r_files)}/{len(r_files)} scripts R · 3/3 Papers HTTP 200",
            ))
    except Exception as exc:
        findings.append(Finding(
            id="XAGRO-VAULT-004",
            name="Error auditando paridad del Vault",
            severity=Severity.MEDIUM,
            category="xAgroTech Scientific Parity",
            target=quinto_dir,
            details=str(exc),
        ))

    # 5. Salud del Gemelo Digital 3D (:7777)
    try:
        v = _http_json(f"{url_core}/api/version", timeout=2)
        findings.append(Finding(
            id="XAGRO-CORE-005",
            name="xGemeloDigital (:7777) operativo",
            severity=Severity.INFO,
            category="xAgroTech Availability",
            target=f"{url_core}/api/version",
            details=f"Servidor activo · versión {v.get('current_version', 'desconocida')}",
        ))
    except Exception:
        findings.append(Finding(
            id="XAGRO-CORE-005",
            name="xGemeloDigital (:7777) apagado o no accesible",
            severity=Severity.LOW,
            category="xAgroTech Availability",
            target=f"{url_core}/api/version",
            details="El servidor :7777 no respondió durante la ronda (inícialo desde Agrotech Products.app si necesitas el Gemelo 3D).",
        ))

    return findings
