"""
Digital Hygiene and Security Checklist & Vault Manager.
Stores hygiene items, recommendations, and local status.
"""
from __future__ import annotations
import json
import os
from typing import List, Dict, Any

DEFAULT_HYGIENE_CHECKLIST = [
    {
        "id": "hyg-1",
        "category": "Autenticación",
        "title": "Gestor de Contraseñas Único",
        "desc": "Usa Bitwarden, 1Password o KeePass con contraseñas aleatorias de 16+ caracteres. Nunca repitas passwords.",
        "severity": "CRITICAL",
        "done": False
    },
    {
        "id": "hyg-2",
        "category": "Autenticación",
        "title": "2FA Fuerte (TOTP o FIDO2)",
        "desc": "Activa verificación en dos pasos en tu correo principal, GitHub, hosting y banco usando Aegis, 2FAS o YubiKey (nunca SMS).",
        "severity": "CRITICAL",
        "done": False
    },
    {
        "id": "hyg-3",
        "category": "Desarrollo / Vibecoding",
        "title": "Pre-commit Hook para Secretos",
        "desc": "Configura git-secrets o trufflehog en tus repositorios para evitar 'git push' accidental de ficheros .env o API keys.",
        "severity": "HIGH",
        "done": False
    },
    {
        "id": "hyg-4",
        "category": "Dispositivos",
        "title": "Cifrado Completo de Disco (FileVault / BitLocker)",
        "desc": "Asegúrate de tener cifrado activo en tu portátil para proteger datos en caso de robo físico.",
        "severity": "HIGH",
        "done": False
    },
    {
        "id": "hyg-5",
        "category": "Red & Privacidad",
        "title": "DNS Cifrado (DoH / DoT)",
        "desc": "Configura NextDNS, Cloudflare (1.1.1.1) o Quad9 con DoH en tu router o sistema para evitar espionaje de peticiones.",
        "severity": "MEDIUM",
        "done": False
    },
    {
        "id": "hyg-6",
        "category": "Copias de Seguridad",
        "title": "Regla 3-2-1 de Backups",
        "desc": "Ten 3 copias de tus datos críticos, en 2 soportes distintos, con 1 fuera de tu ubicación (cloud cifrado).",
        "severity": "HIGH",
        "done": False
    },
    {
        "id": "hyg-7",
        "category": "Web & Dominios",
        "title": "Registrar Lock & DNSSEC",
        "desc": "Bloquea transferencias de dominio en tu registrador y activa DNSSEC para evitar envenenamiento de DNS.",
        "severity": "MEDIUM",
        "done": False
    }
]

HYGIENE_FILE = os.path.expanduser("~/.sentinel_hygiene.json")

def get_hygiene_checklist() -> List[Dict[str, Any]]:
    if not os.path.exists(HYGIENE_FILE):
        save_hygiene_checklist(DEFAULT_HYGIENE_CHECKLIST)
        return DEFAULT_HYGIENE_CHECKLIST
    try:
        with open(HYGIENE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return DEFAULT_HYGIENE_CHECKLIST

def save_hygiene_checklist(items: List[Dict[str, Any]]) -> None:
    with open(HYGIENE_FILE, "w", encoding="utf-8") as f:
        json.dump(items, f, indent=2, ensure_ascii=False)

def toggle_hygiene_item(item_id: str) -> List[Dict[str, Any]]:
    items = get_hygiene_checklist()
    for it in items:
        if it["id"] == item_id:
            it["done"] = not it.get("done", False)
            break
    save_hygiene_checklist(items)
    return items
