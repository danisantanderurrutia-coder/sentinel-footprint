"""
Secret and Credential Leak Detector.
Scans source files, config files, and git repositories for hardcoded credentials.
"""
from __future__ import annotations
import os
import re
from typing import List, Tuple
from sentinel.core.models import Finding, Severity
from sentinel.modules.auditor.knowledge_base import AUDITOR_KNOWLEDGE_BASE

SECRET_PATTERNS: List[Tuple[str, str, Severity, re.Pattern]] = [
    (
        "PRIVATE_KEY",
        "Clave Privada Criptográfica (RSA/EC/SSH)",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
    ),
    (
        "AWS_ACCESS_KEY",
        "AWS Access Key ID",
        Severity.HIGH,
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])")
    ),
    (
        "AWS_SECRET_KEY",
        "AWS Secret Access Key",
        Severity.CRITICAL,
        re.compile(r"(?i)aws_?(?:secret)?_?(?:access)?_?(?:key)?\s*[:=]\s*['\"][A-Za-z0-9/+=]{40}['\"]")
    ),
    (
        "GITHUB_TOKEN",
        "Token de Acceso Personal de GitHub",
        Severity.CRITICAL,
        re.compile(r"(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{82})")
    ),
    (
        "SLACK_TOKEN",
        "Token de API de Slack",
        Severity.HIGH,
        re.compile(r"xox[baprs]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}")
    ),
    (
        "STRIPE_KEY",
        "Clave de API de Stripe",
        Severity.CRITICAL,
        re.compile(r"(?:sk|rk)_live_[0-9a-zA-Z]{24}")
    ),
    (
        "GOOGLE_API_KEY",
        "Google Cloud / Firebase API Key",
        Severity.HIGH,
        re.compile(r"AIza[0-9A-Za-z\\-_]{35}")
    ),
    (
        "DB_CONNECTION_STRING",
        "Cadena de Conexión a Base de Datos con Credenciales",
        Severity.CRITICAL,
        re.compile(r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?):\/\/[a-zA-Z0-9_]+:[^@\s]+@[a-zA-Z0-9.-]+")
    ),
    (
        "GENERIC_PASSWORD_ASSIGNMENT",
        "Contraseña o Token Asignado en Código",
        Severity.HIGH,
        re.compile(r"(?i)(password|secret_key|client_secret|auth_token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")
    ),
    (
        "ENV_FILE_EXPOSURE",
        "Archivo de Variables de Entorno (.env)",
        Severity.MEDIUM,
        re.compile(r"^#\s*Generated .env file", re.IGNORECASE)
    )
]

IGNORE_DIRS = {".git", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".idea", ".vscode", "dist", "build", ".next", "referencias"}
IGNORE_EXTS = {".png", ".jpg", ".jpeg", ".ico", ".gif", ".pdf", ".zip", ".tar.gz", ".pyc", ".woff", ".woff2", ".ttf", ".glb", ".gltf", ".mp4", ".mov", ".wav", ".mp3", ".lock"}


def scan_local_secrets(target_path: str) -> List[Finding]:
    """
    Scan a directory or file for hardcoded secrets, API keys, and sensitive tokens.
    """
    findings: List[Finding] = []
    abs_target = os.path.abspath(target_path)

    if not os.path.exists(abs_target):
        return [Finding(
            id="PATH_NOT_FOUND",
            name="Ruta objetivo no encontrada",
            severity=Severity.LOW,
            category="File System",
            target=target_path,
            details=f"La ruta {target_path} no existe en el sistema."
        )]

    files_to_scan = []
    if os.path.isfile(abs_target):
        files_to_scan.append(abs_target)
    else:
        for root, dirs, files in os.walk(abs_target):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            for file in files:
                # Alerta solo si existe un archivo .env no ignorado por git
                if file.startswith(".env") and not file.endswith((".example", ".sample", ".template")):
                    full_env = os.path.join(root, file)
                    is_git_ignored = False
                    if os.path.isdir(os.path.join(abs_target, ".git")):
                        try:
                            import subprocess
                            chk = subprocess.run(
                                ["git", "-C", abs_target, "check-ignore", "-q", full_env],
                                capture_output=True,
                                timeout=2,
                            )
                            is_git_ignored = (chk.returncode == 0)
                        except Exception:
                            pass
                    if not is_git_ignored:
                        findings.append(Finding(
                            id="EXPOSED_ENV_FILE",
                            name="Archivo .env NO ignorado por Git",
                            severity=Severity.HIGH,
                            category="Secret Management",
                            target=full_env,
                            details="Archivo .env detectado fuera de .gitignore. Añádelo a .gitignore para evitar subir secretos.",
                            educational_card=AUDITOR_KNOWLEDGE_BASE.get("HARDCODED_SECRET")
                        ))
                    continue

                if file.startswith("test_") or file.endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js")):
                    continue

                ext = os.path.splitext(file)[1].lower()
                if ext not in IGNORE_EXTS:
                    files_to_scan.append(os.path.join(root, file))

    for file_path in files_to_scan:
        rel_path = os.path.relpath(file_path, abs_target) if os.path.isdir(abs_target) else os.path.basename(file_path)
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                for line_idx, line in enumerate(f, start=1):
                    # Omitir líneas excesivamente largas (posibles minified js)
                    if len(line) > 1000:
                        continue
                    for secret_id, secret_name, severity, pattern in SECRET_PATTERNS:
                        match = pattern.search(line)
                        if match:
                            # Mascarar el secreto en el reporte por seguridad
                            matched_str = match.group(0)
                            masked = matched_str[:4] + "*" * (len(matched_str) - 8) + matched_str[-4:] if len(matched_str) > 10 else "***"
                            findings.append(Finding(
                                id=f"SECRET_{secret_id}",
                                name=secret_name,
                                severity=severity,
                                category="Secret Leak",
                                target=f"{rel_path}:{line_idx}",
                                details=f"Posible credencial detectada: '{masked}' en la línea {line_idx}.",
                                educational_card=AUDITOR_KNOWLEDGE_BASE.get("HARDCODED_SECRET")
                            ))
        except (OSError, UnicodeDecodeError):
            continue

    return findings


BUNDLE_SERVER_SECRET_PATTERNS: List[Tuple[str, str, Severity, re.Pattern]] = [
    (
        "PRIVATE_KEY",
        "Clave Privada en Bundle Compilado",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "OPENAI_KEY",
        "OpenAI API Key filtrada en bundle frontend",
        Severity.CRITICAL,
        re.compile(r"sk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,}"),
    ),
    (
        "ANTHROPIC_KEY",
        "Anthropic API Key filtrada en bundle frontend",
        Severity.CRITICAL,
        re.compile(r"sk-ant-api03-[A-Za-z0-9_-]{24,}"),
    ),
    (
        "STRIPE_LIVE_SECRET",
        "Stripe Secret Key (sk_live_/rk_live_) en bundle frontend",
        Severity.CRITICAL,
        re.compile(r"(?:sk|rk)_live_[0-9a-zA-Z]{24}"),
    ),
    (
        "GITHUB_TOKEN",
        "GitHub Token en bundle frontend",
        Severity.CRITICAL,
        re.compile(r"(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{82})"),
    ),
    (
        "AWS_ACCESS_KEY",
        "AWS Access Key ID en bundle frontend",
        Severity.HIGH,
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])"),
    ),
    (
        "SUPABASE_SERVICE_ROLE",
        "Posible Supabase service_role key expuesta en frontend",
        Severity.CRITICAL,
        re.compile(r"(?i)service_role[\"']?\s*[:=]\s*[\"']eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"),
    ),
    (
        "DB_CONNECTION_STRING",
        "Cadena de conexión a base de datos en bundle frontend",
        Severity.CRITICAL,
        re.compile(r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?):\/\/[a-zA-Z0-9_]+:[^@\s\"']+@[a-zA-Z0-9.-]+"),
    ),
]


def scan_compiled_bundles(target_path: str) -> List[Finding]:
    """
    Inspect compiled frontend output dirs (dist/, build/, .next/static/)
    for server-only secrets accidentally bundled via VITE_* or NEXT_PUBLIC_*.
    """
    findings: List[Finding] = []
    abs_target = os.path.abspath(target_path)
    if not os.path.isdir(abs_target):
        return findings

    bundle_roots = [
        os.path.join(abs_target, "dist"),
        os.path.join(abs_target, "build"),
        os.path.join(abs_target, ".next", "static"),
        os.path.join(abs_target, "web", "dist"),
    ]

    scanned_files = 0
    for b_root in bundle_roots:
        if not os.path.isdir(b_root):
            continue
        for root, _, files in os.walk(b_root):
            for fname in files:
                if not fname.endswith((".js", ".mjs", ".html")):
                    continue
                full_p = os.path.join(root, fname)
                if scanned_files >= 60:
                    break
                try:
                    if os.path.getsize(full_p) > 4_000_000:
                        continue
                    scanned_files += 1
                    with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    rel = os.path.relpath(full_p, abs_target)
                    for secret_id, secret_name, severity, pattern in BUNDLE_SERVER_SECRET_PATTERNS:
                        match = pattern.search(content)
                        if match:
                            matched_str = match.group(0)
                            masked = (
                                matched_str[:4] + "*" * max(4, min(12, len(matched_str) - 8)) + matched_str[-4:]
                                if len(matched_str) > 10
                                else "***"
                            )
                            findings.append(
                                Finding(
                                    id=f"BUNDLE_SECRET_{secret_id}",
                                    name=secret_name,
                                    severity=severity,
                                    category="Compiled Bundle Leak",
                                    target=rel,
                                    details=f"Secreto de servidor encontrado en build público '{rel}' ({masked}). Nunca uses prefijos VITE_/NEXT_PUBLIC_ para secretos.",
                                    educational_card=AUDITOR_KNOWLEDGE_BASE.get("HARDCODED_SECRET"),
                                )
                            )
                except (OSError, UnicodeDecodeError):
                    continue

    return findings
