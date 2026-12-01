"""
Web Fleet & Quality Auditor for Sentinel.
Discovers Daniel's web projects in ~/Documents and GitHub (@danisantanderurrutia-coder),
and evaluates whether each web page is genuinely good across 5 pillars:
  1. Seguridad & Secretos (headers, HTTPS, no leaked API keys / .env, target="_blank" rel="noopener")
  2. SEO & Identidad Social (title, meta description, OpenGraph, favicon, canonical)
  3. Accesibilidad & Semántica Mobile (html lang, viewport, alt attributes, semantic landmarks, headings)
  4. Rendimiento & Arquitectura de Assets (response time, HTML weight, heavy unoptimized assets, scripts)
  5. Despliegue & Higiene de Código (HTTP 200 live status, GitHub Pages CI/CD, .gitignore, clean git)
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

import requests

from sentinel.core.config import settings
from sentinel.modules.auditor.headers import analyze_security_headers
from sentinel.modules.auditor.secrets import scan_local_secrets

DOCUMENTS_ROOT = os.path.expanduser("~/Documents")
LOCAL_EVALUATIONS_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "local_reports", "fleet_evaluations.json")
)

IGNORE_SCAN_DIRS = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    "referencias",
}


def _resolve_github_owner(explicit_owner: str = "") -> str:
    """Resolve GitHub username dynamically from argument, env, or local gh CLI."""
    if explicit_owner and explicit_owner.strip():
        return explicit_owner.strip()
    env_owner = os.environ.get("SENTINEL_GITHUB_OWNER", "").strip()
    if env_owner:
        return env_owner
    try:
        login = subprocess.check_output(
            ["gh", "api", "user", "--jq", ".login"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        if login:
            return login
    except Exception:
        pass
    return ""


class WebQualityHTMLParser(HTMLParser):
    """Lightweight stdlib HTML analyzer for SEO, Accessibility, Security, and Assets."""

    def __init__(self) -> None:
        super().__init__()
        self.html_lang: Optional[str] = None
        self.in_title = False
        self.title_parts: List[str] = []
        self.meta_description: Optional[str] = None
        self.meta_viewport: Optional[str] = None
        self.meta_charset: bool = False
        self.og_tags: Dict[str, str] = {}
        self.has_favicon = False
        self.has_canonical = False
        self.h1_count = 0
        self.heading_count = 0
        self.semantic_tags: set[str] = set()
        self.img_total = 0
        self.img_missing_alt = 0
        self.external_blank_unsafe = 0
        self.http_mixed_links: List[str] = []
        self.script_srcs: List[str] = []
        self.inline_scripts_count = 0
        self.has_root_mount = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "html":
            lang = attr_map.get("lang", "").strip()
            if lang:
                self.html_lang = lang

        elif t == "title":
            self.in_title = True

        elif t == "meta":
            if "charset" in attr_map:
                self.meta_charset = True
            name = attr_map.get("name", "").lower()
            prop = attr_map.get("property", "").lower()
            content = attr_map.get("content", "").strip()
            if name == "description" and content:
                self.meta_description = content
            elif name == "viewport" and content:
                self.meta_viewport = content
            if prop.startswith("og:") and content:
                self.og_tags[prop] = content
            if attr_map.get("http-equiv", "").lower() == "content-type" and "charset" in content.lower():
                self.meta_charset = True

        elif t == "link":
            rel = attr_map.get("rel", "").lower()
            href = attr_map.get("href", "").strip()
            if "icon" in rel and href:
                self.has_favicon = True
            if "canonical" in rel and href:
                self.has_canonical = True
            if href.startswith("http://") and not href.startswith("http://localhost") and not href.startswith("http://127.0.0.1"):
                self.http_mixed_links.append(href)

        elif t == "h1":
            self.h1_count += 1
            self.heading_count += 1
        elif t in {"h2", "h3", "h4"}:
            self.heading_count += 1

        elif t in {"main", "nav", "header", "footer", "section", "article"}:
            self.semantic_tags.add(t)

        elif t == "div":
            div_id = attr_map.get("id", "").lower()
            if div_id in {"root", "app", "__next"}:
                self.has_root_mount = True

        elif t == "img":
            self.img_total += 1
            if "alt" not in attr_map:
                self.img_missing_alt += 1
            src = attr_map.get("src", "").strip()
            if src.startswith("http://") and not src.startswith("http://localhost"):
                self.http_mixed_links.append(src)

        elif t == "a":
            href = attr_map.get("href", "").strip()
            target = attr_map.get("target", "").lower()
            rel = attr_map.get("rel", "").lower()
            if target == "_blank" and href.startswith("http"):
                if "noopener" not in rel and "noreferrer" not in rel:
                    self.external_blank_unsafe += 1

        elif t == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.script_srcs.append(src)
                if src.startswith("http://") and not src.startswith("http://localhost"):
                    self.http_mixed_links.append(src)
            else:
                self.inline_scripts_count += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)

    @property
    def title(self) -> str:
        return "".join(self.title_parts).strip()


def _normalize_repo_slug(remote_url: str, target_owner: str = "") -> Optional[str]:
    """Extract repo name from git remote URL if it belongs to target_owner (or any owner if unspecified)."""
    if not remote_url:
        return None
    m = re.search(r"github\.com[:/]([^/]+)/([^/.]+?)(?:\.git)?$", remote_url.strip())
    if m:
        owner, repo = m.group(1), m.group(2)
        if not target_owner or owner.lower() == target_owner.lower():
            return repo
    return None


def _detect_entry_html(project_dir: str) -> Optional[str]:
    """Find the primary HTML entry file in a web project."""
    candidates = [
        os.path.join(project_dir, "index.html"),
        os.path.join(project_dir, "web", "index.html"),
        os.path.join(project_dir, "public", "index.html"),
        os.path.join(project_dir, "docs", "index.html"),
        os.path.join(project_dir, "src", "index.html"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def _detect_stack(project_dir: str, entry_html: Optional[str]) -> str:
    """Detect the frontend tech stack of a project."""
    pkg_candidates = [
        os.path.join(project_dir, "package.json"),
        os.path.join(project_dir, "web", "package.json"),
    ]
    for pkg_path in pkg_candidates:
        if os.path.isfile(pkg_path):
            try:
                with open(pkg_path, "r", encoding="utf-8") as f:
                    pkg = json.load(f)
                deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
                parts = []
                if "next" in deps:
                    parts.append("Next.js")
                elif "react" in deps:
                    parts.append("React")
                elif "vue" in deps:
                    parts.append("Vue")
                elif "svelte" in deps:
                    parts.append("Svelte")
                if "three" in deps or "@react-three/fiber" in deps:
                    parts.append("Three.js 3D")
                if "vite" in deps:
                    parts.append("Vite")
                if "tailwindcss" in deps:
                    parts.append("Tailwind")
                if "typescript" in deps:
                    parts.append("TS")
                if "express" in deps:
                    parts.append("Express")
                if parts:
                    return " · ".join(parts[:3])
                return "Node.js Web"
            except Exception:
                pass
    if os.path.isfile(os.path.join(project_dir, "pyproject.toml")) or os.path.isfile(os.path.join(project_dir, "requirements.txt")):
        return "Python + HTML"
    if entry_html:
        return "HTML5 / Vanilla JS"
    return "Web Project"


def discover_web_fleet(include_github_api: bool = True, github_owner: str = "") -> List[Dict[str, Any]]:
    """
    Discover all web projects across ~/Documents and optionally correlate with GitHub repositories.
    """
    owner = _resolve_github_owner(github_owner)
    local_by_repo: Dict[str, Dict[str, Any]] = {}
    standalone_local: List[Dict[str, Any]] = []

    if os.path.isdir(DOCUMENTS_ROOT):
        for root, dirs, files in os.walk(DOCUMENTS_ROOT, followlinks=False):
            rel = os.path.relpath(root, DOCUMENTS_ROOT)
            depth = 0 if rel == "." else rel.count(os.sep) + 1
            if depth > 3:
                dirs[:] = []
                continue

            dirs[:] = [
                d for d in dirs
                if d not in IGNORE_SCAN_DIRS and not d.startswith(".") and not os.path.islink(os.path.join(root, d))
            ]

            has_git = os.path.isdir(os.path.join(root, ".git"))
            entry_html = _detect_entry_html(root)
            has_pkg = os.path.isfile(os.path.join(root, "package.json")) or os.path.isfile(os.path.join(root, "web", "package.json"))

            if not (entry_html or (has_git and has_pkg)):
                continue

            # Skip nested web folder if parent was already registered as a git repo
            parent_dir = os.path.dirname(root)
            if not has_git and os.path.isdir(os.path.join(parent_dir, ".git")) and _detect_entry_html(parent_dir):
                continue

            remote_url = ""
            repo_slug = None
            if has_git:
                try:
                    remote_url = subprocess.check_output(
                        ["git", "-C", root, "remote", "get-url", "origin"],
                        stderr=subprocess.DEVNULL,
                        text=True,
                        timeout=2,
                    ).strip()
                    repo_slug = _normalize_repo_slug(remote_url, owner)
                except Exception:
                    pass

                # Ignore third-party cloned repos when owner is known
                if remote_url and owner and not repo_slug:
                    dirs[:] = []
                    continue

            stack = _detect_stack(root, entry_html)
            has_workflow = os.path.isdir(os.path.join(root, ".github", "workflows"))

            item = {
                "id": (repo_slug or os.path.basename(root)).lower().replace(" ", "-"),
                "name": repo_slug or os.path.basename(root).strip(),
                "folder_name": os.path.basename(root).strip(),
                "local_path": root,
                "rel_documents_path": f"~/Documents/{rel}",
                "entry_html": entry_html,
                "stack": stack,
                "repo_name": repo_slug,
                "repo_url": f"https://github.com/{owner}/{repo_slug}" if (owner and repo_slug) else "",
                "pages_url": f"https://{owner}.github.io/{repo_slug}/" if (owner and repo_slug) else "",
                "description": "",
                "has_local": True,
                "has_github": bool(repo_slug),
                "has_ci_workflow": has_workflow,
            }

            if repo_slug:
                local_by_repo[repo_slug.lower()] = item
                if os.path.basename(root).lower() not in {"agrotech"}:
                    dirs[:] = []
            else:
                standalone_local.append(item)
                dirs[:] = []

    # Correlate with live GitHub repos via gh CLI or public API if requested
    gh_repos: List[Dict[str, Any]] = []
    if include_github_api and owner:
        try:
            out = subprocess.check_output(
                [
                    "gh", "repo", "list", owner,
                    "--limit", "40",
                    "--json", "name,url,homepageUrl,description",
                ],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=6,
            )
            gh_repos = json.loads(out)
        except Exception:
            try:
                r = requests.get(
                    f"https://api.github.com/users/{owner}/repos?per_page=40&sort=updated",
                    timeout=5,
                    headers={"User-Agent": settings.USER_AGENT},
                )
                if r.ok:
                    for repo in r.json():
                        gh_repos.append({
                            "name": repo.get("name", ""),
                            "url": repo.get("html_url", ""),
                            "homepageUrl": repo.get("homepage") or "",
                            "description": repo.get("description") or "",
                        })
            except Exception:
                pass

    fleet: List[Dict[str, Any]] = []
    seen_slugs: set[str] = set()

    for gr in gh_repos:
        rname = gr.get("name", "")
        if not rname:
            continue
        key = rname.lower()
        seen_slugs.add(key)
        homepage = (gr.get("homepageUrl") or "").strip()
        default_pages = f"https://{owner}.github.io/{rname}/" if owner else ""
        is_pure_backend = rname in {"sentinel-footprint"}

        if key in local_by_repo:
            merged = local_by_repo[key]
            merged["repo_name"] = rname
            merged["repo_url"] = gr.get("url") or merged["repo_url"]
            merged["description"] = gr.get("description") or merged["description"]
            merged["pages_url"] = homepage or ("" if is_pure_backend else default_pages)
            merged["has_github"] = True
            fleet.append(merged)
        else:
            if is_pure_backend:
                continue
            fleet.append({
                "id": key,
                "name": rname,
                "folder_name": rname,
                "local_path": "",
                "rel_documents_path": "",
                "entry_html": None,
                "stack": "GitHub Repository",
                "repo_name": rname,
                "repo_url": gr.get("url", f"https://github.com/{owner}/{rname}"),
                "pages_url": homepage or default_pages,
                "description": gr.get("description") or "",
                "has_local": False,
                "has_github": True,
                "has_ci_workflow": True,
            })

    # Append any local git repos that weren't in gh_repos list + standalone local web apps
    for key, item in local_by_repo.items():
        if key not in seen_slugs:
            fleet.append(item)

    for item in standalone_local:
        if item["name"].lower() not in seen_slugs:
            fleet.append(item)
            seen_slugs.add(item["name"].lower())

    # Sort: projects with both Local + GitHub first, then GitHub Pages, then Local only
    fleet.sort(key=lambda x: (not (x["has_local"] and x["has_github"]), not x["has_github"], x["name"].lower()))
    return fleet


def _find_large_assets(project_dir: str, threshold_mb: float = 2.5) -> List[Tuple[str, float]]:
    """Find unoptimized static assets > threshold_mb inside public/assets/src/root."""
    large: List[Tuple[str, float]] = []
    if not project_dir or not os.path.isdir(project_dir):
        return large
    asset_exts = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp4", ".mov", ".wav", ".mp3", ".glb", ".gltf"}
    threshold_bytes = threshold_mb * 1024 * 1024

    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in IGNORE_SCAN_DIRS and d != "dist" and not d.startswith(".")]
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            if ext in asset_exts:
                fpath = os.path.join(root, fname)
                try:
                    sz = os.path.getsize(fpath)
                    if sz >= threshold_bytes:
                        rel = os.path.relpath(fpath, project_dir)
                        large.append((rel, round(sz / (1024 * 1024), 2)))
                except OSError:
                    pass
    large.sort(key=lambda x: -x[1])
    return large[:6]


def _scan_source_seo_a11y_hints(project_dir: str) -> Dict[str, bool]:
    """For SPA (React/Vite) projects, check if src/ components dynamically set document.title or alt attributes."""
    hints = {"sets_doc_title": False, "has_aria": False, "has_semantic_jsx": False}
    src_dir = os.path.join(project_dir, "src")
    if not os.path.isdir(src_dir):
        src_dir = os.path.join(project_dir, "web", "src")
    if not os.path.isdir(src_dir):
        return hints

    for root, _, files in os.walk(src_dir):
        for fname in files:
            if fname.endswith((".tsx", ".jsx", ".ts", ".js")):
                try:
                    with open(os.path.join(root, fname), "r", encoding="utf-8", errors="ignore") as f:
                        txt = f.read()
                    if "document.title" in txt:
                        hints["sets_doc_title"] = True
                    if "aria-label" in txt or "role=" in txt:
                        hints["has_aria"] = True
                    if any(tag in txt for tag in ("<main", "<nav", "<header", "<footer", "<section")):
                        hints["has_semantic_jsx"] = True
                except OSError:
                    pass
    return hints


def audit_web_project(
    local_path: str = "",
    live_url: str = "",
    project_name: str = "",
) -> Dict[str, Any]:
    """
    Comprehensive 5-Pillar Quality & Security Audit of a Web Project (Local Documents + Live GitHub Pages).
    Returns pillar scores (0-100), overall score, letter grade, actionable checks, and ready-to-copy fixes.
    """
    checks: List[Dict[str, Any]] = []
    recommendations: List[Dict[str, str]] = []

    html_content = ""
    html_source_label = "No HTML encontrado"
    live_status_code = 0
    response_ms = 0
    live_size_kb = 0.0
    live_headers: Dict[str, str] = {}
    is_live_online = False

    # 1. Read Local HTML if available
    entry_html = _detect_entry_html(local_path) if local_path and os.path.isdir(local_path) else None
    if entry_html and os.path.isfile(entry_html):
        try:
            with open(entry_html, "r", encoding="utf-8", errors="ignore") as f:
                html_content = f.read()
            html_source_label = os.path.relpath(entry_html, local_path)
        except OSError:
            pass

    # 2. Probe Live URL if provided
    if live_url and live_url.startswith(("http://", "https://")):
        t0 = time.perf_counter()
        try:
            resp = requests.get(
                live_url,
                timeout=6,
                allow_redirects=True,
                headers={"User-Agent": settings.USER_AGENT},
            )
            response_ms = int((time.perf_counter() - t0) * 1000)
            live_status_code = resp.status_code
            live_size_kb = round(len(resp.content) / 1024, 1)
            live_headers = {k.lower(): v for k, v in resp.headers.items()}
            if resp.status_code == 200:
                is_live_online = True
                if not html_content:
                    html_content = resp.text
                    html_source_label = live_url
        except requests.RequestException:
            live_status_code = 0

    # Parse HTML
    parser = WebQualityHTMLParser()
    if html_content:
        try:
            parser.feed(html_content)
        except Exception:
            pass

    spa_hints = _scan_source_seo_a11y_hints(local_path) if local_path and os.path.isdir(local_path) else {
        "sets_doc_title": False, "has_aria": False, "has_semantic_jsx": False
    }

    # =========================================================================
    # PILLAR 1: SEGURIDAD & SECRETOS (0 - 100)
    # =========================================================================
    sec_score = 100

    # Local secrets check
    secret_findings = []
    if local_path and os.path.isdir(local_path):
        raw_secrets = scan_local_secrets(local_path)
        # Filter out PATH_NOT_FOUND
        secret_findings = [s for s in raw_secrets if s.id != "PATH_NOT_FOUND"]
        if secret_findings:
            sec_score -= min(55, len(secret_findings) * 25)
            checks.append({
                "pillar": "security",
                "status": "fail",
                "title": f"{len(secret_findings)} posible(s) secreto(s) o .env expuesto(s) en código local",
                "detail": f"Ejemplo: {secret_findings[0].name} en {secret_findings[0].target}",
            })
            recommendations.append({
                "pillar": "Seguridad",
                "title": "Eliminar credenciales hardcodeadas y proteger .env",
                "snippet": "# Añade a .gitignore inmediatamente:\n.env\n.env.local\n.env.*.local\ncredentials.json\n*.pem",
            })
        else:
            checks.append({
                "pillar": "security",
                "status": "pass",
                "title": "Código local limpio de API keys y archivos .env expuestos",
                "detail": "Escaneo estático de patrones AWS, GitHub PAT, Stripe, Google API y claves privadas superado.",
            })

    # HTTPS & Security Headers on Live URL
    if is_live_online:
        is_https = live_url.startswith("https://")
        if is_https:
            checks.append({
                "pillar": "security",
                "status": "pass",
                "title": "Transporte HTTPS activo y certificado TLS válido",
                "detail": f"Servido de forma cifrada desde {live_url}",
            })
        else:
            sec_score -= 30
            checks.append({
                "pillar": "security",
                "status": "fail",
                "title": "La URL pública no fuerza HTTPS",
                "detail": "Activa 'Enforce HTTPS' en la configuración de GitHub Pages.",
            })

        has_hsts = "strict-transport-security" in live_headers
        has_csp = "content-security-policy" in live_headers or 'http-equiv="content-security-policy"' in html_content.lower()
        if has_hsts:
            checks.append({
                "pillar": "security",
                "status": "pass",
                "title": "Cabecera HSTS activa en producción",
                "detail": live_headers.get("strict-transport-security", ""),
            })
        else:
            sec_score -= 10
            checks.append({
                "pillar": "security",
                "status": "warn",
                "title": "Sin cabecera HSTS estricta",
                "detail": "Recomendado añadir Strict-Transport-Security si usas Cloudflare/Vercel/Nginx.",
            })

        if not has_csp:
            sec_score -= 12
            checks.append({
                "pillar": "security",
                "status": "warn",
                "title": "Falta Content-Security-Policy (CSP) en HTML o cabeceras",
                "detail": "En GitHub Pages puedes inyectar CSP mediante <meta http-equiv=\"Content-Security-Policy\">.",
            })
            recommendations.append({
                "pillar": "Seguridad",
                "title": "Inyectar CSP compatible con sitios estáticos / GitHub Pages",
                "snippet": '<meta http-equiv="Content-Security-Policy" content="default-src \'self\' https: data: blob: \'unsafe-inline\'; object-src \'none\'; base-uri \'self\';">',
            })
        else:
            checks.append({
                "pillar": "security",
                "status": "pass",
                "title": "Política Content-Security-Policy (CSP) detectada",
                "detail": "Protección activa frente a inyección de objetos y orígenes no autorizados.",
            })

    # Mixed content & unsafe target="_blank"
    if parser.http_mixed_links:
        sec_score -= 15
        checks.append({
            "pillar": "security",
            "status": "fail",
            "title": f"Contenido mixto HTTP inseguro ({len(parser.http_mixed_links)} recurso/s)",
            "detail": f"Recurso en texto plano: {parser.http_mixed_links[0][:80]}",
        })
    if parser.external_blank_unsafe > 0:
        sec_score -= 8
        checks.append({
            "pillar": "security",
            "status": "warn",
            "title": f"{parser.external_blank_unsafe} enlace(s) target=\"_blank\" sin rel=\"noopener noreferrer\"",
            "detail": "Evita tabnabbing añadiendo rel=\"noopener noreferrer\" a enlaces externos.",
        })

    sec_score = max(0, min(100, sec_score))

    # =========================================================================
    # PILLAR 2: SEO & IDENTIDAD SOCIAL (0 - 100)
    # =========================================================================
    seo_score = 100
    title_text = parser.title
    site_label = project_name or "Tu Proyecto Web"

    if title_text and len(title_text) >= 8 and title_text.lower() not in {"vite + react", "vite + react + ts", "react app", "document"}:
        checks.append({
            "pillar": "seo",
            "status": "pass",
            "title": f"Título de página descriptivo ({len(title_text)} caracteres)",
            "detail": f"«{title_text[:80]}»",
        })
    else:
        seo_score -= 25
        bad_reason = "Usa el título genérico de plantilla Vite/React" if title_text else "No tiene etiqueta <title>"
        checks.append({
            "pillar": "seo",
            "status": "fail",
            "title": "Título <title> ausente o genérico de plantilla",
            "detail": f"{bad_reason} (actual: «{title_text or 'vacío'}»).",
        })

    if parser.meta_description and len(parser.meta_description) >= 30:
        checks.append({
            "pillar": "seo",
            "status": "pass",
            "title": f"Meta description configurada ({len(parser.meta_description)} caracteres)",
            "detail": f"«{parser.meta_description[:100]}…»" if len(parser.meta_description) > 100 else f"«{parser.meta_description}»",
        })
    else:
        seo_score -= 25
        checks.append({
            "pillar": "seo",
            "status": "fail",
            "title": "Falta <meta name=\"description\"> para buscadores",
            "detail": "Google y DuckDuckGo no tendrán resumen claro al indexar tu web.",
        })

    has_og = "og:title" in parser.og_tags and ("og:description" in parser.og_tags or "og:image" in parser.og_tags)
    if has_og:
        checks.append({
            "pillar": "seo",
            "status": "pass",
            "title": f"Tarjetas sociales OpenGraph activas ({len(parser.og_tags)} etiquetas og:*)",
            "detail": "Vista previa enriquecida lista para WhatsApp, LinkedIn y X.",
        })
    else:
        seo_score -= 20
        checks.append({
            "pillar": "seo",
            "status": "warn",
            "title": "Sin etiquetas OpenGraph (og:title, og:description, og:image)",
            "detail": "Al compartir el link por WhatsApp, LinkedIn o X aparecerá sin tarjeta visual.",
        })

    if parser.has_favicon:
        checks.append({
            "pillar": "seo",
            "status": "pass",
            "title": "Favicon personalizado vinculado en <head>",
            "detail": "Identidad visual presente en pestañas del navegador.",
        })
    else:
        seo_score -= 15
        checks.append({
            "pillar": "seo",
            "status": "warn",
            "title": "Sin <link rel=\"icon\"> explícito",
            "detail": "El navegador mostrará un icono vacío (404 en /favicon.ico).",
        })

    if not parser.has_canonical:
        seo_score -= 5

    if seo_score < 85:
        canon_url = live_url or f"https://tudominio.dev/{site_label}/"
        recommendations.append({
            "pillar": "SEO & Social",
            "title": f"Bloque <head> profesional listo para {site_label}",
            "snippet": (
                f'<title>{site_label} — Plataforma Interactiva</title>\n'
                f'<meta name="description" content="Explora {site_label}: plataforma web interactiva." />\n'
                f'<link rel="canonical" href="{canon_url}" />\n'
                f'<meta property="og:type" content="website" />\n'
                f'<meta property="og:title" content="{site_label}" />\n'
                f'<meta property="og:description" content="Explora {site_label}: plataforma web interactiva." />\n'
                f'<meta property="og:url" content="{canon_url}" />\n'
                f'<meta name="twitter:card" content="summary_large_image" />'
            ),
        })

    seo_score = max(0, min(100, seo_score))

    # =========================================================================
    # PILLAR 3: ACCESIBILIDAD & UX MOBILE (0 - 100)
    # =========================================================================
    a11y_score = 100

    if parser.html_lang:
        checks.append({
            "pillar": "a11y",
            "status": "pass",
            "title": f"Idioma del documento declarado (<html lang=\"{parser.html_lang}\">)",
            "detail": "Lectores de pantalla y traductores automáticos detectan el idioma correctamente.",
        })
    else:
        a11y_score -= 20
        checks.append({
            "pillar": "a11y",
            "status": "fail",
            "title": "Etiqueta <html> sin atributo lang=\"es\" / \"en\"",
            "detail": "Penaliza accesibilidad WCAG 3.1.1 y pronunciación en lectores de voz.",
        })

    if parser.meta_viewport and "width=device-width" in parser.meta_viewport.replace(" ", "").lower():
        checks.append({
            "pillar": "a11y",
            "status": "pass",
            "title": "Diseño adaptable Mobile Viewport activo",
            "detail": parser.meta_viewport,
        })
    else:
        a11y_score -= 30
        checks.append({
            "pillar": "a11y",
            "status": "fail",
            "title": "Falta <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">",
            "detail": "La web se verá diminuta o rota en teléfonos móviles.",
        })

    if not parser.meta_charset:
        a11y_score -= 10
        checks.append({
            "pillar": "a11y",
            "status": "warn",
            "title": "Falta <meta charset=\"UTF-8\"> explícito",
            "detail": "Tildes y eñes pueden romperse en ciertos navegadores.",
        })

    if parser.img_missing_alt > 0:
        a11y_score -= min(20, parser.img_missing_alt * 5)
        checks.append({
            "pillar": "a11y",
            "status": "warn",
            "title": f"{parser.img_missing_alt} de {parser.img_total} imagen(es) en HTML sin atributo alt",
            "detail": "Añade alt descriptivo (o alt=\"\" si es decorativa) para accesibilidad.",
        })

    has_semantics = bool(parser.semantic_tags) or spa_hints["has_semantic_jsx"]
    if has_semantics:
        checks.append({
            "pillar": "a11y",
            "status": "pass",
            "title": "Estructura semántica HTML5 detectada",
            "detail": "Uso correcto de regiones navegables (<header>, <main>, <nav>, <section>).",
        })
    else:
        a11y_score -= 15
        checks.append({
            "pillar": "a11y",
            "status": "warn",
            "title": "Poca estructura semántica (<main>, <nav>, <header>)",
            "detail": "Usa etiquetas HTML5 semánticas en lugar de solo <div> para mejorar UX y SEO.",
        })

    a11y_score = max(0, min(100, a11y_score))

    # =========================================================================
    # PILLAR 4: RENDIMIENTO & ARQUITECTURA DE ASSETS (0 - 100)
    # =========================================================================
    perf_score = 100

    if is_live_online:
        if response_ms <= 600:
            checks.append({
                "pillar": "performance",
                "status": "pass",
                "title": f"Respuesta rápida del servidor ({response_ms} ms · {live_size_kb} KB HTML)",
                "detail": "TTFB excelente desde CDN / GitHub Pages.",
            })
        elif response_ms <= 1600:
            perf_score -= 10
            checks.append({
                "pillar": "performance",
                "status": "warn",
                "title": f"Tiempo de respuesta moderado ({response_ms} ms)",
                "detail": f"Peso del documento inicial: {live_size_kb} KB.",
            })
        else:
            perf_score -= 25
            checks.append({
                "pillar": "performance",
                "status": "fail",
                "title": f"Respuesta lenta ({response_ms} ms)",
                "detail": "Revisa redirecciones o tamaño del HTML inicial.",
            })

    html_kb = round(len(html_content.encode("utf-8")) / 1024, 1) if html_content else 0.0
    if html_kb > 250:
        perf_score -= 20
        checks.append({
            "pillar": "performance",
            "status": "warn",
            "title": f"Archivo HTML monolítico pesado ({html_kb} KB)",
            "detail": "Considera extraer estilos/datos JSON grandes a archivos separados con caché.",
        })

    large_assets = _find_large_assets(local_path) if local_path else []
    if large_assets:
        perf_score -= min(30, len(large_assets) * 10)
        top_examples = ", ".join(f"{name} ({mb} MB)" for name, mb in large_assets[:3])
        checks.append({
            "pillar": "performance",
            "status": "warn",
            "title": f"{len(large_assets)} archivo(s) multimedia pesado(s) sin comprimir (>2.5 MB)",
            "detail": f"Detectados: {top_examples}. Convierte imágenes a WebP/AVIF para carga instantánea.",
        })
        recommendations.append({
            "pillar": "Rendimiento",
            "title": "Comprimir imágenes pesadas a WebP manteniendo calidad visual",
            "snippet": "# En macOS / terminal con cwebp o sips:\nfor f in public/**/*.{png,jpg}; do cwebp -q 82 \"$f\" -o \"${f%.*}.webp\"; done",
        })
    elif local_path and os.path.isdir(local_path):
        checks.append({
            "pillar": "performance",
            "status": "pass",
            "title": "Assets locales ligeros (<2.5 MB por archivo)",
            "detail": "No se detectaron imágenes o vídeos gigantes bloqueando la descarga.",
        })

    perf_score = max(0, min(100, perf_score))

    # =========================================================================
    # PILLAR 5: DESPLIEGUE & HIGIENE DE REPOSITORIO (0 - 100)
    # =========================================================================
    dep_score = 100

    if live_url:
        if is_live_online:
            checks.append({
                "pillar": "deploy",
                "status": "pass",
                "title": f"Producción Online (HTTP 200 OK en {response_ms} ms)",
                "detail": live_url,
            })
        else:
            dep_score -= 45
            status_txt = f"HTTP {live_status_code}" if live_status_code else "Sin respuesta / 404"
            checks.append({
                "pillar": "deploy",
                "status": "fail",
                "title": f"URL pública no disponible ({status_txt})",
                "detail": f"{live_url} no carga en vivo. Verifica Settings → Pages en GitHub.",
            })
    else:
        dep_score -= 25
        checks.append({
            "pillar": "deploy",
            "status": "warn",
            "title": "Proyecto solo local (sin URL de GitHub Pages publicada)",
            "detail": "Publica en GitHub Pages o Vercel para compartir la web online.",
        })

    if local_path and os.path.isdir(local_path):
        has_gitignore = os.path.isfile(os.path.join(local_path, ".gitignore"))
        if has_gitignore:
            checks.append({
                "pillar": "deploy",
                "status": "pass",
                "title": "Archivo .gitignore presente en el proyecto",
                "detail": "Previene subir node_modules, .venv o artefactos temporales.",
            })
        else:
            dep_score -= 15
            checks.append({
                "pillar": "deploy",
                "status": "warn",
                "title": "Falta archivo .gitignore en la raíz local",
                "detail": "Riesgo de subir archivos basura o .DS_Store al repositorio.",
            })

        has_readme = os.path.isfile(os.path.join(local_path, "README.md"))
        if not has_readme:
            dep_score -= 10
            checks.append({
                "pillar": "deploy",
                "status": "warn",
                "title": "Sin documentación README.md",
                "detail": "Añade un README con descripción, capturas y cómo levantar la web.",
            })

    dep_score = max(0, min(100, dep_score))

    # Weighted Overall Quality Score ("¿Qué tan buena es esta web?")
    overall = int(round(
        sec_score * 0.25
        + seo_score * 0.20
        + a11y_score * 0.20
        + perf_score * 0.15
        + dep_score * 0.20
    ))

    if overall >= 90:
        grade, verdict = "A+", "Excelente — Lista para Producción"
    elif overall >= 80:
        grade, verdict = "A", "Muy Buena — Sólida y Bien Construida"
    elif overall >= 70:
        grade, verdict = "B", "Buena — Pulir detalles de SEO/Cabeceras"
    elif overall >= 55:
        grade, verdict = "C", "Mejorable — Requiere ajustes antes de compartir"
    else:
        grade, verdict = "D", "Atención Requerida — Fallos críticos o caída"

    return {
        "project_name": project_name or os.path.basename(local_path) or live_url,
        "local_path": local_path,
        "live_url": live_url,
        "html_analyzed": html_source_label,
        "is_live_online": is_live_online,
        "live_status_code": live_status_code,
        "response_ms": response_ms,
        "overall_score": overall,
        "grade": grade,
        "verdict": verdict,
        "pillars": {
            "security": sec_score,
            "seo": seo_score,
            "accessibility": a11y_score,
            "performance": perf_score,
            "deploy": dep_score,
        },
        "meta_snapshot": {
            "title": title_text,
            "description": parser.meta_description or "",
            "lang": parser.html_lang or "",
            "has_og": has_og,
            "has_favicon": parser.has_favicon,
            "img_total": parser.img_total,
            "img_missing_alt": parser.img_missing_alt,
            "large_assets_count": len(large_assets),
            "secrets_count": len(secret_findings),
        },
        "checks": checks,
        "recommendations": recommendations,
    }


def load_local_evaluations() -> Dict[str, Any]:
    """Load private web evaluations stored locally in gitignored local_reports/."""
    if not os.path.isfile(LOCAL_EVALUATIONS_PATH):
        return {"saved_at": None, "count": 0, "projects": [], "reports": {}}
    try:
        with open(LOCAL_EVALUATIONS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"saved_at": None, "count": 0, "projects": [], "reports": {}}


def save_local_evaluation(project_id: str, report: Dict[str, Any], project_meta: Optional[Dict[str, Any]] = None) -> None:
    """Persist an evaluation into local_reports/fleet_evaluations.json (never tracked by Git)."""
    import datetime
    data = load_local_evaluations()
    reports = data.get("reports", {})
    reports[project_id] = report
    projects = data.get("projects", [])
    if project_meta:
        existing_ids = {p.get("id") for p in projects}
        if project_id not in existing_ids:
            projects.append(project_meta)
    payload = {
        "saved_at": datetime.datetime.now().isoformat(),
        "note": "Evaluaciones locales privadas de tus webs (excluidas de Git / GitHub).",
        "count": len(reports),
        "projects": projects,
        "reports": reports,
    }
    os.makedirs(os.path.dirname(LOCAL_EVALUATIONS_PATH), exist_ok=True)
    with open(LOCAL_EVALUATIONS_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
