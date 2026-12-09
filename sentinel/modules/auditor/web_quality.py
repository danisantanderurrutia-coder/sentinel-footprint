"""
Sentinel 4-Role Web Inspector & Fleet Quality Auditor.
Evaluates any web project (Local ~/Documents folder, GitHub repository, or Live URL)
under Sentinel's 4 Specialized Roles ("Títulos") + Site Context Profile:

  1. SENTINEL // CISO (Ciberseguridad, Secretos, Cabeceras OWASP, TLS & Third-Party Embeds #9)
  2. SENTINEL // DPO & LEGAL (RGPD/LOPD/Impressum, Políticas #1-#3/#5, Consentimiento Cookies #4 & Forms #6,
     Minimización #7, Tracking Disclosure #8, Datos del Negocio #16, Ley Local #18 + Integridad #14/#15/#17)
  3. SENTINEL // UX & A11Y (Alt-Text #10, Contraste #11, Teclado #12, Botones Claros #13 & Salud de Formularios)
  4. SENTINEL // GROWTH & SEO (robots.txt sin bloqueo, sitemap.xml, Títulos/Metas, Indexación,
     Google Search Console, Google Analytics GA4/GTM, Microsoft Clarity & Meta Pixel)

Supports 3 Site Profiles so non-commercial sites aren't penalized for commercial trackers/refunds:
  - 'commercial' : Agencia, SaaS, E-Commerce, Servicios Profesionales
  - 'portfolio'  : Portafolio Personal, CV Interactivo, Marca Personal
  - 'academic'   : Divulgación Científica, Tesis, Museo Digital, ONG / Comunidad
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.parse
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

import requests

from sentinel.core.config import settings
from sentinel.modules.auditor.dependencies import summarize_npm_audit
from sentinel.modules.auditor.secrets import scan_local_secrets, scan_compiled_bundles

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

VAGUE_CTA_TEXTS = {
    "click here",
    "click aqui",
    "clic aquí",
    "clic aqui",
    "haz clic aquí",
    "haz clic aqui",
    "aquí",
    "aqui",
    "here",
    "link",
    "enlace",
    "more",
    "más",
}

EXCESSIVE_FORM_FIELD_PATTERNS = re.compile(
    r"(?:dni|nif|nie|rut|pasaporte|passport|ssn|social.?security|fecha.?nacimiento|birth.?date|estado.?civil|religion|ingresos)",
    re.IGNORECASE,
)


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


class SentinelFourRoleHTMLParser(HTMLParser):
    """Deep stdlib HTML inspector covering CISO, DPO/Legal, UX/A11y, and Growth/SEO."""

    def __init__(self) -> None:
        super().__init__()
        self.html_lang: Optional[str] = None
        self.in_title = False
        self.title_parts: List[str] = []
        self.in_button = False
        self.current_button_has_aria = False
        self.current_button_text: List[str] = []
        self.in_a = False
        self.current_a_has_aria = False
        self.current_a_text: List[str] = []
        self.in_form = False
        self.current_form: Dict[str, Any] = {}
        self.in_style = False
        self.style_chunks: List[str] = []

        # Meta & SEO
        self.meta_description: Optional[str] = None
        self.meta_viewport: Optional[str] = None
        self.meta_robots: str = ""
        self.google_site_verification: Optional[str] = None
        self.meta_charset: bool = False
        self.og_tags: Dict[str, str] = {}
        self.has_favicon = False
        self.has_canonical = False

        # Structure & A11y
        self.h1_count = 0
        self.heading_count = 0
        self.semantic_tags: set[str] = set()
        self.img_total = 0
        self.img_missing_alt = 0
        self.empty_buttons = 0
        self.vague_ctas = 0
        self.total_buttons = 0
        self.positive_tabindex_count = 0
        self.clickable_div_without_a11y = 0
        self.has_skip_link = False

        # Security & Third-party embeds (#9)
        self.external_blank_unsafe = 0
        self.http_mixed_links: List[str] = []
        self.iframes: List[Dict[str, str]] = []
        self.external_Embed_domains: set[str] = set()
        self.script_srcs: List[str] = []

        # Forms (#6, #7 & Form Testing)
        self.forms: List[Dict[str, Any]] = []

        # Links for Legal & Business discovery (#1, #2, #3, #5, #16)
        self.links: List[Tuple[str, str]] = []
        self.has_mailto_or_tel = False
        self.has_address_tag = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        # Keyboard anti-patterns on any element
        tab_idx = attr_map.get("tabindex", "").strip()
        if tab_idx.lstrip("-").isdigit():
            if int(tab_idx) > 0:
                self.positive_tabindex_count += 1

        if t in {"div", "span"} and ("onclick" in attr_map):
            if "role" not in attr_map and "tabindex" not in attr_map:
                self.clickable_div_without_a11y += 1

        if t == "html":
            lang = attr_map.get("lang", "").strip()
            if lang:
                self.html_lang = lang

        elif t == "title":
            self.in_title = True

        elif t == "style":
            self.in_style = True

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
            elif name == "robots" and content:
                self.meta_robots = content.lower()
            elif name == "google-site-verification" and content:
                self.google_site_verification = content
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
            if href.startswith("https://fonts.googleapis.com") or href.startswith("https://use.typekit.net"):
                self.external_Embed_domains.add(urllib.parse.urlparse(href).netloc)
            if href.startswith("http://") and not href.startswith(("http://localhost", "http://127.0.0.1")):
                self.http_mixed_links.append(href)

        elif t == "h1":
            self.h1_count += 1
            self.heading_count += 1
        elif t in {"h2", "h3", "h4"}:
            self.heading_count += 1

        elif t in {"main", "nav", "header", "footer", "section", "article"}:
            self.semantic_tags.add(t)

        elif t == "address":
            self.has_address_tag = True

        elif t == "img":
            self.img_total += 1
            if "alt" not in attr_map:
                self.img_missing_alt += 1
            elif self.in_button:
                if attr_map.get("alt", "").strip():
                    self.current_button_has_aria = True
            src = attr_map.get("src", "").strip()
            if src.startswith("http://") and not src.startswith("http://localhost"):
                self.http_mixed_links.append(src)

        elif t == "iframe":
            src = attr_map.get("src", "").strip()
            sandbox = attr_map.get("sandbox", "")
            title = attr_map.get("title", "")
            domain = urllib.parse.urlparse(src).netloc if src.startswith("http") else "local-iframe"
            if domain and domain != "local-iframe":
                self.external_Embed_domains.add(domain)
            self.iframes.append({"src": src, "domain": domain, "sandbox": sandbox, "title": title})

        elif t == "a":
            href = attr_map.get("href", "").strip()
            target = attr_map.get("target", "").lower()
            rel = attr_map.get("rel", "").lower()
            if href.startswith(("mailto:", "tel:")):
                self.has_mailto_or_tel = True
            if href.startswith("#main") or href.startswith("#content") or href.startswith("#contenido"):
                self.has_skip_link = True
            if target == "_blank" and href.startswith("http"):
                if "noopener" not in rel and "noreferrer" not in rel:
                    self.external_blank_unsafe += 1
            self.in_a = True
            self.current_a_has_aria = bool(attr_map.get("aria-label", "").strip() or attr_map.get("title", "").strip())
            self.current_a_text = [href]

        elif t == "button":
            self.total_buttons += 1
            self.in_button = True
            self.current_button_has_aria = bool(
                attr_map.get("aria-label", "").strip() or attr_map.get("title", "").strip()
            )
            self.current_button_text = []

        elif t == "form":
            self.in_form = True
            self.current_form = {
                "action": attr_map.get("action", "").strip(),
                "method": attr_map.get("method", "get").lower(),
                "has_onsubmit_attr": "onsubmit" in attr_map or "data-netlify" in attr_map,
                "inputs": [],
                "has_checkbox": False,
                "excessive_fields": [],
            }

        elif t in {"input", "textarea", "select"}:
            inp_type = attr_map.get("type", "text").lower()
            inp_name = f"{attr_map.get('name', '')} {attr_map.get('id', '')} {attr_map.get('placeholder', '')}".strip()
            if inp_type == "submit" or inp_type == "button":
                self.total_buttons += 1
                if not attr_map.get("value", "").strip() and not attr_map.get("aria-label", "").strip():
                    self.empty_buttons += 1
            if self.in_form:
                self.current_form["inputs"].append({"type": inp_type, "name": inp_name})
                if inp_type == "checkbox":
                    self.current_form["has_checkbox"] = True
                if EXCESSIVE_FORM_FIELD_PATTERNS.search(inp_name):
                    self.current_form["excessive_fields"].append(inp_name[:40])

        elif t == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.script_srcs.append(src)
                if src.startswith("http://") and not src.startswith("http://localhost"):
                    self.http_mixed_links.append(src)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "style":
            self.in_style = False
        elif t == "button" and self.in_button:
            self.in_button = False
            txt = "".join(self.current_button_text).strip()
            if not txt and not self.current_button_has_aria:
                self.empty_buttons += 1
            elif txt.lower() in VAGUE_CTA_TEXTS:
                self.vague_ctas += 1
        elif t == "a" and self.in_a:
            self.in_a = False
            href = self.current_a_text[0] if self.current_a_text else ""
            txt = "".join(self.current_a_text[1:]).strip()
            self.links.append((href, txt))
            if txt.lower() in VAGUE_CTA_TEXTS and not self.current_a_has_aria:
                self.vague_ctas += 1
        elif t == "form" and self.in_form:
            self.in_form = False
            self.forms.append(self.current_form)

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self.in_style:
            self.style_chunks.append(data)
        if self.in_button:
            self.current_button_text.append(data)
        if self.in_a:
            self.current_a_text.append(data)

    @property
    def title(self) -> str:
        return "".join(self.title_parts).strip()

    @property
    def inline_css(self) -> str:
        return "\n".join(self.style_chunks)


def _normalize_repo_slug(remote_url: str, target_owner: str = "") -> Optional[str]:
    if not remote_url:
        return None
    m = re.search(r"github\.com[:/]([^/]+)/([^/.]+?)(?:\.git)?$", remote_url.strip())
    if m:
        owner, repo = m.group(1), m.group(2)
        if not target_owner or owner.lower() == target_owner.lower():
            return repo
    return None


def _detect_entry_html(project_dir: str) -> Optional[str]:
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
    """Discover all web projects across ~/Documents and optionally correlate with GitHub."""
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

    gh_repos: List[Dict[str, Any]] = []
    if include_github_api and owner:
        try:
            out = subprocess.check_output(
                ["gh", "repo", "list", owner, "--limit", "40", "--json", "name,url,homepageUrl,description"],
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

    for key, item in local_by_repo.items():
        if key not in seen_slugs:
            fleet.append(item)

    for item in standalone_local:
        if item["name"].lower() not in seen_slugs:
            fleet.append(item)
            seen_slugs.add(item["name"].lower())

    fleet.sort(key=lambda x: (not (x["has_local"] and x["has_github"]), not x["has_github"], x["name"].lower()))
    return fleet


def _find_large_assets(project_dir: str, threshold_mb: float = 2.5) -> List[Tuple[str, float]]:
    large: List[Tuple[str, float]] = []
    if not project_dir or not os.path.isdir(project_dir):
        return large
    asset_exts = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp4", ".mov", ".wav", ".mp3", ".glb", ".gltf"}
    threshold_bytes = threshold_mb * 1024 * 1024

    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in IGNORE_SCAN_DIRS and not d.startswith(".")]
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


def _scan_project_corpus(project_dir: str, raw_html: str) -> Dict[str, Any]:
    """
    Inspect local source tree (JSX/TSX/HTML/CSS/public) + HTML to detect:
      - Trackers (GA4, GTM, Clarity, Meta Pixel, Search Console)
      - Legal policies & Cookie Consent banners
      - Form handlers & consent checkboxes
      - Keyboard / Focus / Contrast CSS patterns
      - Local robots.txt & sitemap.xml files
    """
    corpus_chunks = [raw_html] if raw_html else []
    backend_chunks: List[str] = []
    css_chunks: List[str] = []
    local_files_lower: set[str] = set()
    local_rel_paths_lower: set[str] = set()
    local_robots_txt: Optional[str] = None
    local_has_sitemap = False

    if project_dir and os.path.isdir(project_dir):
        for root, dirs, files in os.walk(project_dir):
            dirs[:] = [d for d in dirs if d not in IGNORE_SCAN_DIRS and not d.startswith(".")]
            for fname in files:
                low = fname.lower()
                local_files_lower.add(low)
                full_p = os.path.join(root, fname)
                local_rel_paths_lower.add(os.path.relpath(full_p, project_dir).lower())
                if low == "robots.txt" and local_robots_txt is None:
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                            local_robots_txt = f.read()
                    except OSError:
                        pass
                elif low in {"sitemap.xml", "sitemap-index.xml", "sitemap.ts", "sitemap.js"}:
                    local_has_sitemap = True
                elif low.endswith((".tsx", ".jsx", ".ts", ".js", ".html", ".astro", ".vue", ".md")):
                    try:
                        if os.path.getsize(full_p) < 350_000:
                            with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                                corpus_chunks.append(f.read())
                    except OSError:
                        pass
                elif low.endswith((".py", ".sql", ".prisma", ".toml", ".yaml", ".yml")) or low in {
                    "package.json",
                    "requirements.txt",
                    "dockerfile",
                    ".env.example",
                }:
                    try:
                        if os.path.getsize(full_p) < 250_000:
                            with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                                backend_chunks.append(f.read())
                    except OSError:
                        pass
                elif low.endswith(".css"):
                    try:
                        if os.path.getsize(full_p) < 250_000:
                            with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                                css_chunks.append(f.read())
                    except OSError:
                        pass

    full_text = "\n".join(corpus_chunks)
    low_text = full_text.lower()
    infra_text = (low_text + "\n" + "\n".join(backend_chunks).lower())
    css_text = "\n".join(css_chunks).lower()

    # Analytics & Growth sensors (use case-sensitive IDs so Tailwind bg-transparent never false-matches G-XXXX!)
    has_ga4 = bool(
        re.search(r"\bG-[A-Z0-9]{8,12}\b", full_text)
        or "googletagmanager.com/gtag/js" in low_text
        or "gtag('config'" in low_text
        or 'gtag("config"' in low_text
    )
    has_gtm = bool(
        re.search(r"\bGTM-[A-Z0-9]{5,10}\b", full_text)
        or "googletagmanager.com/gtm.js" in low_text
    )
    has_clarity = "clarity.ms/tag" in low_text or "window.clarity" in low_text
    has_meta_pixel = "connect.facebook.net" in low_text or "fbevents.js" in low_text or "fbq('init'" in low_text or 'fbq("init"' in low_text
    has_gsc_meta = "google-site-verification" in low_text

    # Legal & Compliance signals
    has_privacy_policy = any(
        kw in low_text or any(kw in fn for fn in local_files_lower)
        for kw in ("privacy policy", "política de privacidad", "politica de privacidad", "datenschutzerklärung", "datenschutz", "/privacy", "/privacidad")
    )
    has_terms = any(
        kw in low_text or any(kw in fn for fn in local_files_lower)
        for kw in ("terms and conditions", "terms of service", "términos y condiciones", "terminos y condiciones", "condiciones de uso", "/terms", "/terminos", "agb")
    )
    has_cookie_policy = any(
        kw in low_text or any(kw in fn for fn in local_files_lower)
        for kw in ("cookie policy", "política de cookies", "politica de cookies", "uso de cookies", "/cookies")
    )
    has_cookie_consent = any(
        kw in low_text
        for kw in (
            "cookiebot",
            "onetrust",
            "klaro",
            "tarteaucitron",
            "cookie-consent",
            "cookieconsent",
            "cookie-banner",
            "aceptar cookies",
            "accept cookies",
            "configurar cookies",
        )
    )
    has_refund_policy = any(
        kw in low_text or any(kw in fn for fn in local_files_lower)
        for kw in ("refund policy", "política de reembolso", "politica de reembolso", "devoluciones", "derecho de desistimiento", "widerrufsrecht", "/refund")
    )
    has_business_details = any(
        kw in low_text
        for kw in ("impressum", "aviso legal", "razón social", "razon social", "nif", "cif", "ust-idnr", "contacto@", "mailto:", "derechos reservados", "© 202")
    )
    has_local_law_ref = any(
        kw in low_text
        for kw in ("rgpd", "gdpr", "lopdgdd", "ley 19.628", "ley 21.719", "ccpa", "ddg", "tmg", "aepd")
    )

    # Form handlers in SPA
    has_js_form_handler = any(
        kw in low_text
        for kw in ("onsubmit", "handlesubmit", "formspree.io", "web3forms", "emailjs", "fetch(", "mailto:")
    )
    has_spa_forms = "<form" in low_text

    # UX & A11y CSS signals
    removes_outline_badly = (
        ("outline: none" in css_text or "outline:none" in css_text or "outline: 0" in css_text)
        and "focus-visible" not in css_text
        and "focus:" not in low_text
    )
    has_focus_styles = "focus-visible" in css_text or "focus:ring" in low_text or "focus:border" in low_text or ":focus" in css_text
    has_semantic_jsx = any(tag in low_text for tag in ("<main", "<nav", "<header", "<footer", "<section"))

    # Hallmark Anti-Slop Signals (Floor / Reflex / Finish tells)
    transition_all_count = len(re.findall(r"transition-all|transition:\s*all\b", low_text + "\n" + css_text))
    has_purple_ai_gradient = bool(
        re.search(r"from-(?:purple|violet|fuchsia)-\d{3}.*?(?:via|to)-(?:indigo|blue|cyan)-\d{3}", low_text)
        or ("#8b5cf6" in low_text and "#3b82f6" in low_text)
    )
    uses_inter_or_roboto = bool(re.search(r"font-family:[^;]*(?:inter|roboto)|fonts\.googleapis\.com/css2\?family=(?:inter|roboto)\b", low_text + "\n" + css_text))
    has_expressive_font = bool(
        re.search(
            r"(?:space grotesk|plus jakarta|jetbrains mono|geist|syne|outfit|instrument|fraunces|playfair|ibm plex|dm sans|sora|manrope|space mono)",
            low_text + "\n" + css_text,
        )
    )
    default_inter_only = uses_inter_or_roboto and not has_expressive_font
    uppercase_eyebrow_count = len(re.findall(r"uppercase[^\"'\n]{0,40}tracking-(?:widest|wider)|tracking-(?:widest|wider)[^\"'\n]{0,40}uppercase", low_text))
    has_placeholder_slop = any(
        kw in low_text for kw in ("lorem ipsum", "dolor sit amet", "acme corp", "via.placeholder.com")
    )
    has_animations = bool(
        re.search(r"@keyframes|animate-pulse|animate-bounce|animate-spin|framer-motion|transition:", low_text + "\n" + css_text)
    )
    has_reduced_motion = "prefers-reduced-motion" in css_text or "motion-reduce:" in low_text

    # Backend, Architecture & SDLC Readiness Signals (for Infra & SRE Role)
    has_backend_files = any(p.endswith((".py", ".sql", ".prisma")) or "/api/" in p or p.startswith("api/") for p in local_rel_paths_lower)
    uses_supabase_or_sql = any(
        kw in infra_text
        for kw in ("@supabase/", "supabase_url", "create table ", "postgresql://", "postgres://", "prisma", "sqlalchemy", "drizzle-orm", "sqlite3")
    )
    has_ai_endpoints = any(
        kw in infra_text
        for kw in ("openai", "@google/genai", "google-generativeai", "@anthropic-ai/", "anthropic", "langchain", "/api/chat", "/api/generate", "generativelanguage.googleapis.com")
    )
    has_payments_or_webhooks = any(
        kw in infra_text for kw in ("stripe", "mercadopago", "lemonsqueezy", "webhook")
    )
    has_auth_provider = any(
        kw in infra_text
        for kw in (
            "@clerk/", "clerkprovider", "firebase/auth", "firebase-admin",
            "@supabase/ssr", "supabase.auth.", "next-auth", "@auth/",
            "auth0", "lucia", "kinde", "supabase/auth",
        )
    )
    has_login_surface = any(
        kw in infra_text for kw in ("/login", "/signup", "/register", "sign_in", "signin", "createuser", "password_hash")
    )
    has_rls_policies = (
        "enable row level security" in infra_text
        or "create policy " in infra_text
        or "row_level_security" in infra_text
    )
    has_rate_limit = any(
        kw in infra_text
        for kw in (
            "@upstash/ratelimit", "express-rate-limit", "slowapi", "fastapi-limiter",
            "ratelimit", "rate_limit", "ratelimiter", "bottleneck", "throttle",
        )
    )
    has_redis_cache = any(
        kw in infra_text
        for kw in ("ioredis", "@upstash/redis", "\"redis\"", "'redis'", "import redis", "from redis", "aioredis", "unstable_cache", "cache-control")
    )
    has_async_queue = any(
        kw in infra_text
        for kw in ("bullmq", "celery", "inngest", "@upstash/qstash", "dramatiq", "backgroundtasks", "cloud_tasks", "trigger.dev", "queue(")
    )
    has_input_validation = any(
        kw in infra_text
        for kw in ("\"zod\"", "'zod'", "from 'zod'", "from \"zod\"", "pydantic", "basemodel", "valibot", "class-validator", "joi")
    )
    has_webhook_verify = any(
        kw in infra_text
        for kw in ("constructevent", "svix", "verifysignature", "hmac.new", "timing_safe_equal", "timingsafeequal")
    )
    has_observability = any(
        kw in infra_text
        for kw in ("@sentry/", "sentry_sdk", "sentry.init", "opentelemetry", "pino", "winston", "structlog", "/api/health", "\"/health\"")
    )
    has_load_test_script = (
        any("k6" in p or "locust" in p or "artillery" in p for p in local_rel_paths_lower)
        or any(kw in infra_text for kw in ("from 'k6/http'", "from \"k6/http\"", "locustfile", "artillery"))
    )
    is_fullstack_or_api = bool(
        has_backend_files
        or uses_supabase_or_sql
        or has_ai_endpoints
        or has_auth_provider
        or "fastapi(" in infra_text
        or "express(" in infra_text
        or "app.post(" in infra_text
        or "router.post(" in infra_text
    )

    return {
        "has_ga4": has_ga4,
        "has_gtm": has_gtm,
        "has_clarity": has_clarity,
        "has_meta_pixel": has_meta_pixel,
        "has_gsc_meta": has_gsc_meta,
        "has_privacy_policy": has_privacy_policy,
        "has_terms": has_terms,
        "has_cookie_policy": has_cookie_policy,
        "has_cookie_consent": has_cookie_consent,
        "has_refund_policy": has_refund_policy,
        "has_business_details": has_business_details,
        "has_local_law_ref": has_local_law_ref,
        "has_js_form_handler": has_js_form_handler,
        "has_spa_forms": has_spa_forms,
        "removes_outline_badly": removes_outline_badly,
        "has_focus_styles": has_focus_styles,
        "has_semantic_jsx": has_semantic_jsx,
        "local_robots_txt": local_robots_txt,
        "local_has_sitemap": local_has_sitemap,
        "transition_all_count": transition_all_count,
        "has_purple_ai_gradient": has_purple_ai_gradient,
        "default_inter_only": default_inter_only,
        "uppercase_eyebrow_count": uppercase_eyebrow_count,
        "has_placeholder_slop": has_placeholder_slop,
        "has_animations": has_animations,
        "has_reduced_motion": has_reduced_motion,
        "is_fullstack_or_api": is_fullstack_or_api,
        "uses_supabase_or_sql": uses_supabase_or_sql,
        "has_ai_endpoints": has_ai_endpoints,
        "has_payments_or_webhooks": has_payments_or_webhooks,
        "has_auth_provider": has_auth_provider,
        "has_login_surface": has_login_surface,
        "has_rls_policies": has_rls_policies,
        "has_rate_limit": has_rate_limit,
        "has_redis_cache": has_redis_cache,
        "has_async_queue": has_async_queue,
        "has_input_validation": has_input_validation,
        "has_webhook_verify": has_webhook_verify,
        "has_observability": has_observability,
        "has_load_test_script": has_load_test_script,
    }


def _probe_robots_and_sitemap(live_url: str, local_robots: Optional[str], local_sitemap: bool) -> Dict[str, Any]:
    """Check /robots.txt and /sitemap.xml on live URL (or fall back to local files)."""
    robots_found = bool(local_robots)
    robots_blocks_all = False
    robots_mentions_sitemap = False
    sitemap_found = local_sitemap

    if local_robots:
        robots_blocks_all = _does_robots_block_root(local_robots)
        robots_mentions_sitemap = "sitemap:" in local_robots.lower()

    if live_url and live_url.startswith(("http://", "https://")):
        base = live_url.rstrip("/")
        try:
            r_rob = requests.get(f"{base}/robots.txt", timeout=3.5, headers={"User-Agent": settings.USER_AGENT})
            if r_rob.status_code == 200 and "text" in r_rob.headers.get("content-type", "").lower() and "<html" not in r_rob.text[:150].lower():
                robots_found = True
                robots_blocks_all = _does_robots_block_root(r_rob.text)
                if "sitemap:" in r_rob.text.lower():
                    robots_mentions_sitemap = True
        except requests.RequestException:
            pass

        try:
            r_sit = requests.get(f"{base}/sitemap.xml", timeout=3.5, headers={"User-Agent": settings.USER_AGENT})
            if r_sit.status_code == 200 and ("<urlset" in r_sit.text[:400].lower() or "<sitemapindex" in r_sit.text[:400].lower()):
                sitemap_found = True
        except requests.RequestException:
            pass

    return {
        "robots_found": robots_found,
        "robots_blocks_all": robots_blocks_all,
        "robots_mentions_sitemap": robots_mentions_sitemap,
        "sitemap_found": sitemap_found,
    }


def _does_robots_block_root(robots_txt: str) -> bool:
    """Return True if User-agent: * has Disallow: / (blocking search engines)."""
    current_star = False
    for raw_line in robots_txt.splitlines():
        line = raw_line.split("#")[0].strip().lower()
        if not line:
            continue
        if line.startswith("user-agent:"):
            agent = line.split(":", 1)[1].strip()
            current_star = agent in {"*", "googlebot"}
        elif current_star and line.startswith("disallow:"):
            val = line.split(":", 1)[1].strip()
            if val == "/":
                return True
    return False


def _render_live_dom_with_chrome(live_url: str, timeout_s: int = 8) -> Optional[str]:
    """
    Use local headless Google Chrome to hydrate client-side React/Vite SPAs (--dump-dom),
    inspired by Hallmark's `sloplint --render` workflow. Returns rendered HTML or None.
    """
    if not live_url or not live_url.startswith(("http://", "https://")):
        return None
    chrome_candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]
    chrome_bin = next((p for p in chrome_candidates if os.path.isfile(p)), None)
    if not chrome_bin:
        return None
    try:
        out = subprocess.check_output(
            [
                chrome_bin,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--virtual-time-budget=3000",
                "--dump-dom",
                live_url,
            ],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout_s,
        )
        if out and "<html" in out.lower():
            return out
    except Exception:
        pass
    return None


def _assign_hallmark_gate_tier(check: Dict[str, Any]) -> str:
    """
    Classify each check into Hallmark's 3 deterministic gate tiers:
      - 'floor'  : Non-negotiable baseline (Security, A11y, RGPD consent, indexing blocks, reduced motion)
      - 'reflex' : AI-slop / default model tells (transition-all, Inter-only, purple gradients, placeholders, sitemap/OG)
      - 'finish' : Craft & polish (canonical, HSTS bonus, README, favicon, minor copy polish)
    """
    title_low = check.get("title", "").lower()
    status = check.get("status", "pass")

    # Explicit Floor blockers
    if status == "fail" or any(
        kw in title_low
        for kw in (
            "https",
            "credencial",
            ".env",
            "contenido mixto",
            "bloqueado",
            "robots.txt",
            "noindex",
            "viewport",
            "<html lang",
            "prefers-reduced-motion",
            "alt-text",
            "alt en",
            "riesgo rgpd",
            "política de privacidad",
            "términos y condiciones",
            "minimización",
            "exceso de datos",
            "formulario roto",
            "teclado",
            "row level security",
            "rls",
            "rate limit",
            "bundle público",
            "vulnerabilidad crítica",
            "auth casera",
        )
    ):
        return "floor"

    # Explicit Reflex / Anti-Slop tells
    if any(
        kw in title_low
        for kw in (
            "anti-slop",
            "hallmark",
            "transition-all",
            "gradiente",
            "tipografía",
            "placeholder",
            "lorem",
            "eyebrow",
            "plantilla",
            "metadescripción",
            "título",
            "opengraph",
            "sitemap",
            "botones",
            "ctas",
            "analytics",
            "clarity",
            "pixel",
            "third-party embeds",
            "target=\"_blank\"",
            "impressum",
            "consentimiento en formulario",
            "redis",
            "colas asíncronas",
            "validación",
            "webhook",
            "observabilidad",
            "load test",
            "npm audit",
        )
    ):
        return "reflex"

    return "finish"


def audit_web_project(
    local_path: str = "",
    live_url: str = "",
    project_name: str = "",
    site_profile: str = "portfolio",
    render_dom: bool = False,
) -> Dict[str, Any]:
    """
    Full 4-Role Sentinel Audit:
      1. CISO (Cybersecurity, Headers, Secrets, Third-Party Embeds #9)
      2. DPO & LEGAL (18-Point Compliance: Policies #1-#3/#5, Cookie & Form Consent #4/#6,
         Data Minimization #7, Analytics Disclosure #8, Business Details #16, Local Law #18)
      3. UX & A11Y (Alt-Text #10, Contrast #11, Keyboard #12, Clear Buttons #13, Form Health)
      4. GROWTH & SEO (robots.txt, sitemap.xml, Titles/Metas, Search Console, GA4, Clarity, Meta Pixel)
    """
    profile = site_profile if site_profile in {"commercial", "portfolio", "academic"} else "portfolio"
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
    rendered_dom_used = False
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
                if render_dom:
                    hydrated = _render_live_dom_with_chrome(live_url)
                    if hydrated:
                        html_content = hydrated
                        html_source_label = f"{live_url} (DOM Renderizado Chrome)"
                        rendered_dom_used = True
                if not html_content:
                    html_content = resp.text
                    html_source_label = live_url
        except requests.RequestException:
            live_status_code = 0

    parser = SentinelFourRoleHTMLParser()
    if html_content:
        try:
            parser.feed(html_content)
        except Exception:
            pass

    signals = _scan_project_corpus(local_path, html_content)
    crawl_info = _probe_robots_and_sitemap(
        live_url if is_live_online else "",
        signals["local_robots_txt"],
        signals["local_has_sitemap"],
    )

    site_label = project_name or os.path.basename(local_path) or live_url or "Sitio Web"

    # =========================================================================
    # TÍTULO 1: SENTINEL // CISO (Ciberseguridad, Secretos & Embeds #9)
    # =========================================================================
    ciso_score = 100
    secret_findings = []

    if local_path and os.path.isdir(local_path):
        raw_secrets = scan_local_secrets(local_path)
        secret_findings = [s for s in raw_secrets if s.id != "PATH_NOT_FOUND"]
        if secret_findings:
            ciso_score -= min(50, len(secret_findings) * 25)
            checks.append({
                "pillar": "ciso",
                "status": "fail",
                "title": f"{len(secret_findings)} posible(s) credencial(es) o .env sin ignorar en código",
                "detail": f"Ejemplo: {secret_findings[0].name} en {secret_findings[0].target}",
            })
            recommendations.append({
                "pillar": "CISO // Secretos",
                "title": "Blindar variables de entorno en .gitignore",
                "snippet": ".env\n.env.local\n.env.*.local\ncredentials.json\n*.pem",
            })
        else:
            checks.append({
                "pillar": "ciso",
                "status": "pass",
                "title": "Repositorio libre de API Keys expuestas y archivos .env filtrados",
                "detail": "Escaneo estático de claves AWS, GitHub PAT, Stripe, Google Cloud y privadas superado.",
            })

    if is_live_online:
        if live_url.startswith("https://"):
            checks.append({
                "pillar": "ciso",
                "status": "pass",
                "title": "Cifrado HTTPS / TLS activo en producción",
                "detail": f"Respuesta segura HTTP 200 en {response_ms} ms.",
            })
        else:
            ciso_score -= 30
            checks.append({
                "pillar": "ciso",
                "status": "fail",
                "title": "Tráfico HTTP sin cifrado TLS",
                "detail": "Fuerza HTTPS en tu proveedor de hosting o GitHub Pages.",
            })

        has_hsts = "strict-transport-security" in live_headers
        has_csp = "content-security-policy" in live_headers or 'http-equiv="content-security-policy"' in html_content.lower()
        if not has_hsts:
            ciso_score -= 8
            checks.append({
                "pillar": "ciso",
                "status": "warn",
                "title": "Sin cabecera Strict-Transport-Security (HSTS)",
                "detail": "Añade HSTS en Cloudflare/Nginx para bloquear ataques SSL-Stripping.",
            })
        if not has_csp:
            ciso_score -= 12
            checks.append({
                "pillar": "ciso",
                "status": "warn",
                "title": "Falta Content-Security-Policy (CSP)",
                "detail": "Inyecta CSP en cabeceras o <meta http-equiv=\"Content-Security-Policy\"> contra XSS.",
            })
            recommendations.append({
                "pillar": "CISO // Cabeceras",
                "title": "Política CSP lista para sitios estáticos / GitHub Pages",
                "snippet": '<meta http-equiv="Content-Security-Policy" content="default-src \'self\' https: data: blob: \'unsafe-inline\'; object-src \'none\'; base-uri \'self\';">',
            })
        else:
            checks.append({
                "pillar": "ciso",
                "status": "pass",
                "title": "Content-Security-Policy (CSP) activa",
                "detail": "Orígenes de scripts y objetos restringidos.",
            })

    # #9 Third-party embeds check
    if parser.iframes or parser.external_Embed_domains:
        domains_str = ", ".join(sorted(parser.external_Embed_domains)[:4]) or "iframes externos"
        unsandboxed = [f for f in parser.iframes if not f.get("sandbox") and "youtube.com" in f.get("src", "")]
        if unsandboxed:
            ciso_score -= 8
            checks.append({
                "pillar": "ciso",
                "status": "warn",
                "title": f"#9 Third-Party Embeds sin modo privacidad ({domains_str})",
                "detail": "Usa youtube-nocookie.com, carga diferida (facade) y atributo sandbox en iframes externos.",
            })
        else:
            checks.append({
                "pillar": "ciso",
                "status": "pass",
                "title": f"#9 Recursos de terceros inventariados ({domains_str})",
                "detail": "Verifica que estén declarados en tu Política de Privacidad.",
            })
    else:
        checks.append({
            "pillar": "ciso",
            "status": "pass",
            "title": "#9 Sin iframes ni widgets invasivos de terceros",
            "detail": "Cero fuga automática de IP hacia embeds externos.",
        })

    if parser.http_mixed_links:
        ciso_score -= 15
        checks.append({
            "pillar": "ciso",
            "status": "fail",
            "title": f"Contenido mixto HTTP detectado ({len(parser.http_mixed_links)} recurso/s)",
            "detail": parser.http_mixed_links[0][:80],
        })

    if parser.external_blank_unsafe > 0:
        ciso_score -= 6
        checks.append({
            "pillar": "ciso",
            "status": "warn",
            "title": f"{parser.external_blank_unsafe} enlace(s) target=\"_blank\" sin rel=\"noopener\"",
            "detail": "Añade rel=\"noopener noreferrer\" para prevenir reverse tabnabbing.",
        })

    ciso_score = max(0, min(100, ciso_score))

    # =========================================================================
    # TÍTULO 2: SENTINEL // DPO & LEGAL (Imagen #1–#8 y #14–#18)
    # =========================================================================
    dpo_score = 100
    any_tracker_installed = (
        signals["has_ga4"] or signals["has_gtm"] or signals["has_clarity"] or signals["has_meta_pixel"]
    )

    # #1 Privacy Policy
    if signals["has_privacy_policy"]:
        checks.append({
            "pillar": "dpo_legal",
            "status": "pass",
            "title": "#1 Política de Privacidad detectada",
            "detail": "Enlace o sección de privacidad localizada en el proyecto.",
        })
    else:
        penalty = 22 if (profile == "commercial" or any_tracker_installed or parser.forms) else 12
        dpo_score -= penalty
        checks.append({
            "pillar": "dpo_legal",
            "status": "fail" if penalty >= 20 else "warn",
            "title": "#1 Falta Política de Privacidad visible",
            "detail": "Obligatoria bajo RGPD/LOPDGDD/Ley 19.628 especialmente si usas analítica o formularios.",
        })

    # #2 Terms & Conditions
    if signals["has_terms"]:
        checks.append({
            "pillar": "dpo_legal",
            "status": "pass",
            "title": "#2 Términos y Condiciones presentes",
            "detail": "Reglas de uso y limitación de responsabilidad declaradas.",
        })
    elif profile == "commercial":
        dpo_score -= 15
        checks.append({
            "pillar": "dpo_legal",
            "status": "fail",
            "title": "#2 Faltan Términos y Condiciones del servicio",
            "detail": "Indispensable en webs comerciales/agencias para delimitar alcance y propiedad intelectual.",
        })
    else:
        dpo_score -= 5
        checks.append({
            "pillar": "dpo_legal",
            "status": "warn",
            "title": "#2 Sin enlace explícito a Términos de Uso / Licencia",
            "detail": "Recomendado indicar licencia de contenidos o aviso legal en el pie de página.",
        })

    # #3 Cookie Policy & #4 Cookie Consent & #8 Analytics Disclosure (Cross-Role Intelligence!)
    if any_tracker_installed:
        active_names = [
            name for flag, name in [
                (signals["has_ga4"], "GA4"),
                (signals["has_gtm"], "GTM"),
                (signals["has_clarity"], "Microsoft Clarity"),
                (signals["has_meta_pixel"], "Meta Pixel"),
            ] if flag
        ]
        if signals["has_cookie_consent"] and signals["has_cookie_policy"]:
            checks.append({
                "pillar": "dpo_legal",
                "status": "pass",
                "title": f"#3/#4/#8 Trackers ({', '.join(active_names)}) respaldados con Consentimiento y Política de Cookies",
                "detail": "Cumplimiento alineado entre analítica activa y banner RGPD.",
            })
        else:
            dpo_score -= 28
            checks.append({
                "pillar": "dpo_legal",
                "status": "fail",
                "title": f"#3/#4/#8 Riesgo RGPD: {', '.join(active_names)} activo(s) SIN Banner de Consentimiento ni Política de Cookies",
                "detail": "Clarity, GA4 y Meta Pixel no pueden ejecutarse en UE sin consentimiento previo (opt-in).",
            })
            recommendations.append({
                "pillar": "DPO & Legal // Cookies",
                "title": "Bloquear ejecución de GA4 / Clarity / Pixel hasta aceptar el Banner de Cookies",
                "snippet": "<!-- Carga condicional tras opt-in del usuario -->\n<footer class=\"legal-links\">\n  <a href=\"/privacidad\">Política de Privacidad</a> · <a href=\"/cookies\">Política de Cookies</a> · <a href=\"/terminos\">Términos</a>\n</footer>",
            })
    else:
        checks.append({
            "pillar": "dpo_legal",
            "status": "pass",
            "title": "#3/#4/#8 Arquitectura Zero-Tracker (Sin cookies de rastreo invasivas)",
            "detail": "Al no inyectar Clarity/Pixel/GA4 de terceros, no requieres banner molesto de cookies publicitarias.",
        })

    # #5 Refund Policy
    if profile == "commercial":
        if signals["has_refund_policy"]:
            checks.append({
                "pillar": "dpo_legal",
                "status": "pass",
                "title": "#5 Política de Reembolsos / Desistimiento declarada",
                "detail": "Cubre derecho de desistimiento de 14 días (UE) / garantías comerciales.",
            })
        else:
            dpo_score -= 12
            checks.append({
                "pillar": "dpo_legal",
                "status": "warn",
                "title": "#5 Sin Política de Reembolsos / Cancelación visible",
                "detail": "Si vendes servicios, cursos o productos, especifica condiciones de devolución/cancelación.",
            })
    else:
        checks.append({
            "pillar": "dpo_legal",
            "status": "pass",
            "title": f"#5 Política de Reembolsos (Exenta para perfil {profile})",
            "detail": "No aplica cobro directo en este tipo de sitio.",
        })

    # #6 Form Consent & #7 Only Necessary Data (Data Minimization)
    all_excessive = [f for form in parser.forms for f in form.get("excessive_fields", [])]
    if parser.forms or signals["has_spa_forms"]:
        has_consent_chk = any(form.get("has_checkbox") for form in parser.forms) or ("checkbox" in html_content.lower() and signals["has_privacy_policy"])
        if has_consent_chk:
            checks.append({
                "pillar": "dpo_legal",
                "status": "pass",
                "title": "#6 Consentimiento explícito en formulario verificado",
                "detail": "Casilla de aceptación / aviso de tratamiento detectado.",
            })
        else:
            dpo_score -= 10
            checks.append({
                "pillar": "dpo_legal",
                "status": "warn",
                "title": "#6 Formulario sin casilla explícita de consentimiento de privacidad",
                "detail": "Añade un checkbox desmarcado por defecto: «He leído y acepto la Política de Privacidad».",
            })

        if all_excessive:
            dpo_score -= 15
            checks.append({
                "pillar": "dpo_legal",
                "status": "fail",
                "title": f"#7 Exceso de datos personales solicitados ({', '.join(all_excessive[:2])})",
                "detail": "Principio de minimización RGPD Art. 5.1.c: pide solo los campos estrictamente necesarios.",
            })
        else:
            checks.append({
                "pillar": "dpo_legal",
                "status": "pass",
                "title": "#7 Minimización de datos cumplida (Solo datos necesarios)",
                "detail": "No se detectan campos intrusivos (DNI/RUT/Pasaporte/Fecha nacimiento) en formularios.",
            })

    # #16 Business Details / Impressum & #18 Applicable Local Laws
    if signals["has_business_details"] or parser.has_mailto_or_tel or parser.has_address_tag:
        checks.append({
            "pillar": "dpo_legal",
            "status": "pass",
            "title": "#16 Datos de identidad / contacto del responsable presentes",
            "detail": "Identificación o vía de contacto directo localizada.",
        })
    else:
        dpo_score -= 12
        checks.append({
            "pillar": "dpo_legal",
            "status": "warn",
            "title": "#16 Faltan datos claros del titular / negocio (Impressum / Contacto)",
            "detail": "En Alemania (§ 5 DDG Impressum) y España (LSSI) es obligatorio identificar al responsable y email.",
        })

    if signals["has_local_law_ref"]:
        checks.append({
            "pillar": "dpo_legal",
            "status": "pass",
            "title": "#18 Marco legal local referenciado (RGPD / LOPDGDD / DDG / Ley local)",
            "detail": "Normativa aplicable mencionada en textos legales.",
        })
    else:
        dpo_score -= 6
        checks.append({
            "pillar": "dpo_legal",
            "status": "warn",
            "title": "#18 Especificar jurisdicción y ley local aplicable (+ #14/#15/#17 revisión humana)",
            "detail": "Indica ley aplicable (ej. RGPD UE / Alemania Impressum / Chile Ley 21.719) y verifica copyright de imágenes.",
        })

    dpo_score = max(0, min(100, dpo_score))

    # =========================================================================
    # TÍTULO 3: SENTINEL // UX & A11Y (Imagen #10–#13 + Testeo de Formulario)
    # =========================================================================
    ux_score = 100

    # #10 Alt-text + lang + viewport
    if parser.img_missing_alt > 0:
        ux_score -= min(22, parser.img_missing_alt * 6)
        checks.append({
            "pillar": "ux_a11y",
            "status": "fail" if parser.img_missing_alt >= 3 else "warn",
            "title": f"#10 Alt-text ausente en {parser.img_missing_alt} de {parser.img_total} imagen(es)",
            "detail": "Añade descripciones alt para lectores de pantalla y posicionamiento en Google Imágenes.",
        })
    else:
        checks.append({
            "pillar": "ux_a11y",
            "status": "pass",
            "title": f"#10 Alt-text correcto en imágenes ({parser.img_total} analizadas)",
            "detail": "Todas las etiquetas <img> incluyen atributo alt.",
        })

    if not parser.html_lang:
        ux_score -= 15
        checks.append({
            "pillar": "ux_a11y",
            "status": "fail",
            "title": "Falta idioma en <html lang=\"es\">",
            "detail": "Afecta lectores de pantalla WCAG 3.1.1 y pronunciación.",
        })

    if not (parser.meta_viewport and "width=device-width" in parser.meta_viewport.replace(" ", "").lower()):
        ux_score -= 25
        checks.append({
            "pillar": "ux_a11y",
            "status": "fail",
            "title": "Falta <meta name=\"viewport\"> adaptable a móviles",
            "detail": "Diseño roto o ilegible en smartphones.",
        })

    # #11 Color contrast
    low_contrast_inline = bool(re.search(r"color:\s*#(?:ccc|ddd|eee|999)\b", parser.inline_css.lower()))
    if low_contrast_inline:
        ux_score -= 12
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": "#11 Posible bajo contraste tipográfico detectado en estilos",
            "detail": "Asegura ratio mínimo WCAG AA 4.5:1 en texto normal y 3:1 en titulares.",
        })
    else:
        checks.append({
            "pillar": "ux_a11y",
            "status": "pass",
            "title": "#11 Sin antipatrones severos de contraste en hojas de estilo",
            "detail": "Verifica siempre botones principales con ratio ≥ 4.5:1.",
        })

    # #12 Keyboard friendly
    has_landmarks = bool(parser.semantic_tags) or signals["has_semantic_jsx"]
    if signals["removes_outline_badly"] or parser.positive_tabindex_count > 0 or parser.clickable_div_without_a11y > 0:
        ux_score -= 15
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": "#12 Fricción en navegación por teclado (Tab / Focus)",
            "detail": "Evita outline:none sin :focus-visible, tabindex > 0 o <div onClick> sin role=\"button\".",
        })
    elif has_landmarks:
        checks.append({
            "pillar": "ux_a11y",
            "status": "pass",
            "title": "#12 Estructura amigable para teclado y regiones semánticas",
            "detail": "Regiones HTML5 (<header>, <main>, <nav>) activas y foco preservado.",
        })
    else:
        ux_score -= 10
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": "#12 Añadir etiquetas semánticas (<main>, <nav>) y estilos :focus-visible",
            "detail": "Facilita recorrer toda la web usando solo la tecla Tab.",
        })

    # #13 Clear buttons
    if parser.empty_buttons > 0 or parser.vague_ctas > 0:
        ux_score -= min(18, (parser.empty_buttons + parser.vague_ctas) * 6)
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": f"#13 Botones/CTAs ambiguos o sin etiqueta ({parser.empty_buttons} mudos, {parser.vague_ctas} vagos)",
            "detail": "Sustituye «Click aquí» por verbos claros («Descargar Dossier») y pon aria-label en botones con icono.",
        })
    else:
        checks.append({
            "pillar": "ux_a11y",
            "status": "pass",
            "title": "#13 Botones y llamadas a la acción (CTAs) claros y accesibles",
            "detail": "Sin botones mudos ni enlaces genéricos ambiguos.",
        })

    # Form functional health ("Testear el formulario")
    if parser.forms:
        dead_forms = [
            f for f in parser.forms
            if (f["action"] in {"", "#"} and not f["has_onsubmit_attr"] and not signals["has_js_form_handler"])
        ]
        if dead_forms:
            ux_score -= 20
            checks.append({
                "pillar": "ux_a11y",
                "status": "fail",
                "title": f"Formulario roto o sin destino detectado ({len(dead_forms)} de {len(parser.forms)})",
                "detail": "El <form> tiene action vacío/'#' y no muestra handler JS ni integración (Formspree/Web3Forms/API).",
            })
        else:
            checks.append({
                "pillar": "ux_a11y",
                "status": "pass",
                "title": f"Formulario(s) conectado(s) a acción/handler ({len(parser.forms)} detectado/s)",
                "detail": "Recuerda realizar un envío de prueba real en el Checklist de Lanzamiento.",
            })
    elif signals["has_spa_forms"]:
        checks.append({
            "pillar": "ux_a11y",
            "status": "pass",
            "title": "Formulario interactivo SPA detectado en componentes",
            "detail": "Handler de envío localizado en código fuente; haz 1 envío real de prueba post-deploy.",
        })

    # Hallmark Anti-Slop Checks (Integrated from nutlope/hallmark skills)
    anti_slop_score = 100
    if signals["has_placeholder_slop"]:
        anti_slop_score -= 30
        ux_score -= 10
        checks.append({
            "pillar": "ux_a11y",
            "status": "fail",
            "title": "Hallmark Anti-Slop: Texto placeholder o de plantilla detectado (Lorem Ipsum / Acme)",
            "detail": "Elimina textos de relleno antes de publicar; da aspecto de borrador sin terminar.",
        })

    if signals["has_animations"] and not signals["has_reduced_motion"]:
        anti_slop_score -= 15
        ux_score -= 6
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": "Hallmark Floor: Animaciones sin soporte prefers-reduced-motion",
            "detail": "Añade @media (prefers-reduced-motion: reduce) o clases motion-reduce: para accesibilidad vestibular.",
        })
        recommendations.append({
            "pillar": "UX & A11y // Hallmark Floor",
            "title": "Soporte obligatorio prefers-reduced-motion en CSS",
            "snippet": "@media (prefers-reduced-motion: reduce) {\n  *, *::before, *::after {\n    animation-duration: 0.01ms !important;\n    transition-duration: 0.01ms !important;\n  }\n}",
        })

    if signals["transition_all_count"] >= 3:
        anti_slop_score -= 15
        ux_score -= 5
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": f"Hallmark Reflex: Abuso de transition-all ({signals['transition_all_count']} ocurrencias)",
            "detail": "Reemplaza transition-all por transition-colors o transition-transform para evitar repintados costosos.",
        })

    if signals["has_purple_ai_gradient"]:
        anti_slop_score -= 15
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": "Hallmark Reflex: Gradiente cliché IA (púrpura → azul/índigo)",
            "detail": "Considera una paleta de marca propia con contraste definido para diferenciar tu diseño.",
        })

    if signals["default_inter_only"]:
        anti_slop_score -= 10
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": "Hallmark Reflex: Tipografía por defecto Inter/Roboto sin pairing distintivo",
            "detail": "Combina una fuente Display o Monospace con carácter (ej. Space Grotesk, Geist, Instrument Serif) para personalidad propia.",
        })

    if signals["uppercase_eyebrow_count"] >= 4:
        anti_slop_score -= 10
        checks.append({
            "pillar": "ux_a11y",
            "status": "warn",
            "title": f"Hallmark Reflex: Exceso de etiquetas uppercase + tracking ({signals['uppercase_eyebrow_count']} bloques)",
            "detail": "Evita repetir micro-eyebrows en mayúsculas sobre cada sección; varía la jerarquía tipográfica.",
        })

    if anti_slop_score >= 85:
        checks.append({
            "pillar": "ux_a11y",
            "status": "pass",
            "title": "Hallmark Anti-Slop: Diseño limpio sin tics genéricos de plantilla IA",
            "detail": "Sin texto de relleno ni abusos típicos de scaffolding automático.",
        })

    anti_slop_score = max(0, min(100, anti_slop_score))
    ux_score = max(0, min(100, ux_score))

    # =========================================================================
    # TÍTULO 4: SENTINEL // GROWTH & SEO (Search Console, GA4, Clarity, Pixel, Robots, Sitemap)
    # =========================================================================
    growth_score = 100
    title_text = parser.title

    # 1. robots.txt & meta noindex
    if "noindex" in parser.meta_robots or crawl_info["robots_blocks_all"]:
        growth_score -= 40
        checks.append({
            "pillar": "growth_seo",
            "status": "fail",
            "title": "¡ALERTA CRÍTICA! Sitio bloqueado para Google (robots.txt Disallow: / o meta noindex)",
            "detail": "Google jamás indexará tu web mientras exista este bloqueo.",
        })
        recommendations.append({
            "pillar": "Growth & SEO // Robots",
            "title": "Archivo public/robots.txt limpio que permite indexación completa",
            "snippet": f"User-agent: *\nAllow: /\n\nSitemap: {(live_url.rstrip('/') if live_url else 'https://tudominio.dev')}/sitemap.xml",
        })
    elif crawl_info["robots_found"]:
        checks.append({
            "pillar": "growth_seo",
            "status": "pass",
            "title": "Archivo robots.txt presente y abierto a Googlebot",
            "detail": "Sin directivas Disallow: / que bloqueen el rastreo.",
        })
    else:
        growth_score -= 8
        checks.append({
            "pillar": "growth_seo",
            "status": "warn",
            "title": "No se encontró /robots.txt explícito",
            "detail": "Google puede rastrearla igual, pero conviene añadir public/robots.txt apuntando a tu sitemap.xml.",
        })

    # 2. sitemap.xml
    if crawl_info["sitemap_found"]:
        checks.append({
            "pillar": "growth_seo",
            "status": "pass",
            "title": "Mapa del sitio /sitemap.xml activo",
            "detail": "Listo para enviar en Google Search Console.",
        })
    else:
        growth_score -= 14
        checks.append({
            "pillar": "growth_seo",
            "status": "warn",
            "title": "Falta /sitemap.xml para indexar las páginas importantes",
            "detail": "Crea public/sitemap.xml y súbelo en Google Search Console → Sitemaps.",
        })
        base_u = (live_url or "https://tudominio.dev").rstrip("/")
        recommendations.append({
            "pillar": "Growth & SEO // Sitemap",
            "title": "Plantilla public/sitemap.xml lista para Search Console",
            "snippet": f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url>\n    <loc>{base_u}/</loc>\n    <priority>1.0</priority>\n  </url>\n</urlset>',
        })

    # 3. Title & Meta Description & OpenGraph
    if title_text and len(title_text) >= 8 and title_text.lower() not in {"vite + react", "vite + react + ts", "react app", "document"}:
        checks.append({
            "pillar": "growth_seo",
            "status": "pass",
            "title": f"Título SEO optimizado ({len(title_text)} caracteres)",
            "detail": f"«{title_text[:85]}»",
        })
    else:
        growth_score -= 20
        checks.append({
            "pillar": "growth_seo",
            "status": "fail",
            "title": "Falta <title> único o conserva el texto de plantilla Vite/React",
            "detail": f"Actual: «{title_text or 'vacío'}».",
        })

    if parser.meta_description and len(parser.meta_description) >= 30:
        checks.append({
            "pillar": "growth_seo",
            "status": "pass",
            "title": f"Metadescripción configurada ({len(parser.meta_description)} caracteres)",
            "detail": f"«{parser.meta_description[:95]}»",
        })
    else:
        growth_score -= 18
        checks.append({
            "pillar": "growth_seo",
            "status": "fail",
            "title": "Falta <meta name=\"description\"> persuasiva",
            "detail": "Imprescindible para mejorar el CTR en resultados de Google.",
        })

    has_og = "og:title" in parser.og_tags and ("og:description" in parser.og_tags or "og:image" in parser.og_tags)
    if not has_og:
        growth_score -= 10
        checks.append({
            "pillar": "growth_seo",
            "status": "warn",
            "title": "Sin tarjetas OpenGraph completas (og:title, og:description, og:image)",
            "detail": "Mejora cómo luce el enlace al compartirlo en WhatsApp, LinkedIn y X.",
        })

    # 4. Google Search Console, GA4, Microsoft Clarity & Meta Pixel
    gsc_ok = bool(parser.google_site_verification or signals["has_gsc_meta"])
    if gsc_ok:
        checks.append({
            "pillar": "growth_seo",
            "status": "pass",
            "title": "Etiqueta de verificación de Google Search Console detectada",
            "detail": "Propiedad vinculada en código HTML.",
        })
    else:
        growth_score -= 6
        checks.append({
            "pillar": "growth_seo",
            "status": "warn",
            "title": "Sin meta google-site-verification (verifica si la validaste por DNS)",
            "detail": "Conecta el sitio en Search Console, envía el sitemap y pide indexación de tus páginas clave.",
        })

    # Analytics (GA4 / GTM) & Clarity & Meta Pixel scored contextually by profile
    if signals["has_ga4"] or signals["has_gtm"]:
        checks.append({
            "pillar": "growth_seo",
            "status": "pass",
            "title": "Google Analytics (GA4 / GTM) conectado",
            "detail": "Medición de tráfico y eventos activa.",
        })
    elif profile in {"commercial", "portfolio"}:
        growth_score -= 8
        checks.append({
            "pillar": "growth_seo",
            "status": "warn",
            "title": "Google Analytics 4 no detectado en código",
            "detail": "Conecta GA4 (G-XXXXXXXX) si deseas medir visitas, embudos y conversiones.",
        })

    if signals["has_clarity"]:
        checks.append({
            "pillar": "growth_seo",
            "status": "pass",
            "title": "Microsoft Clarity activo (Mapas de calor y grabaciones de sesión)",
            "detail": "Telemetría visual UX conectada.",
        })
    elif profile in {"commercial", "portfolio"}:
        growth_score -= 6
        checks.append({
            "pillar": "growth_seo",
            "status": "warn",
            "title": "Microsoft Clarity no conectado",
            "detail": "Ideal para ver mapas de calor de clics, scroll y grabaciones reales de usuarios gratis.",
        })

    if profile == "commercial":
        if signals["has_meta_pixel"]:
            checks.append({
                "pillar": "growth_seo",
                "status": "pass",
                "title": "Meta Pixel detectado para campañas y retargeting",
                "detail": "Asegúrate de dispararlo únicamente tras aceptar cookies.",
            })
        else:
            growth_score -= 6
            checks.append({
                "pillar": "growth_seo",
                "status": "warn",
                "title": "Meta Pixel no instalado (Opcional salvo campañas de Ads)",
                "detail": "Instálalo si vas a correr anuncios de conversión en Instagram / Facebook.",
            })
    elif signals["has_meta_pixel"]:
        checks.append({
            "pillar": "growth_seo",
            "status": "warn",
            "title": "Meta Pixel activo en web no comercial",
            "detail": "Evalúa si realmente necesitas enviar telemetría a Meta en este proyecto.",
        })

    # Heavy local assets & live deploy status
    large_assets = _find_large_assets(local_path) if local_path else []
    perf_score = 100
    if large_assets:
        perf_score -= min(30, len(large_assets) * 10)
        growth_score -= 6
        top_ex = ", ".join(f"{n} ({m} MB)" for n, m in large_assets[:2])
        checks.append({
            "pillar": "growth_seo",
            "status": "warn",
            "title": f"{len(large_assets)} archivo(s) pesado(s) (>2.5 MB) penalizan Core Web Vitals",
            "detail": f"Comprime a WebP: {top_ex}.",
        })

    dep_score = 100
    if live_url:
        if not is_live_online:
            dep_score = 45
            growth_score -= 15
            checks.append({
                "pillar": "growth_seo",
                "status": "fail",
                "title": f"URL pública sin respuesta HTTP 200 ({live_status_code or 'Offline / 404'})",
                "detail": f"Revisa el despliegue de GitHub Pages en {live_url}.",
            })
    else:
        dep_score = 60

    growth_score = max(0, min(100, growth_score))

    # =========================================================================
    # TÍTULO 5 (Web) / ROL 06 (Global): SENTINEL // INFRA & SRE (SDLC Backend Readiness)
    # =========================================================================
    infra_score = 100
    is_fullstack = signals["is_fullstack_or_api"]

    # 5.1 Compiled frontend bundle leak scan (dist/, build/, .next/)
    bundle_leaks = scan_compiled_bundles(local_path) if local_path and os.path.isdir(local_path) else []
    if bundle_leaks:
        infra_score -= min(45, len(bundle_leaks) * 25)
        checks.append({
            "pillar": "infra_sre",
            "status": "fail",
            "title": f"{len(bundle_leaks)} secreto(s) de servidor filtrado(s) en bundle público (dist/.next)",
            "detail": f"Crítico: {bundle_leaks[0].name} en {bundle_leaks[0].target}.",
        })
    elif local_path and os.path.isdir(local_path):
        checks.append({
            "pillar": "infra_sre",
            "status": "pass",
            "title": "Sin secretos de servidor en bundles compilados (dist / .next)",
            "detail": "Verificado que no se empaquetaron claves privadas, Stripe live, OpenAI o service_role en JS cliente.",
        })

    # 5.2 Node npm audit summary when package.json exists
    npm_info = summarize_npm_audit(local_path) if local_path and os.path.isdir(local_path) else {"has_package_json": False, "ran": False}
    if npm_info.get("has_package_json"):
        if npm_info.get("ran"):
            crit_hi = npm_info.get("critical", 0) + npm_info.get("high", 0)
            if crit_hi > 0:
                infra_score -= min(22, npm_info.get("critical", 0) * 12 + npm_info.get("high", 0) * 6)
                checks.append({
                    "pillar": "infra_sre",
                    "status": "fail" if npm_info.get("critical", 0) > 0 else "warn",
                    "title": f"npm audit: {npm_info.get('critical', 0)} crítica(s) y {npm_info.get('high', 0)} alta(s) en dependencias JS",
                    "detail": "Ejecuta 'npm audit fix' antes de desplegar a producción.",
                })
            else:
                checks.append({
                    "pillar": "infra_sre",
                    "status": "pass",
                    "title": "Dependencias Node/npm auditadas sin CVEs altos ni críticos",
                    "detail": "npm audit --json limpio en severidades high/critical.",
                })
        elif not npm_info.get("has_lockfile"):
            infra_score -= 4
            checks.append({
                "pillar": "infra_sre",
                "status": "warn",
                "title": "Falta package-lock.json para auditar y congelar versiones (npm audit)",
                "detail": "Genera un lockfile reproducible antes de producción.",
            })

    # 5.3 Live HTTP Cache-Control & Rate-Limit header telemetry
    has_live_cache_hdr = bool(live_headers.get("cache-control") or live_headers.get("cf-cache-status") or live_headers.get("x-vercel-cache") or live_headers.get("etag"))
    has_live_rl_hdr = any(k.startswith(("x-ratelimit", "ratelimit")) or k == "retry-after" for k in live_headers)
    if is_live_online:
        if has_live_cache_hdr:
            checks.append({
                "pillar": "infra_sre",
                "status": "pass",
                "title": "Cabeceras HTTP de Caché / CDN detectadas en vivo",
                "detail": f"Cache-Control: {live_headers.get('cache-control') or live_headers.get('cf-cache-status') or 'ETag activo'}.",
            })
        else:
            infra_score -= 5
            checks.append({
                "pillar": "infra_sre",
                "status": "warn",
                "title": "Respuesta en vivo sin Cache-Control / ETag explícito",
                "detail": "Configura caché HTTP/CDN para aliviar peticiones repetidas.",
            })
        if has_live_rl_hdr:
            checks.append({
                "pillar": "infra_sre",
                "status": "pass",
                "title": "Cabeceras RateLimit activas en respuestas del servidor/edge",
                "detail": "Protección anti-abuso visible en borde HTTP.",
            })

    # 5.4 Full-Stack / AI / DB Architecture SDLC Checks
    if is_fullstack:
        # Auth Provider
        if signals["has_auth_provider"]:
            checks.append({
                "pillar": "infra_sre",
                "status": "pass",
                "title": "Proveedor de Autenticación real detectado (Clerk / Firebase / Supabase / Auth.js)",
                "detail": "Gestión de sesiones y credenciales delegada a proveedor auditado.",
            })
        elif signals["has_login_surface"]:
            infra_score -= 18
            checks.append({
                "pillar": "infra_sre",
                "status": "fail",
                "title": "Rutas de login/auth detectadas sin proveedor dedicado (posible auth casera)",
                "detail": "Usa Clerk, Firebase Auth o Supabase Auth en vez de implementar sesiones/hashing propios.",
            })

        # Row Level Security (RLS)
        if signals["uses_supabase_or_sql"]:
            if signals["has_rls_policies"]:
                checks.append({
                    "pillar": "infra_sre",
                    "status": "pass",
                    "title": "Políticas Row Level Security (RLS) detectadas en SQL/migraciones",
                    "detail": "Aislamiento de filas por usuario configurado en base de datos.",
                })
            else:
                infra_score -= 20
                checks.append({
                    "pillar": "infra_sre",
                    "status": "fail",
                    "title": "Base de datos SQL/Supabase sin Row Level Security (RLS) detectable",
                    "detail": "Activa ALTER TABLE ... ENABLE ROW LEVEL SECURITY y policies por auth.uid() para evitar fugas entre usuarios.",
                })
                recommendations.append({
                    "pillar": "INFRA & SRE // DB RLS",
                    "title": "Política mínima de Row Level Security (Postgres / Supabase)",
                    "snippet": "ALTER TABLE public.user_items ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"Solo el dueño lee/edita sus filas\"\n  ON public.user_items FOR ALL\n  USING (auth.uid() = user_id)\n  WITH CHECK (auth.uid() = user_id);",
                })

        # Rate Limiting (especially AI & Auth endpoints)
        if signals["has_rate_limit"] or has_live_rl_hdr:
            checks.append({
                "pillar": "infra_sre",
                "status": "pass",
                "title": "Rate Limiting integrado para frenar spam y abuso en API/IA",
                "detail": "Se detectó librería o cabecera de límite de peticiones.",
            })
        elif signals["has_ai_endpoints"] or signals["has_login_surface"]:
            infra_score -= 18
            checks.append({
                "pillar": "infra_sre",
                "status": "fail",
                "title": "Endpoints de IA o Login sin Rate Limiting detectable en código",
                "detail": "Sin rate limit un bot puede drenar tu cuota OpenAI/Gemini o hacer fuerza bruta.",
            })
            recommendations.append({
                "pillar": "INFRA & SRE // Rate Limit",
                "title": "Rate Limiter rápido en FastAPI (slowapi) o Next.js (Upstash Redis)",
                "snippet": "# Python FastAPI (slowapi)\nfrom slowapi import Limiter\nfrom slowapi.util import get_remote_address\nlimiter = Limiter(key_func=get_remote_address)\n@app.post('/api/ai-chat')\n@limiter.limit('15/minute')\nasync def ai_chat(request: Request): ...",
            })

        # Input Validation & Webhook Signatures
        if not signals["has_input_validation"]:
            infra_score -= 8
            checks.append({
                "pillar": "infra_sre",
                "status": "warn",
                "title": "Sin esquema formal de validación de inputs (Zod / Pydantic)",
                "detail": "Valida estrictamente todo body JSON y parámetro en el backend.",
            })
        if signals["has_payments_or_webhooks"] and not signals["has_webhook_verify"]:
            infra_score -= 12
            checks.append({
                "pillar": "infra_sre",
                "status": "warn",
                "title": "Webhooks / pagos sin verificación criptográfica de firma detectada",
                "detail": "Verifica siempre la firma (stripe.webhooks.constructEvent / svix / HMAC).",
            })

        # Redis Caching & Async Queues
        if signals["has_redis_cache"]:
            checks.append({
                "pillar": "infra_sre",
                "status": "pass",
                "title": "Capa de caché Redis / HTTP Cache-Control configurada",
                "detail": "Reduce carga repetitiva sobre la base de datos.",
            })
        else:
            infra_score -= 6
            checks.append({
                "pillar": "infra_sre",
                "status": "warn",
                "title": "Sin caché Redis para consultas repetidas detectado",
                "detail": "Cachea lecturas frecuentes con Redis/Upstash conforme escale el tráfico.",
            })

        if signals["has_async_queue"]:
            checks.append({
                "pillar": "infra_sre",
                "status": "pass",
                "title": "Colas asíncronas / Background Jobs detectados (BullMQ / Celery / Inngest)",
                "detail": "Procesos pesados desacoplados del ciclo HTTP.",
            })
        elif signals["has_ai_endpoints"]:
            infra_score -= 6
            checks.append({
                "pillar": "infra_sre",
                "status": "warn",
                "title": "Tareas de IA/pesadas sin cola asíncrona detectada (Queues/Workers)",
                "detail": "Mueve generación pesada, PDFs o envíos masivos a BullMQ/Celery/Inngest para evitar timeouts.",
            })

        # Observability & Pre-launch Load Tests
        if signals["has_observability"]:
            checks.append({
                "pillar": "infra_sre",
                "status": "pass",
                "title": "Observabilidad / Healthcheck detectado (Sentry / Logs / /health)",
                "detail": "Telemetría de errores lista para producción.",
            })
        else:
            infra_score -= 6
            checks.append({
                "pillar": "infra_sre",
                "status": "warn",
                "title": "Sin Sentry / OpenTelemetry / healthcheck detectado",
                "detail": "Añade seguimiento de errores en producción y endpoint /health.",
            })

        if signals["has_load_test_script"]:
            checks.append({
                "pillar": "infra_sre",
                "status": "pass",
                "title": "Scripts de Load Test (k6 / Locust / Artillery) presentes en el repo",
                "detail": "Listo para validar concurrencia pre-lanzamiento.",
            })
        else:
            infra_score -= 5
            checks.append({
                "pillar": "infra_sre",
                "status": "warn",
                "title": "Faltan pruebas de carga (Load Test k6 / Smoke Runner pre-lanzamiento)",
                "detail": "Usa el Mini-Runner de Sentinel o k6 para medir p95 y errores bajo concurrencia.",
            })
            recommendations.append({
                "pillar": "INFRA & SRE // Load Test",
                "title": "Script k6 mínimo para prueba de carga antes de lanzar",
                "snippet": "import http from 'k6/http';\nimport { check, sleep } from 'k6';\nexport const options = { vus: 25, duration: '30s' };\nexport default function () {\n  const res = http.get('" + (live_url or "https://tu-app.com") + "');\n  check(res, { 'status 200 o 429': (r) => r.status === 200 || r.status === 429 });\n  sleep(0.5);\n}",
            })
    else:
        checks.append({
            "pillar": "infra_sre",
            "status": "pass",
            "title": "Arquitectura estática / frontend ligero (sin DB ni APIs críticas expuestas)",
            "detail": "Menor superficie de ataque backend. Aplica igualmente el Smoke Test antes de campañas de tráfico.",
        })

    infra_score = max(0, min(100, infra_score))

    # Overall weighted score across Sentinel's 5 Web Titles
    overall = int(round(
        ciso_score * 0.24
        + dpo_score * 0.20
        + ux_score * 0.18
        + growth_score * 0.18
        + infra_score * 0.20
    ))

    if overall >= 90:
        grade, verdict = "A+", "Excelente — Blindada, Legal, Accesible y Lista para Escalar"
    elif overall >= 80:
        grade, verdict = "A", "Muy Buena — Base Sólida (Pulir detalles de lanzamiento)"
    elif overall >= 70:
        grade, verdict = "B", "Buena — Completar Políticas / Sensores SEO antes de tráfico masivo"
    elif overall >= 55:
        grade, verdict = "C", "Mejorable — Brechas de SEO, Legal o Seguridad pendientes"
    else:
        grade, verdict = "D", "Crítica — Bloqueo de indexación, caída o riesgo severo"

    # Manual / External Launch & Integrity Checklist items tailored to the site
    manual_checklist = [
        {
            "id": "gsc_submit",
            "role": "GROWTH & SEO",
            "title": "Propiedad verificada y enviada en Google Search Console",
            "hint": "Abre search.google.com/search-console y añade el dominio o prefijo URL.",
            "auto_hint": gsc_ok,
        },
        {
            "id": "gsc_sitemap_index",
            "role": "GROWTH & SEO",
            "title": "Sitemap.xml enviado y solicitada indexación de las páginas más importantes",
            "hint": "Usa «Inspección de URLs → Solicitar indexación» en tus rutas clave.",
            "auto_hint": crawl_info["sitemap_found"],
        },
        {
            "id": "form_e2e_test",
            "role": "UX & A11Y",
            "title": "Formulario testeado con un envío real hasta recibir el mensaje en tu correo/CRM",
            "hint": "Rellena tu propio formulario en producción y comprueba que no caiga en spam.",
            "auto_hint": False,
        },
        {
            "id": "clarity_ga4_live",
            "role": "GROWTH & SEO",
            "title": "Panel de Google Analytics 4 y Microsoft Clarity recibiendo sesiones en tiempo real",
            "hint": "Verifica en clarity.microsoft.com mapas de calor y grabaciones sin grabar inputs sensibles.",
            "auto_hint": signals["has_ga4"] and signals["has_clarity"],
        },
        {
            "id": "honest_claims_reviews",
            "role": "DPO & LEGAL",
            "title": "#14 y #15: Sin reseñas ficticias ni afirmaciones/promesas sin respaldo verificable",
            "hint": "La normativa europea (Directiva Omnibus) y FTC sancionan testimonios inventados.",
            "auto_hint": False,
        },
        {
            "id": "image_copyright",
            "role": "DPO & LEGAL",
            "title": "#17 Derechos de autor y licencias verificadas en todas las fotos, iconos y fuentes",
            "hint": "Usa activos propios, licencias comerciales válidas o dominio público / Unsplash / Lucide.",
            "auto_hint": False,
        },
        {
            "id": "infra_load_and_caps",
            "role": "INFRA & SRE",
            "title": "Smoke/Load Test ejecutado y límites de gasto (Spending Caps) activos en APIs de IA/Cloud",
            "hint": "Ejecuta el Mini-Runner de Sentinel o k6 y fija alertas/topes de facturación en OpenAI/GCP/Vercel.",
            "auto_hint": signals["has_load_test_script"],
        },
        {
            "id": "infra_backups_dr",
            "role": "INFRA & SRE",
            "title": "Backups automáticos de DB, plan de rollback y alertas de caída/errores (Sentry/Uptime) activos",
            "hint": "No basta con que funcione hoy: asegura recuperación ante migraciones o picos de tráfico.",
            "auto_hint": signals["has_observability"],
        },
    ]

    # Classify every check into Hallmark Gate Tiers (floor | reflex | finish)
    for chk in checks:
        chk["gate_tier"] = _assign_hallmark_gate_tier(chk)

    floor_fails = sum(1 for c in checks if c["gate_tier"] == "floor" and c["status"] == "fail")
    reflex_warns = sum(1 for c in checks if c["gate_tier"] == "reflex" and c["status"] != "pass")
    finish_notes = sum(1 for c in checks if c["gate_tier"] == "finish" and c["status"] != "pass")

    return {
        "project_name": site_label,
        "site_profile": profile,
        "local_path": local_path,
        "live_url": live_url,
        "html_analyzed": html_source_label,
        "is_live_online": is_live_online,
        "live_status_code": live_status_code,
        "response_ms": response_ms,
        "overall_score": overall,
        "grade": grade,
        "verdict": verdict,
        "gate_summary": {
            "floor_fails": floor_fails,
            "reflex_warns": reflex_warns,
            "finish_notes": finish_notes,
            "anti_slop_score": anti_slop_score,
            "rendered_dom_used": rendered_dom_used,
        },
        "roles": {
            "ciso": ciso_score,
            "dpo_legal": dpo_score,
            "ux_a11y": ux_score,
            "growth_seo": growth_score,
            "infra_sre": infra_score,
        },
        # Backwards-compatible pillar keys
        "pillars": {
            "security": ciso_score,
            "seo": growth_score,
            "accessibility": ux_score,
            "performance": perf_score,
            "deploy": dep_score,
        },
        "sensors": {
            "robots_ok": not crawl_info["robots_blocks_all"] and "noindex" not in parser.meta_robots,
            "robots_found": crawl_info["robots_found"],
            "sitemap_found": crawl_info["sitemap_found"],
            "gsc_verified": gsc_ok,
            "ga4_connected": signals["has_ga4"] or signals["has_gtm"],
            "clarity_connected": signals["has_clarity"],
            "meta_pixel_connected": signals["has_meta_pixel"],
            "cookie_consent": signals["has_cookie_consent"],
            "privacy_policy": signals["has_privacy_policy"],
            "forms_count": len(parser.forms) + (1 if (not parser.forms and signals["has_spa_forms"]) else 0),
            "infra_is_fullstack": is_fullstack,
            "auth_provider": signals["has_auth_provider"],
            "rls_detected": signals["has_rls_policies"],
            "rate_limit_detected": signals["has_rate_limit"] or has_live_rl_hdr,
            "redis_detected": signals["has_redis_cache"] or has_live_cache_hdr,
            "async_queue_detected": signals["has_async_queue"],
            "observability_detected": signals["has_observability"],
            "load_test_detected": signals["has_load_test_script"],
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
        "manual_checklist": manual_checklist,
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
        "note": "Evaluaciones locales privadas de tus webs (4 Roles de Sentinel · Excluidas de Git/GitHub).",
        "count": len(reports),
        "projects": projects,
        "reports": reports,
    }
    os.makedirs(os.path.dirname(LOCAL_EVALUATIONS_PATH), exist_ok=True)
    with open(LOCAL_EVALUATIONS_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
