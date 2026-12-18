"""
IP & Repository Privacy Guard (`sentinel ip-guard`) for the xAgroTech Ecosystem.

Protects `/Users/danielsantander/Documents/Agrotech` from accidental intellectual-property,
private-document, private-engine, credential, Obsidian vault, or sub-repo leaks to the
public `origin` remote (`danisantanderurrutia-coder/agrotech`).

Designed to execute in well under 1 second so it can run deterministically inside a
`.git/hooks/pre-push` gate on every `git push origin`.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from sentinel.core.models import EducationalCard, Finding, Severity
from sentinel.modules.auditor.secrets import SECRET_PATTERNS

DEFAULT_AGROTECH_ROOT = "/Users/danielsantander/Documents/Agrotech"

PRIVATE_PATHS: Tuple[str, ...] = (
    "Agro Tech/",
    "agritwin/",
    "quinto-elemento/",
    "agritwin-vsd/",
    "agrotech-hq/",
    "botanical-showroom/",
    "wetland-digital-twin/",
    "referencias/",
    "scratch/",
    ".agents/",
    "AGENTS.md",
)

PUBLIC_SURFACES: Tuple[str, ...] = (
    "webAgrotech",
    "5E-Test",
    "rewild",
    "comunidad",
)

# Expected sub-repository isolation: (subdir, expected_remote_substrings, forbidden_public_substrings)
SUBREPO_REMOTE_EXPECTATIONS: Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    ("quinto-elemento", ("danisantanderurrutia-coder/quinto-elemento", "quinto-elemento.git"), ("/agrotech.git", "/agrotech")),
    ("agrotech-hq", ("danisantanderurrutia-coder/agrotech-hq", "agrotech-hq.git"), ("/agrotech.git", "/agrotech")),
    ("wetland-digital-twin", ("wetland-monitor",), ("/agrotech.git", "/agrotech")),
)

INTERNAL_FILE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("TRATADO_MIGRACION", re.compile(r"^tratado_migracion", re.IGNORECASE)),
    ("ATLAS_MEGAMIGRACION", re.compile(r"^atlas_megamigracion", re.IGNORECASE)),
    ("DOSSIER_HTML", re.compile(r"^dossier\.html$", re.IGNORECASE)),
    ("BOM_INTERNAL", re.compile(r"(?:^|[_\-\.])bom(?:$|[_\-\.])", re.IGNORECASE)),
    ("USERS_JSON", re.compile(r"^users\.json$", re.IGNORECASE)),
    ("SESSIONS_JSON", re.compile(r"^sessions\.json$", re.IGNORECASE)),
    ("ENV_FILE", re.compile(r"^\.env(?:\.(?!example$|sample$|template$).+)?$", re.IGNORECASE)),
)

# Additional credential patterns common in JS/TS/AI projects beyond core SECRET_PATTERNS
EXTRA_IP_SECRET_PATTERNS: Tuple[Tuple[str, str, Severity, re.Pattern[str]], ...] = (
    (
        "OPENAI_API_KEY",
        "OpenAI API Key hardcodeada",
        Severity.CRITICAL,
        re.compile(r"sk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,}"),
    ),
    (
        "ANTHROPIC_API_KEY",
        "Anthropic API Key hardcodeada",
        Severity.CRITICAL,
        re.compile(r"sk-ant-api03-[A-Za-z0-9_-]{24,}"),
    ),
    (
        "SUPABASE_SERVICE_ROLE",
        "Supabase service_role JWT expuesto",
        Severity.CRITICAL,
        re.compile(r"(?i)service_role[\"']?\s*[:=]\s*[\"']eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"),
    ),
)

PRIVATE_ENGINE_PATH_RE = re.compile(
    r"(?:js/engines/[A-Za-z0-9_.\-]+\.cjs|scripts/offline-pipelines/[A-Za-z0-9_.\-]+\.py)",
    re.IGNORECASE,
)

SKIP_WALK_DIRS: Set[str] = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "figures",
}

CODE_SCAN_EXTS: Set[str] = {
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".py",
    ".sh",
    ".json",
    ".env",
}

# Prose docs where mentioning engine names is informational vs executable code imports
PROSE_HTML_ALLOW_RE = re.compile(r"^(?:paper_|informe_|atlas_|tratado_)", re.IGNORECASE)
PLACEHOLDER_SECRET_HINTS: Tuple[str, ...] = (
    "tu_clave",
    "tu_token",
    "your_key",
    "your-api-key",
    "changeme",
    "example",
    "placeholder",
    "xxxxxxxx",
    "<secret>",
)


@dataclass
class IpGuardReport:
    """Structured result from an `ip-guard` audit run."""

    repo_path: str
    hook_mode: bool
    elapsed_ms: int
    findings: List[Finding] = field(default_factory=list)
    push_blocking_ids: Set[str] = field(default_factory=set)
    stats: Dict[str, int] = field(default_factory=dict)

    @property
    def should_abort_push(self) -> bool:
        return len(self.push_blocking_ids) > 0


def _run_git(repo_path: str, args: Sequence[str], input_text: Optional[str] = None, timeout_s: float = 4.0) -> Tuple[int, str, str]:
    """Run a git command quickly inside `repo_path`."""
    try:
        proc = subprocess.run(
            ["git", "-C", repo_path, *args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (subprocess.SubprocessError, OSError) as exc:
        return 1, "", str(exc)


def _norm_rel(rel_path: str) -> str:
    """Normalize a relative path using forward slashes without stripping leading dotfiles like `.agents/`."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _norm_prefix_match(rel_path: str, protected: str) -> bool:
    """Return True if `rel_path` matches or lies inside `protected`."""
    norm = _norm_rel(rel_path)
    clean_prot = protected.rstrip("/")
    if protected.endswith("/"):
        return norm == clean_prot or norm.startswith(clean_prot + "/")
    return norm == clean_prot


def _collect_pushed_commit_files(repo_path: str, refs_lines: Sequence[str]) -> List[str]:
    """Collect files touched in refs being pushed (for pre-push hook verification)."""
    touched: Set[str] = set()
    zero_sha = "0" * 40
    for raw in refs_lines:
        parts = raw.strip().split()
        if len(parts) < 4:
            continue
        _local_ref, local_sha, _remote_ref, remote_sha = parts[:4]
        if local_sha == zero_sha:
            continue
        if remote_sha == zero_sha:
            rc, out, _ = _run_git(repo_path, ["ls-tree", "-r", "-z", "--name-only", local_sha])
        else:
            rc, out, _ = _run_git(repo_path, ["diff", "--name-only", "-z", f"{remote_sha}..{local_sha}"])
        if rc == 0 and out:
            for item in out.split("\0"):
                if item:
                    touched.add(item)
    return sorted(touched)


def _remote_url_matches_suffix(remote_url: str, suffixes: Tuple[str, ...]) -> bool:
    """Match GitHub/Git remote URL ending cleanly (so `agrotech-hq.git` != `agrotech.git`)."""
    cleaned = remote_url.strip().lower().rstrip("/")
    for suf in suffixes:
        s = suf.lower().rstrip("/")
        if cleaned.endswith(s):
            return True
    return False


def _is_git_ignored(ignored_set: Set[str], rel_path: str) -> bool:
    return _norm_rel(rel_path) in ignored_set


def _batch_check_ignored(repo_path: str, rel_paths: Sequence[str]) -> Set[str]:
    """Check which paths in `rel_paths` are ignored by git in one subprocess call."""
    if not rel_paths:
        return set()
    normalized = [_norm_rel(p) for p in rel_paths]
    rc, out, _ = _run_git(
        repo_path,
        ["-c", "core.quotepath=false", "check-ignore", "--stdin", "-z"],
        input_text="\0".join(normalized) + "\0",
    )
    if rc not in (0, 1) or not out:
        return set()
    return {_norm_rel(item) for item in out.split("\0") if item.strip()}


def _is_placeholder_secret(line: str, matched: str) -> bool:
    low_line = line.lower()
    low_match = matched.lower()
    return any(h in low_line or h in low_match for h in PLACEHOLDER_SECRET_HINTS)


def run_ip_guard(
    repo_path: str = DEFAULT_AGROTECH_ROOT,
    hook_mode: bool = False,
    remote_name: str = "",
    remote_url: str = "",
    refs_lines: Optional[Sequence[str]] = None,
) -> IpGuardReport:
    """
    Execute Sentinel IP & Repository Privacy Guard against `repo_path`.

    Checks:
      1. Zero tracked / staged / pushed private directories & valid .gitignore coverage.
      2. Public directory leak scan (`webAgrotech/`, `5E-Test/`, `rewild/`, `comunidad/`):
         - Internal engineering/strategy docs (`TRATADO_MIGRACION*`, `ATLAS_MEGAMIGRACION*`, `dossier.html`, `BOM`, `users.json`, `sessions.json`).
         - Private engine copies or imports (`js/engines/*.cjs`, `scripts/offline-pipelines/*.py`) & hardcoded secrets.
         - `webAgrotech/src/data/obsidianDocs.json` privacy check (`totalNotes === 0` or `public: true` only).
      3. Sub-repo remote isolation (`quinto-elemento/`, `agrotech-hq/`, `wetland-digital-twin/`).
    """
    t0 = time.perf_counter()
    abs_repo = os.path.abspath(repo_path)
    findings: List[Finding] = []
    push_blocking_ids: Set[str] = set()

    def _add(finding: Finding, blocking: bool = False) -> None:
        findings.append(finding)
        if blocking:
            push_blocking_ids.add(finding.id)

    if not os.path.isdir(abs_repo) or not os.path.isdir(os.path.join(abs_repo, ".git")):
        _add(
            Finding(
                id="IPG-REPO-INVALID",
                name="Repositorio Git no encontrado en la ruta objetivo",
                severity=Severity.CRITICAL,
                category="IP Guard / Git",
                target=abs_repo,
                details=f"La ruta '{abs_repo}' no existe o no contiene un directorio .git válido.",
            ),
            blocking=True,
        )
        return IpGuardReport(
            repo_path=abs_repo,
            hook_mode=hook_mode,
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
            findings=findings,
            push_blocking_ids=push_blocking_ids,
        )

    # ── 0. Skip push-blocking if pushing explicitly to a separate private remote (e.g. `agritwin`)
    if hook_mode and remote_name:
        target_is_public_origin = (
            remote_name == "origin"
            or _remote_url_matches_suffix(remote_url, ("/agrotech.git", "/agrotech"))
        )
        if not target_is_public_origin:
            return IpGuardReport(
                repo_path=abs_repo,
                hook_mode=hook_mode,
                elapsed_ms=int((time.perf_counter() - t0) * 1000),
                findings=[
                    Finding(
                        id="IPG-HOOK-PRIVATE-REMOTE",
                        name=f"Push dirigido a remote privado/alterno '{remote_name}'",
                        severity=Severity.INFO,
                        category="IP Guard / Hook",
                        target=remote_url or remote_name,
                        details="El bloqueo automático IP Guard restringe origin (repo público Agrotech); push permitido.",
                    )
                ],
                push_blocking_ids=set(),
            )

    # ── 1. Zero private folders tracked, staged, or pushed to `origin` ────────────────
    rc_ls, out_ls, _ = _run_git(abs_repo, ["ls-files", "-z"])
    tracked_files: List[str] = [p for p in out_ls.split("\0") if p] if rc_ls == 0 and out_ls else []
    tracked_set = set(tracked_files)

    rc_st, out_st, _ = _run_git(abs_repo, ["diff", "--cached", "--name-only", "-z"])
    staged_files: List[str] = [p for p in out_st.split("\0") if p] if rc_st == 0 and out_st else []
    staged_set = set(staged_files)

    pushed_files = _collect_pushed_commit_files(abs_repo, refs_lines or [])
    pushed_set = set(pushed_files)

    tracked_private: Dict[str, List[str]] = {}
    staged_private: Dict[str, List[str]] = {}
    pushed_private: Dict[str, List[str]] = {}

    for prot in PRIVATE_PATHS:
        t_hits = [f for f in tracked_files if _norm_prefix_match(f, prot)]
        s_hits = [f for f in staged_files if _norm_prefix_match(f, prot)]
        p_hits = [f for f in pushed_files if _norm_prefix_match(f, prot)]
        if t_hits:
            tracked_private[prot] = t_hits
        if s_hits:
            staged_private[prot] = s_hits
        if p_hits:
            pushed_private[prot] = p_hits

    if tracked_private:
        sample = "; ".join(f"{k} ({len(v)}: {v[0]})" for k, v in list(tracked_private.items())[:5])
        _add(
            Finding(
                id="IPG-GIT-001",
                name="Carpetas/archivos privados trackeados en el índice público (`git ls-files`)",
                severity=Severity.CRITICAL,
                category="IP Guard / Git Tracked",
                target=abs_repo,
                details=f"Archivos privados bajo control de versiones hacia origin: {sample}",
                educational_card=EducationalCard(
                    title="Fuga directa de Propiedad Intelectual al repo público",
                    concept="Todo archivo listado en `git ls-files` se sube a GitHub `origin` aunque posteriormente añadas la carpeta al `.gitignore`.",
                    danger_scenario="Cualquier `git push origin` expondrá código propietario, vaults de Obsidian o agentes internos en el repositorio público.",
                    remediation="Retira los archivos del índice sin borrarlos del disco usando `git rm -r --cached <carpeta>` y verifica con `git ls-files`.",
                    code_before="git add .  # incluye carpeta privada no ignorada",
                    code_after="git rm -r --cached agritwin/ quinto-elemento/\ngit commit -m 'chore(ip): untrack private folders'",
                ),
            ),
            blocking=True,
        )
    else:
        _add(
            Finding(
                id="IPG-GIT-001",
                name="Cero archivos privados trackeados en `git ls-files`",
                severity=Severity.INFO,
                category="IP Guard / Git Tracked",
                target=abs_repo,
                details=f"Verificados {len(tracked_files)} archivos trackeados en el índice: 0 coincidencias en los {len(PRIVATE_PATHS)} directorios/archivos privados.",
            )
        )

    if staged_private:
        sample = "; ".join(f"{k} ({len(v)}: {v[0]})" for k, v in list(staged_private.items())[:5])
        _add(
            Finding(
                id="IPG-GIT-002",
                name="Archivos privados en staging (`git diff --cached`)",
                severity=Severity.CRITICAL,
                category="IP Guard / Git Staged",
                target=abs_repo,
                details=f"Archivos privados preparados para commit hacia origin: {sample}",
            ),
            blocking=True,
        )

    if pushed_private:
        sample = "; ".join(f"{k} ({len(v)}: {v[0]})" for k, v in list(pushed_private.items())[:5])
        _add(
            Finding(
                id="IPG-GIT-003",
                name="Archivos privados presentes en commits pendientes de push",
                severity=Severity.CRITICAL,
                category="IP Guard / Git Push",
                target=abs_repo,
                details=f"El rango de commits a subir contiene archivos privados: {sample}",
            ),
            blocking=True,
        )

    # Check `.gitignore` covers every private path
    probe_ignore_targets = [
        p.rstrip("/") + "/__sentinel_probe__" if p.endswith("/") else p
        for p in PRIVATE_PATHS
    ]
    ignored_probes = _batch_check_ignored(abs_repo, probe_ignore_targets)
    missing_ignore = [
        prot
        for prot, probe in zip(PRIVATE_PATHS, probe_ignore_targets)
        if probe not in ignored_probes
    ]
    if missing_ignore:
        _add(
            Finding(
                id="IPG-IGN-001",
                name=f"{len(missing_ignore)} ruta(s) privada(s) SIN protección en `.gitignore`",
                severity=Severity.CRITICAL,
                category="IP Guard / .gitignore",
                target=os.path.join(abs_repo, ".gitignore"),
                details=f"Falta ignorar en .gitignore: {', '.join(missing_ignore)}",
                educational_card=EducationalCard(
                    title="Rutas privadas desprotegidas en .gitignore",
                    concept="Sin una regla explícita en `.gitignore`, un `git add .` accidental preparará carpetas privadas para push.",
                    danger_scenario="Un commit apresurado publica vaults, `.agents/`, o gemelos digitales propietarios en `origin`.",
                    remediation="Añade las rutas faltantes al final de `.gitignore` inmediatamente.",
                    code_after="\n".join(missing_ignore),
                ),
            ),
            blocking=True,
        )
    else:
        _add(
            Finding(
                id="IPG-IGN-001",
                name="Cobertura completa de `.gitignore` (11/11 rutas privadas)",
                severity=Severity.INFO,
                category="IP Guard / .gitignore",
                target=os.path.join(abs_repo, ".gitignore"),
                details="Todas las carpetas privadas (Agro Tech, agritwin, quinto-elemento, agritwin-vsd, agrotech-hq, botanical-showroom, wetland-digital-twin, referencias, scratch, .agents, AGENTS.md) están ignoradas.",
            )
        )

    # ── 2. Leak detection in public surfaces: webAgrotech/, 5E-Test/, rewild/, comunidad/ ──
    candidate_internal_paths: List[Tuple[str, str, str]] = []  # (rel_path, rule_name, surface)
    copied_engine_paths: List[str] = []
    engine_ref_hits: List[Tuple[str, str]] = []  # (rel_path, matched_ref)
    secret_hits: List[Tuple[str, str, Severity, str]] = []  # (rel_path, secret_name, sev, masked)
    all_scan_rel_paths: List[str] = []
    files_to_read: List[Tuple[str, str, str]] = []  # (full_path, rel_path, surface)

    for surface in PUBLIC_SURFACES:
        surf_dir = os.path.join(abs_repo, surface)
        if not os.path.isdir(surf_dir):
            continue
        for root, dirs, files in os.walk(surf_dir):
            dirs[:] = [
                d for d in dirs
                if d not in SKIP_WALK_DIRS and not (hook_mode and d == "dist")
            ]
            for fname in files:
                full_p = os.path.join(root, fname)
                rel_p = os.path.relpath(full_p, abs_repo).replace("\\", "/")
                low_rel = rel_p.lower()
                ext = os.path.splitext(fname)[1].lower()

                # Check copied private engines directly by path
                if "/js/engines/" in low_rel and fname.lower().endswith(".cjs"):
                    copied_engine_paths.append(rel_p)
                    all_scan_rel_paths.append(rel_p)
                if "/scripts/offline-pipelines/" in low_rel and fname.lower().endswith(".py"):
                    copied_engine_paths.append(rel_p)
                    all_scan_rel_paths.append(rel_p)

                # Check filename against internal engineering/strategy doc patterns
                for rule_id, pat in INTERNAL_FILE_PATTERNS:
                    if pat.search(fname):
                        candidate_internal_paths.append((rel_p, rule_id, surface))
                        all_scan_rel_paths.append(rel_p)
                        break

                # Queue source/config/HTML files (skip dist & heavy docs prose) for code/secret scan
                if "/dist/" in low_rel:
                    continue
                is_code = ext in CODE_SCAN_EXTS
                is_non_paper_html = ext in (".html", ".htm") and not PROSE_HTML_ALLOW_RE.match(fname)
                if is_code or is_non_paper_html:
                    try:
                        if os.path.getsize(full_p) <= 600_000:
                            files_to_read.append((full_p, rel_p, surface))
                    except OSError:
                        pass

    for full_p, rel_p, _surface in files_to_read:
        if rel_p.endswith("obsidianDocs.json"):
            # Checked separately with strict JSON semantics below
            continue
        try:
            with open(full_p, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except OSError:
            continue

        is_html = rel_p.lower().endswith((".html", ".htm"))
        scan_text = content
        if is_html:
            # Inspect inline <script> tags and src/href attributes rather than prose paragraphs
            scripts = re.findall(r"<script\b[^>]*>.*?</script>", content, flags=re.IGNORECASE | re.DOTALL)
            src_attrs = re.findall(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", content, flags=re.IGNORECASE)
            scan_text = "\n".join(scripts + src_attrs)

        eng_match = PRIVATE_ENGINE_PATH_RE.search(scan_text)
        if eng_match:
            engine_ref_hits.append((rel_p, eng_match.group(0)))
            all_scan_rel_paths.append(rel_p)

        for line in scan_text.splitlines():
            if len(line) > 1000:
                continue
            for _sid, sname, sev, spat in SECRET_PATTERNS:
                m = spat.search(line)
                if m and not _is_placeholder_secret(line, m.group(0)):
                    val = m.group(0)
                    masked = val[:4] + "****" + val[-4:] if len(val) > 10 else "***"
                    secret_hits.append((rel_p, sname, sev, masked))
                    all_scan_rel_paths.append(rel_p)
            for _sid, sname, sev, spat in EXTRA_IP_SECRET_PATTERNS:
                m = spat.search(line)
                if m and not _is_placeholder_secret(line, m.group(0)):
                    val = m.group(0)
                    masked = val[:6] + "****" + val[-4:] if len(val) > 12 else "***"
                    secret_hits.append((rel_p, sname, sev, masked))
                    all_scan_rel_paths.append(rel_p)

    # Batch gitignore lookup for all flagged public-surface files
    ignored_public_set = _batch_check_ignored(abs_repo, list(set(all_scan_rel_paths)))

    def _reaches_origin(rel_p: str) -> bool:
        if rel_p in tracked_set or rel_p in staged_set or rel_p in pushed_set:
            return True
        if "/dist/" in f"/{rel_p.lower()}/":
            return False
        # Even if untracked, unignored files in webAgrotech/rewild/comunidad risk `git add .`
        return not _is_git_ignored(ignored_public_set, rel_p) and not rel_p.startswith("5E-Test/")

    # Report internal docs in public folders
    if candidate_internal_paths:
        blocking_docs = [item for item in candidate_internal_paths if _reaches_origin(item[0])]
        disk_only_docs = [item for item in candidate_internal_paths if not _reaches_origin(item[0])]

        if blocking_docs:
            preview = ", ".join(p for p, _, _ in blocking_docs[:6])
            _add(
                Finding(
                    id="IPG-DOC-001",
                    name=f"{len(blocking_docs)} documento(s) interno(s) sin ignorar/trackeado(s) en carpeta pública",
                    severity=Severity.CRITICAL,
                    category="IP Guard / Internal Docs",
                    target=preview,
                    details=f"Documentos internos expuestos hacia origin: {', '.join(f'{p} [{r}]' for p, r, _ in blocking_docs[:8])}",
                    educational_card=EducationalCard(
                        title="Documentos de ingeniería o estrategia en directorio público",
                        concept="Archivos como TRATADO_MIGRACION*, ATLAS_MEGAMIGRACION*, dossier.html, BOM, users.json o sessions.json contienen arquitectura o datos internos.",
                        danger_scenario="Publicar estos artefactos en GitHub o en un build estático expone la propiedad intelectual y la arquitectura interna.",
                        remediation="Muévelos a `Agro Tech/` o `agrotech-hq/`, bórralos de `public/` y `dist/`, y añádelos al `.gitignore`.",
                    ),
                ),
                blocking=True,
            )

        if disk_only_docs:
            preview = ", ".join(p for p, _, _ in disk_only_docs[:6])
            _add(
                Finding(
                    id="IPG-DOC-002",
                    name=f"{len(disk_only_docs)} documento(s) interno(s) detectado(s) en `public/docs/`, `dist/` o `5E-Test/`",
                    severity=Severity.HIGH,
                    category="IP Guard / Public Surface Build",
                    target=preview,
                    details=(
                        "Aunque `Agrotech/.gitignore` los ignora para `origin`, permanecen en disco dentro de carpetas de despliegue web/demo "
                        f"y se publicarán si haces build/deploy de `webAgrotech` o `5E-Test`: {', '.join(f'{p} [{r}]' for p, r, _ in disk_only_docs[:8])}"
                    ),
                ),
                blocking=False,
            )
    else:
        _add(
            Finding(
                id="IPG-DOC-000",
                name="Carpetas públicas libres de documentos internos de ingeniería/estrategia",
                severity=Severity.INFO,
                category="IP Guard / Internal Docs",
                target=", ".join(PUBLIC_SURFACES),
                details="Sin presencia de TRATADO_MIGRACION*, ATLAS_MEGAMIGRACION*, dossier.html, BOM, users.json ni sessions.json.",
            )
        )

    # Report copied or imported private engines
    if copied_engine_paths:
        any_origin = any(_reaches_origin(p) for p in copied_engine_paths)
        _add(
            Finding(
                id="IPG-ENG-001",
                name=f"{len(copied_engine_paths)} motor(es) privado(s) copiado(s) dentro de carpeta pública",
                severity=Severity.CRITICAL,
                category="IP Guard / Private Engines",
                target=", ".join(copied_engine_paths[:5]),
                details=f"Se encontraron archivos .cjs/.py privados en superficie pública: {', '.join(copied_engine_paths[:6])}",
            ),
            blocking=any_origin or not hook_mode,
        )

    if engine_ref_hits:
        blocking_refs = [h for h in engine_ref_hits if _reaches_origin(h[0])]
        _add(
            Finding(
                id="IPG-ENG-002",
                name=f"{len(engine_ref_hits)} referencia(s) o importación a motores privados en código público",
                severity=Severity.CRITICAL if blocking_refs else Severity.HIGH,
                category="IP Guard / Private Engines",
                target=", ".join(h[0] for h in engine_ref_hits[:5]),
                details="; ".join(f"{p} -> {ref}" for p, ref in engine_ref_hits[:6]),
                educational_card=EducationalCard(
                    title="Importación de motor privado desde código público",
                    concept="Las superficies públicas (`webAgrotech`, `5E-Test`, `rewild`, `comunidad`) nunca deben importar ni copiar `js/engines/*.cjs` o `scripts/offline-pipelines/*.py`.",
                    danger_scenario="Además de romper en producción sin los archivos privados, expone el núcleo matemático propietario en el bundle cliente.",
                    remediation="Consume únicamente APIs HTTP autorizadas o fixtures públicos sanitizados en `5E-Test/fixtures/`.",
                ),
            ),
            blocking=bool(blocking_refs),
        )

    # Report credential leaks in public folders
    if secret_hits:
        blocking_sec = [s for s in secret_hits if _reaches_origin(s[0])]
        _add(
            Finding(
                id="IPG-SEC-001",
                name=f"{len(secret_hits)} credencial(es) o API Key(s) detectada(s) en carpetas públicas",
                severity=Severity.CRITICAL,
                category="IP Guard / Secrets",
                target=", ".join(sorted({s[0] for s in secret_hits})[:5]),
                details="; ".join(f"{p}: {name} ({masked})" for p, name, _sev, masked in secret_hits[:6]),
            ),
            blocking=bool(blocking_sec) or not hook_mode,
        )

    # Report obsidianDocs.json privacy check
    obsidian_json_path = os.path.join(abs_repo, "webAgrotech", "src", "data", "obsidianDocs.json")
    if os.path.isfile(obsidian_json_path):
        try:
            with open(obsidian_json_path, "r", encoding="utf-8") as f:
                obs = json.load(f)
            total_notes = int(obs.get("totalNotes", 0) or 0)
            notes_list = obs.get("notes", []) if isinstance(obs.get("notes"), list) else []
            non_public_notes = [n for n in notes_list if not (isinstance(n, dict) and n.get("public") is True)]
            if non_public_notes or (total_notes > 0 and not notes_list):
                _add(
                    Finding(
                        id="IPG-OBS-001",
                        name="Notas privadas de Obsidian expuestas en `webAgrotech/src/data/obsidianDocs.json`",
                        severity=Severity.CRITICAL,
                        category="IP Guard / Obsidian Vault",
                        target="webAgrotech/src/data/obsidianDocs.json",
                        details=(
                            f"totalNotes={total_notes}, notas sin `public: true`={len(non_public_notes)}. "
                            "Solo se permiten notas marcadas explícitamente con `public: true` o `totalNotes === 0`."
                        ),
                    ),
                    blocking=True,
                )
            else:
                _add(
                    Finding(
                        id="IPG-OBS-001",
                        name="`obsidianDocs.json` libre de notas privadas",
                        severity=Severity.INFO,
                        category="IP Guard / Obsidian Vault",
                        target="webAgrotech/src/data/obsidianDocs.json",
                        details=f"Verificado: totalNotes={total_notes}, todas las notas ({len(notes_list)}) cumplen `public: true`.",
                    )
                )
        except Exception as exc:
            _add(
                Finding(
                    id="IPG-OBS-001",
                    name="No se pudo parsear `webAgrotech/src/data/obsidianDocs.json`",
                    severity=Severity.HIGH,
                    category="IP Guard / Obsidian Vault",
                    target="webAgrotech/src/data/obsidianDocs.json",
                    details=f"Error leyendo JSON de Obsidian: {exc}",
                ),
                blocking=True,
            )

    # ── 3. Repository separation validation ────────────────────────────────────────────
    rc_orig, orig_url_out, _ = _run_git(abs_repo, ["remote", "get-url", "origin"])
    root_origin_url = orig_url_out.strip() if rc_orig == 0 else ""

    for subdir, expected_subs, forbidden_public in SUBREPO_REMOTE_EXPECTATIONS:
        sub_path = os.path.join(abs_repo, subdir)
        if not os.path.isdir(sub_path):
            continue
        sub_git = os.path.join(sub_path, ".git")
        if not os.path.exists(sub_git):
            _add(
                Finding(
                    id=f"IPG-REPO-{subdir.upper()}",
                    name=f"`{subdir}/` no tiene repositorio `.git` propio aislado",
                    severity=Severity.HIGH,
                    category="IP Guard / Repo Separation",
                    target=sub_path,
                    details=(
                        f"`{subdir}/` carece de `.git` independiente; cualquier comando git ejecutado dentro "
                        f"hereda el repo padre Agrotech (origin={root_origin_url or 'N/A'}). "
                        f"Debe apuntar únicamente a `{expected_subs[0]}`."
                    ),
                    educational_card=EducationalCard(
                        title=f"Inicializar repositorio privado dedicado para {subdir}/",
                        concept="Cada módulo privado debe vivir en su propio repositorio `.git` desconectado del `origin` público.",
                        danger_scenario="Ejecutar `git push` dentro de ese subdirectorio enviaría código por error contra los remotes del directorio raíz.",
                        remediation=f"Ejecuta `git -C {sub_path} init && git -C {sub_path} remote add origin git@github.com:{expected_subs[0]}.git`.",
                    ),
                ),
                blocking=False,
            )
            continue

        rc_rem, out_rem, _ = _run_git(sub_path, ["remote", "-v"])
        remote_lines = [line.strip() for line in out_rem.splitlines() if line.strip()] if rc_rem == 0 else []
        urls = [line.split()[1] for line in remote_lines if len(line.split()) >= 2]
        unique_urls = sorted(set(urls))

        points_to_public = any(_remote_url_matches_suffix(u, forbidden_public) for u in unique_urls)
        has_expected = any(any(exp.lower() in u.lower() for exp in expected_subs) for u in unique_urls)
        unexpected_urls = [u for u in unique_urls if not any(exp.lower() in u.lower() for exp in expected_subs)]

        if points_to_public:
            _add(
                Finding(
                    id=f"IPG-REPO-{subdir.upper()}",
                    name=f"CRÍTICO: `{subdir}/` apunta al `origin` público (`agrotech`)",
                    severity=Severity.CRITICAL,
                    category="IP Guard / Repo Separation",
                    target=sub_path,
                    details=f"Remotes detectados en `{subdir}/`: {', '.join(unique_urls)}. Nunca debe apuntar al repo público.",
                ),
                blocking=True,
            )
        elif not has_expected or unexpected_urls:
            _add(
                Finding(
                    id=f"IPG-REPO-{subdir.upper()}",
                    name=f"Remotes desalineados en `{subdir}/`",
                    severity=Severity.HIGH,
                    category="IP Guard / Repo Separation",
                    target=sub_path,
                    details=f"Esperado `{expected_subs[0]}`; remotes actuales: {', '.join(unique_urls) or 'ninguno'}",
                ),
                blocking=False,
            )
        else:
            _add(
                Finding(
                    id=f"IPG-REPO-{subdir.upper()}",
                    name=f"Aislamiento de repositorio verificado en `{subdir}/`",
                    severity=Severity.INFO,
                    category="IP Guard / Repo Separation",
                    target=sub_path,
                    details=f"Remote privado válido: {', '.join(unique_urls)}",
                )
            )

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return IpGuardReport(
        repo_path=abs_repo,
        hook_mode=hook_mode,
        elapsed_ms=elapsed_ms,
        findings=findings,
        push_blocking_ids=push_blocking_ids,
        stats={
            "tracked_files": len(tracked_files),
            "staged_files": len(staged_files),
            "pushed_files": len(pushed_files),
            "private_paths_checked": len(PRIVATE_PATHS),
            "public_files_scanned": len(files_to_read),
            "elapsed_ms": elapsed_ms,
        },
    )


def audit_agrotech_ip_guard(
    repo_path: str = DEFAULT_AGROTECH_ROOT,
    hook_mode: bool = False,
    remote_name: str = "",
    remote_url: str = "",
    refs_lines: Optional[Sequence[str]] = None,
) -> List[Finding]:
    """Convenience wrapper returning just the list of native `Finding` objects."""
    return run_ip_guard(
        repo_path=repo_path,
        hook_mode=hook_mode,
        remote_name=remote_name,
        remote_url=remote_url,
        refs_lines=refs_lines,
    ).findings


def render_pre_push_hook(python_executable: Optional[str] = None, sentinel_package_root: Optional[str] = None) -> str:
    """
    Generate a standalone POSIX/bash `.git/hooks/pre-push` script that runs
    `sentinel ip-guard` in <1s before `git push origin` and aborts on any IP leak.
    """
    py_bin = python_executable or sys.executable
    pkg_root = sentinel_package_root or os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "..")
    )
    return f"""#!/usr/bin/env bash
# Auto-generated by Jarvis Sentinel (`sentinel ip-guard --install-hook`)
# Blocks `git push origin` in <1s if private AgroTech folders, docs, engines, keys, or notes leak.
set -euo pipefail

REMOTE_NAME="${{1:-origin}}"
REMOTE_URL="${{2:-}}"
REPO_ROOT="$(git rev-parse --show-toplevel)"

# Capture pushed refs from git stdin without hanging if stdin is empty/tty
REFS_TMP="$(mktemp)"
trap 'rm -f "$REFS_TMP"' EXIT
if [ ! -t 0 ]; then
  cat > "$REFS_TMP" || true
fi

SENTINEL_PY="{py_bin}"
if [ ! -x "$SENTINEL_PY" ]; then
  SENTINEL_PY="$(command -v python3 || echo python3)"
fi

export PYTHONPATH="{pkg_root}${{PYTHONPATH:+:$PYTHONPATH}}"

exec "$SENTINEL_PY" -m sentinel.modules.xagrotech.ip_guard \\
  --repo "$REPO_ROOT" \\
  --pre-push \\
  --remote "$REMOTE_NAME" \\
  --remote-url "$REMOTE_URL" \\
  --refs-file "$REFS_TMP"
"""


def _fast_hook_main(argv: Optional[Sequence[str]] = None) -> int:
    """Lightweight CLI entrypoint for `.git/hooks/pre-push` (<300ms startup)."""
    import argparse

    parser = argparse.ArgumentParser(prog="sentinel ip-guard")
    parser.add_argument("--repo", default=DEFAULT_AGROTECH_ROOT)
    parser.add_argument("--pre-push", action="store_true")
    parser.add_argument("--remote", default="")
    parser.add_argument("--remote-url", default="")
    parser.add_argument("--refs-file", default="")
    ns = parser.parse_args(argv)

    refs_lines: List[str] = []
    if ns.refs_file and os.path.isfile(ns.refs_file):
        with open(ns.refs_file, "r", encoding="utf-8", errors="ignore") as rf:
            refs_lines = rf.read().splitlines()

    report = run_ip_guard(
        repo_path=ns.repo,
        hook_mode=ns.pre_push,
        remote_name=ns.remote,
        remote_url=ns.remote_url,
        refs_lines=refs_lines,
    )
    if ns.pre_push:
        blockers = [f for f in report.findings if f.id in report.push_blocking_ids]
        if blockers:
            print(f"\n\033[1;31m⛔ PUSH ABORTADO POR SENTINEL IP GUARD ({report.elapsed_ms} ms)\033[0m")
            for f in blockers:
                print(f"  • [{f.severity.value}] {f.name} -> {f.target}")
                print(f"    {f.details}")
            return 1
        warns = [f for f in report.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        if warns:
            print(
                f"\033[33m⚠ Sentinel IP Guard ({report.elapsed_ms} ms): push a '{ns.remote or 'origin'}' permitido "
                f"({len(warns)} aviso(s) fuera de origin; ejecuta `sentinel ip-guard` para ver detalle).\033[0m"
            )
        else:
            print(f"\033[32m✔ Sentinel IP Guard ({report.elapsed_ms} ms): repo limpio para '{ns.remote or 'origin'}'.\033[0m")
        return 0
    return 1 if any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in report.findings) else 0


if __name__ == "__main__":
    raise SystemExit(_fast_hook_main())


def install_pre_push_hook(repo_path: str = DEFAULT_AGROTECH_ROOT) -> str:
    """Write executable `.git/hooks/pre-push` inside `repo_path` and return its path."""
    abs_repo = os.path.abspath(repo_path)
    hooks_dir = os.path.join(abs_repo, ".git", "hooks")
    if not os.path.isdir(hooks_dir):
        raise FileNotFoundError(f"No se encontró el directorio de hooks Git en: {hooks_dir}")
    hook_path = os.path.join(hooks_dir, "pre-push")
    script = render_pre_push_hook()
    with open(hook_path, "w", encoding="utf-8") as f:
        f.write(script)
    os.chmod(hook_path, os.stat(hook_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path
