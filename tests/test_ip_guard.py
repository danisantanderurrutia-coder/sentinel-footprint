"""
Unit tests for `sentinel ip-guard` (xAgroTech IP & Repository Privacy Guard).
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile

from sentinel.core.models import Severity
from sentinel.modules.xagrotech.ip_guard import (
    PRIVATE_PATHS,
    install_pre_push_hook,
    run_ip_guard,
)


def _git(cwd: str, *args: str) -> None:
    subprocess.run(["git", "-C", cwd, *args], check=True, capture_output=True, text=True)


def _make_clean_agrotech_repo(root: str) -> None:
    _git(root, "init")
    _git(root, "config", "user.email", "test@agrotech.local")
    _git(root, "config", "user.name", "Test")
    _git(root, "remote", "add", "origin", "git@github.com:danisantanderurrutia-coder/agrotech.git")

    with open(os.path.join(root, ".gitignore"), "w", encoding="utf-8") as f:
        f.write("\n".join(PRIVATE_PATHS) + "\n")

    for d in PRIVATE_PATHS:
        p = os.path.join(root, d)
        if d.endswith("/"):
            os.makedirs(p, exist_ok=True)
            with open(os.path.join(p, "secret.txt"), "w", encoding="utf-8") as fh:
                fh.write("internal")
        else:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("agent rules")

    # Configure isolated private sub-repos
    sub_remotes = {
        "quinto-elemento": "git@github.com:danisantanderurrutia-coder/quinto-elemento.git",
        "agrotech-hq": "git@github.com:danisantanderurrutia-coder/agrotech-hq.git",
        "wetland-digital-twin": "https://github.com/danisantanderurrutia-coder/wetland-monitor.git",
    }
    for subdir, url in sub_remotes.items():
        sp = os.path.join(root, subdir)
        _git(sp, "init")
        _git(sp, "remote", "add", "origin", url)

    os.makedirs(os.path.join(root, "webAgrotech", "src", "data"), exist_ok=True)
    with open(os.path.join(root, "webAgrotech", "src", "data", "obsidianDocs.json"), "w", encoding="utf-8") as f:
        json.dump({"totalNotes": 0, "notes": []}, f)
    with open(os.path.join(root, "webAgrotech", "index.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><html><head><title>AgroTech</title></head><body>ok</body></html>")

    _git(root, "add", ".gitignore", "webAgrotech/index.html", "webAgrotech/src/data/obsidianDocs.json")
    _git(root, "commit", "-m", "clean init")


def test_ip_guard_clean_repo_passes_fast():
    with tempfile.TemporaryDirectory() as tmp:
        _make_clean_agrotech_repo(tmp)
        rep = run_ip_guard(tmp, hook_mode=True, remote_name="origin")
        assert rep.should_abort_push is False
        assert rep.elapsed_ms < 1000
        assert not any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in rep.findings)


def test_ip_guard_blocks_tracked_private_folder_and_missing_gitignore():
    with tempfile.TemporaryDirectory() as tmp:
        _make_clean_agrotech_repo(tmp)
        # Force-track a private file and remove AGENTS.md from .gitignore
        _git(tmp, "add", "-f", "agritwin/secret.txt")
        with open(os.path.join(tmp, ".gitignore"), "w", encoding="utf-8") as f:
            f.write("\n".join(p for p in PRIVATE_PATHS if p != "AGENTS.md") + "\n")

        rep = run_ip_guard(tmp, hook_mode=True, remote_name="origin")
        assert rep.should_abort_push is True
        ids = {f.id for f in rep.findings}
        assert "IPG-GIT-001" in ids
        assert "IPG-GIT-002" in ids
        assert "IPG-IGN-001" in ids


def test_ip_guard_detects_public_leaks_obsidian_engines_and_subrepo_miswiring():
    with tempfile.TemporaryDirectory() as tmp:
        _make_clean_agrotech_repo(tmp)

        # 1. Internal docs & engine leaks in public folders
        os.makedirs(os.path.join(tmp, "5E-Test", "js", "engines"), exist_ok=True)
        with open(os.path.join(tmp, "5E-Test", "dossier.html"), "w", encoding="utf-8") as f:
            f.write("<html>confidential dossier</html>")
        with open(os.path.join(tmp, "5E-Test", "js", "engines", "monica.cjs"), "w", encoding="utf-8") as f:
            f.write("module.exports = {};")
        os.makedirs(os.path.join(tmp, "rewild"), exist_ok=True)
        with open(os.path.join(tmp, "rewild", "users.json"), "w", encoding="utf-8") as f:
            f.write('[{"user":"a"}]')
        with open(os.path.join(tmp, "webAgrotech", "src", "leak.ts"), "w", encoding="utf-8") as f:
            f.write('import { run } from "../../scripts/offline-pipelines/run_all.py";\nconst k = "sk-proj-abcdefghijklmnopqrstuvwxyz123456";\n')

        # 2. Private note leaked into obsidianDocs.json
        with open(os.path.join(tmp, "webAgrotech", "src", "data", "obsidianDocs.json"), "w", encoding="utf-8") as f:
            json.dump({"totalNotes": 1, "notes": [{"title": "Secret Roadmap", "public": False}]}, f)

        # 3. Private sub-repo accidentally wired to public `agrotech.git`
        _git(os.path.join(tmp, "quinto-elemento"), "remote", "set-url", "origin", "git@github.com:danisantanderurrutia-coder/agrotech.git")

        rep = run_ip_guard(tmp, hook_mode=True, remote_name="origin")
        assert rep.should_abort_push is True
        ids = {f.id for f in rep.findings}
        assert "IPG-DOC-001" in ids
        assert "IPG-ENG-001" in ids
        assert "IPG-ENG-002" in ids
        assert "IPG-SEC-001" in ids
        assert "IPG-OBS-001" in ids
        assert "IPG-REPO-QUINTO-ELEMENTO" in ids


def test_install_pre_push_hook_creates_executable_blocker():
    with tempfile.TemporaryDirectory() as tmp:
        _make_clean_agrotech_repo(tmp)
        hook_path = install_pre_push_hook(tmp)
        assert os.path.isfile(hook_path)
        mode = os.stat(hook_path).st_mode
        assert bool(mode & stat.S_IXUSR)

        # Execute hook on clean repo -> exit 0 in <1s
        res_ok = subprocess.run(
            [hook_path, "origin", "git@github.com:danisantanderurrutia-coder/agrotech.git"],
            cwd=tmp,
            input="refs/heads/main 0000000000000000000000000000000000000000 refs/heads/main 0000000000000000000000000000000000000000\n",
            capture_output=True,
            text=True,
        )
        assert res_ok.returncode == 0

        # Stage private file -> hook MUST abort push (exit != 0)
        _git(tmp, "add", "-f", "AGENTS.md")
        res_block = subprocess.run(
            [hook_path, "origin", "git@github.com:danisantanderurrutia-coder/agrotech.git"],
            cwd=tmp,
            input="",
            capture_output=True,
            text=True,
        )
        assert res_block.returncode == 1
