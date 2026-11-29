"""
OSINT and Digital Footprint Reconnaissance Module.
Includes username checking across public platforms and subdomains enumeration.
"""
from __future__ import annotations
import requests
from typing import List, Dict, Any
from sentinel.core.config import settings

# Key public services where developers and users commonly leave digital footprint
POPULAR_PLATFORMS = [
    {"name": "GitHub", "url": "https://github.com/{username}", "check_url": "https://api.github.com/users/{username}", "api": True},
    {"name": "Twitter / X", "url": "https://x.com/{username}", "check_url": "https://x.com/{username}", "api": False},
    {"name": "GitLab", "url": "https://gitlab.com/{username}", "check_url": "https://gitlab.com/api/v4/users?username={username}", "api": True},
    {"name": "Docker Hub", "url": "https://hub.docker.com/u/{username}", "check_url": "https://hub.docker.com/v2/users/{username}", "api": True},
    {"name": "Reddit", "url": "https://www.reddit.com/user/{username}", "check_url": "https://www.reddit.com/user/{username}/about.json", "api": True},
    {"name": "Dev.to", "url": "https://dev.to/{username}", "check_url": "https://dev.to/api/users/by_username?url={username}", "api": True},
    {"name": "Medium", "url": "https://medium.com/@{username}", "check_url": "https://medium.com/@{username}", "api": False},
    {"name": "npm (Node)", "url": "https://www.npmjs.com/~{username}", "check_url": "https://www.npmjs.com/~{username}", "api": False},
    {"name": "PyPI (Python)", "url": "https://pypi.org/user/{username}/", "check_url": "https://pypi.org/user/{username}/", "api": False},
    {"name": "HackerNews", "url": "https://news.ycombinator.com/user?id={username}", "check_url": "https://hacker-news.firebaseio.com/v0/user/{username}.json", "api": True}
]

def scan_username_footprint(username: str, timeout: int = 4) -> List[Dict[str, Any]]:
    """
    Checks if a username exists across prominent developer and public platforms.
    """
    results: List[Dict[str, Any]] = []
    headers = {"User-Agent": settings.USER_AGENT}

    for plat in POPULAR_PLATFORMS:
        profile_url = plat["url"].format(username=username)
        check_endpoint = plat["check_url"].format(username=username)
        found = False
        details = ""

        try:
            r = requests.get(check_endpoint, headers=headers, timeout=timeout, allow_redirects=True)
            if plat["api"]:
                if plat["name"] == "GitLab":
                    if r.status_code == 200 and len(r.json()) > 0:
                        found = True
                        details = "Cuenta pública activa"
                elif plat["name"] == "HackerNews":
                    if r.status_code == 200 and r.json() is not None:
                        found = True
                        data = r.json()
                        karma = data.get("karma", 0)
                        details = f"Usuario activo (Karma: {karma})"
                else:
                    if r.status_code == 200:
                        found = True
                        details = "Cuenta pública activa"
            else:
                if r.status_code == 200 and username.lower() in r.text.lower():
                    found = True
                    details = "Página de perfil detectada"
        except Exception:
            continue

        if found:
            results.append({
                "platform": plat["name"],
                "url": profile_url,
                "status": "DETECTADO",
                "details": details
            })

    return results

def scan_subdomains_crtsh(domain: str, timeout: int = 5) -> List[str]:
    """
    Discovers subdomains using Certificate Transparency logs via crt.sh or fallback.
    """
    domain = domain.strip().lower().replace("http://", "").replace("https://", "").split("/")[0]
    subdomains = set()
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        res = requests.get(url, timeout=timeout, headers={"User-Agent": settings.USER_AGENT})
        if res.status_code == 200:
            for entry in res.json():
                name_value = entry.get("name_value", "")
                for sub in name_value.split("\n"):
                    sub = sub.strip().lower()
                    if sub and not sub.startswith("*") and domain in sub:
                        subdomains.add(sub)
    except Exception:
        pass

    return sorted(list(subdomains))
