"""
hunters/recon_hunter.py

pipeline: subfinder -> [scope filter] -> httpx (liveness + tech detection) -> katana (crawl)

Important note: subfinder can return subdomains that technically belong to
the root domain but are explicitly marked out_of_scope in scope.json (such
as blog.example.com). For this reason, subfinder's output always goes through
scope.filter_list() before httpx/katana is run on it.
"""

from __future__ import annotations
import os
import subprocess
import shutil
import requests
from urllib.parse import urljoin
from pathlib import Path

from core.logger import log
from core.scope import normalize_hostname
from hunters.base_hunter import BaseHunter


class ReconHunter(BaseHunter):
    name = "recon"

    def execute(self, target: str, payload: dict) -> dict:
        # Recon is host-level by design. If a queued task ever contains a URL
        # path (e.g. /robots.txt), collapse it to its hostname before invoking
        # subfinder/httpx/katana. This is the final defense against Recon loops.
        target = normalize_hostname(target)
        result = {"target": target, "subdomains": [], "live_hosts": [], "urls": []}
        if not target:
            return {**result, "warning": "Recon target hostname is invalid"}

        if not shutil.which("subfinder"):
            return {**result, "warning": "subfinder is not installed - this environment is only for code development"}

        # 1) subfinder to find subdomains
        subdomains = self._run_subfinder(target)

        # 2) The main target itself must be checked too. subfinder may find no
        # subdomains, but that must not stop Recon on the main target.
        # target + subfinder output then pass through ScopeGuard.
        candidates = [target, *subdomains]
        candidates = list(dict.fromkeys(candidates))

        # Mandatory scope filter - before any subsequent scan
        in_scope_subdomains = self.scope.filter_list(candidates)
        result["subdomains"] = in_scope_subdomains

        if not in_scope_subdomains:
            return result

        # Each subsequent stage also checks separately that its binary is installed.
        # The Python package named `httpx` also creates an executable with the same
        # name, and if venv/bin comes before ~/go/bin, shutil.which wrongly returns that one.
        # Here we accept only the ProjectDiscovery binary.
        httpx_bin = self._find_projectdiscovery_httpx()
        if not httpx_bin:
            return {**result, "warning": "ProjectDiscovery httpx is not installed or the wrong executable was found"}
        log(f"[recon] httpx executable: {httpx_bin}")

        # 3) httpx to check liveness
        live_hosts = self._run_httpx(in_scope_subdomains, httpx_bin)
        # Even httpx's output is filtered again - defense in depth
        result["live_hosts"] = self.scope.filter_list(live_hosts)

        # 4) katana to crawl URLs
        if result["live_hosts"]:
            if not shutil.which("katana"):
                return {**result, "warning": "katana is not installed - this environment is only for code development"}
            urls = self._run_katana(result["live_hosts"])
            urls.extend(self._discover_well_known(result["live_hosts"]))
            result["urls"] = list(dict.fromkeys(self.scope.filter_list(urls)))

        return result

    @staticmethod
    def _run_subfinder(domain: str) -> list[str]:
        out = subprocess.run(
            ["subfinder", "-d", domain, "-silent"],
            capture_output=True, text=True, timeout=300,
        )
        return [line.strip() for line in out.stdout.splitlines() if line.strip()]

    @staticmethod
    def _find_projectdiscovery_httpx() -> str | None:
        """Finds and validates only the ProjectDiscovery httpx executable.

        Selection order:
        1) PROJECTDISCOVERY_HTTPX (for an explicit override)
        2) ~/go/bin/httpx (the standard `go install` path)
        3) Entries in PATH that are really ProjectDiscovery's

        This function deliberately does not trust a bare `shutil.which("httpx")`,
        because the Python `httpx` package also creates an executable with the
        same name and it can end up inside the venv.
        """
        candidates: list[str] = []

        configured = os.environ.get("PROJECTDISCOVERY_HTTPX", "").strip()
        if configured:
            candidates.append(configured)

        # Standard Go install path on Termux/Linux
        candidates.append(str(Path.home() / "go" / "bin" / "httpx"))

        # Any other httpx on PATH; it is removed later by the probe if it is not PD.
        path_httpx = shutil.which("httpx")
        if path_httpx:
            candidates.append(path_httpx)

        seen: set[str] = set()
        for candidate in candidates:
            candidate = os.path.expanduser(candidate)
            if candidate in seen:
                continue
            seen.add(candidate)
            resolved = shutil.which(candidate) if not os.path.isabs(candidate) else candidate
            if not resolved or not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
                continue

            try:
                probe = subprocess.run(
                    [resolved, "-version"],
                    capture_output=True, text=True, timeout=10,
                )
            except (OSError, subprocess.SubprocessError):
                continue

            probe_text = f"{probe.stdout}\n{probe.stderr}".lower()
            # Reliable ProjectDiscovery signature: the domain logo or the "Current Version" line.
            if "projectdiscovery.io" in probe_text or "current version:" in probe_text:
                return resolved

        return None

    @staticmethod
    def _run_httpx(hosts: list[str], httpx_bin: str) -> list[str]:
        proc = subprocess.run(
            [httpx_bin, "-silent"],
            input="\n".join(hosts), capture_output=True, text=True, timeout=300,
        )
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    def _discover_well_known(self, hosts: list[str]) -> list[str]:
        """Lightweight deterministic discovery of robots.txt/sitemap URLs."""
        discovered = []
        for base in hosts:
            base = base.rstrip("/")
            for path in ("/robots.txt", "/sitemap.xml"):
                self.rate_limiter.wait()
                try:
                    resp = requests.get(base + path, timeout=10)
                except requests.RequestException:
                    continue
                if not (200 <= resp.status_code < 300):
                    continue
                discovered.append(base + path)
                if path == "/robots.txt":
                    for line in resp.text.splitlines():
                        if line.lower().startswith(("allow:", "sitemap:")):
                            value = line.split(":", 1)[1].strip()
                            if value.startswith(("http://", "https://")):
                                discovered.append(value)
                            elif value.startswith("/"):
                                discovered.append(urljoin(base, value))
        return discovered

    @staticmethod
    def _run_katana(hosts: list[str]) -> list[str]:
        proc = subprocess.run(
            ["katana", "-silent", "-jc"],
            input="\n".join(hosts), capture_output=True, text=True, timeout=600,
        )
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
