"""
core/scope.py

The security core of the system. No Hunter or Overseer is allowed to access
subprocess or httpx/subfinder/nuclei directly without passing through this
module. This is intentionally separate from the LLM logic so that
hallucination or prompt injection cannot bypass the scope.

Design principle: "fail closed" - anything we are not sure is allowed gets rejected.
"""

from __future__ import annotations
import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


def normalize_hostname(value: str) -> str:
    """Return a canonical hostname for scope/recon identity decisions.

    Scope entries are host-based even when the user pastes a full URL. Paths
    such as /robots.txt and /sitemap.xml must never become separate recon
    targets.
    """
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").rstrip(".")
        return host
    except ValueError:
        return ""


def normalize_scope_pattern(value: str) -> str:
    """Normalize a dashboard/config scope entry to a hostname pattern."""
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    wildcard = raw.startswith("*.")
    base = raw[2:] if wildcard else raw
    host = normalize_hostname(base)
    if not host:
        return ""
    return f"*.{host}" if wildcard else host


class ScopeViolationError(Exception):
    """Raised when a target outside the scope is requested.
    This exception is never caught anywhere and is never silently ignored —
    it must propagate to the top of the stack and be logged."""
    pass


@dataclass(frozen=True)
class ScopeDecision:
    target: str
    allowed: bool
    reason: str


class ScopeGuard:
    def __init__(self, scope_file: str | Path):
        self.scope_file = Path(scope_file)
        if not self.scope_file.exists():
            raise FileNotFoundError(
                f"scope file not found: {scope_file}. "
                "Without a valid scope file, the system is not allowed to run."
            )
        data = json.loads(self.scope_file.read_text(encoding="utf-8"))
        self.program_name: str = data.get("program_name", "unknown")
        self.in_scope: list[str] = list(dict.fromkeys(filter(None, (normalize_scope_pattern(s) for s in data.get("in_scope", [])))))
        self.out_of_scope: list[str] = list(dict.fromkeys(filter(None, (normalize_scope_pattern(s) for s in data.get("out_of_scope", [])))))

        if not self.in_scope:
            raise ValueError("The in_scope list is empty — this means no target is allowed.")

    @staticmethod
    def _extract_host(target: str) -> str:
        """Converts a URL or a raw domain into a plain hostname."""
        target = target.strip().lower()
        if "://" not in target:
            target = "http://" + target
        parsed = urlparse(target)
        host = parsed.hostname or ""
        return host

    @staticmethod
    def _domain_matches(host: str, pattern: str, include_subdomains_by_default: bool = False) -> bool:
        """Supports wildcards such as *.example.com.

        include_subdomains_by_default=True means that subdomains match even
        without *. This is used only for out_of_scope: since the goal of
        out_of_scope is maximum protection, it is more conservative to include
        subdomains by default (over-exclusion is harmless, under-exclusion is
        not). This behavior is not enabled for in_scope, because the opposite
        holds: scanning something that should not be in scope is dangerous."""
        if pattern.startswith("*."):
            base = pattern[2:]
            return host == base or host.endswith("." + base)
        if include_subdomains_by_default:
            return host == pattern or host.endswith("." + pattern)
        return host == pattern

    def check(self, target: str) -> ScopeDecision:
        host = self._extract_host(target)
        if not host:
            return ScopeDecision(target, False, "Could not extract a hostname from the target")

        # out_of_scope is checked first - rejection always takes priority.
        # Even without an explicit *., subdomains are rejected too (see the
        # explanation of include_subdomains_by_default in _domain_matches).
        for pattern in self.out_of_scope:
            if self._domain_matches(host, pattern, include_subdomains_by_default=True):
                return ScopeDecision(target, False, f"Explicitly out-of-scope per rule: {pattern}")

        for pattern in self.in_scope:
            if self._domain_matches(host, pattern):
                return ScopeDecision(target, True, f"Matches in-scope rule: {pattern}")

        return ScopeDecision(target, False, "No in_scope rule matched")

    def enforce(self, target: str) -> str:
        """Returns the host if allowed, otherwise raises an exception.
        Any function that is about to scan a domain must call this."""
        decision = self.check(target)
        if not decision.allowed:
            raise ScopeViolationError(
                f"[{self.program_name}] Target rejected: {target} — reason: {decision.reason}"
            )
        return decision.target

    def filter_list(self, targets: list[str]) -> list[str]:
        """Filters a list of domains (e.g. subfinder output) and keeps only
        those that are really in-scope. Rejected items are logged."""
        allowed, rejected = [], []
        for t in targets:
            d = self.check(t)
            (allowed if d.allowed else rejected).append(t)
        if rejected:
            print(f"[scope] {len(rejected)} out-of-scope targets filtered: {rejected[:5]}{'...' if len(rejected) > 5 else ''}")
        return allowed
