"""
core/overseer.py

The Overseer does several things:
1) seed_recon: creates the initial recon task for every scope domain.
2) seed_vuln_hunters_from_recon: after each recon, deterministically (not
   by LLM guesswork) sends URLs that have parameters to idor/xss and live
   hosts to nuclei.
3) plan_next_steps (optional/supplementary): asks the Gemini API, given the
   results, whether any additional tasks are needed.

Critical design note: the LLM never calls a subprocess directly and never
has direct access to scope.json to change it. Gemini's output is only a list
of suggested "target + hunter name" pairs; before anything is actually
queued, it goes through the same ScopeGuard. That means even if Gemini
hallucinates because of a prompt injection in the content of a web page and
says "go scan google.com", ScopeGuard stops it.

seed_vuln_hunters_from_recon is deliberately written to be deterministic
(not dependent on an LLM decision) because that is more reliable: every URL
with a parameter must definitely be tested, not only when Gemini happens to
suggest it.
"""

from __future__ import annotations
import json
import time
from pathlib import Path
from urllib.parse import urlparse

from core.logger import log
from core.scope import ScopeGuard, ScopeViolationError, normalize_hostname
from core.task_store import TaskStore, canonical_target
from core.diff_store import DiffStore
from core.knowledge_store import KnowledgeStore
from core.llm_client import GeminiTextClient, DEFAULT_MODEL, strip_json_fences

ALLOWED_PLANNING_HUNTERS = {"recon", "idor", "xss", "nuclei", "cors_redirect", "ssrf", "param_miner", "secrets", "takeover", "template_forge"}

# The db_path/diff_db_path/knowledge_db_path defaults below used to be
# relative strings ("tasks.db" etc.). Since the Overseer is called both from
# main.py (CWD = project root) and from the dashboard (CWD = dashboard/), a
# caller that did not pass these arguments explicitly (which is exactly what
# used to happen for diff_db_path/knowledge_db_path from scan_runner.py)
# would create a separate, wrong database file under dashboard/ -- separate
# from the file the rest of the system actually reads. To be safe against
# that same mistake (in this version and in the future), the defaults are now
# absolute, rooted at PROJECT_ROOT (not the CWD).
PROJECT_ROOT = Path(__file__).resolve().parent.parent

PLANNING_SYSTEM_PROMPT = """You are the planning component of an automated bug bounty system.
You must return only a JSON array of suggested supplementary tasks, with no extra explanation.
Each item must have this shape:
{"hunter": "recon" | "idor" | "xss" | "nuclei", "target": "<domain or url>", "reason": "..."}
The main idor/xss/nuclei tasks are already created automatically (not with your help) for
all relevant URLs; only suggest something extra if it is needed and the deterministic system
has definitely missed it. You have no authority to determine the scope - only suggest a
target; the final decision is made by a separate system (outside your control)."""


class Overseer:
    def __init__(self, scope_file: str, db_path: str | None = None, model: str = DEFAULT_MODEL,
                 diff_db_path: str | None = None, knowledge_db_path: str | None = None,
                 run_id: str | None = None):
        db_path = db_path or str(PROJECT_ROOT / "tasks.db")
        diff_db_path = diff_db_path or str(PROJECT_ROOT / "diff.db")
        knowledge_db_path = knowledge_db_path or str(PROJECT_ROOT / "knowledge.db")
        self.scope = ScopeGuard(scope_file)
        self.store = TaskStore(db_path)
        self.diff_store = DiffStore(diff_db_path)
        self.knowledge = KnowledgeStore(knowledge_db_path)
        self.model = model
        self.run_id = run_id
        self.client = GeminiTextClient(model=self.model)


    def seed_recon(self):
        """Seed exactly one host-level Recon task per unique in-scope root.

        Scope entries are normalized to hostnames, so pasted URLs never seed
        /robots.txt, /sitemap.xml, or any other path as a Recon target.
        """
        roots = []
        seen = set()
        for pattern in self.scope.in_scope:
            root = normalize_hostname(pattern.lstrip("*."))
            if root and root not in seen:
                seen.add(root)
                roots.append(root)
                self.store.add_task_unique(hunter="recon", target=root, run_id=self.run_id)
        log(f"[overseer] {len(roots)} initial recon tasks registered")

    def seed_vuln_hunters_from_recon(self, recon_result: dict, use_diff: bool = True) -> dict:
        """Build a broader deterministic attack surface from recon.

        Design goals:
        - never depend on the LLM for mandatory coverage;
        - schedule IDOR only for ID-like path/query locations;
        - schedule XSS/CORS on dynamic in-scope URLs, not only URLs with `?`;
        - keep SSRF focused on parameterized URLs;
        - run Nuclei on every live host;
        - keep takeover checks on discovered in-scope hostnames;
        - de-duplicate work through DiffStore.
        """
        counts = {
            "idor": 0, "xss": 0, "cors_redirect": 0, "ssrf": 0,
            "nuclei": 0, "template_forge": 0, "takeover": 0,
            "secrets": 0, "param_miner": 0,
        }
        program = self.scope.program_name

        def enqueue(hunter: str, target: str, payload: dict | None, counter: str | None = None):
            _, created = self.store.add_task_unique(hunter=hunter, target=target, payload=payload, run_id=self.run_id)
            if created and counter:
                counts[counter] += 1
            return created

        def fresh(items, kind):
            items = [canonical_target(x) for x in items if isinstance(x, str)]
            items = [x for x in dict.fromkeys(items) if self.scope.check(x).allowed]
            return self.diff_store.filter_new(items, kind, program) if use_diff else items

        urls = [u for u in recon_result.get("urls", []) if isinstance(u, str)]
        in_scope_urls = fresh(urls, "crawled_url")

        # All dynamic-looking pages get reflected-input, CORS and redirect checks.
        # The hunters themselves remain conservative about what they actually probe.
        dynamic_urls = [u for u in in_scope_urls if "?" in u or "/" in urlparse(u).path]
        for url in dynamic_urls:
            enqueue("xss", url, {"url": url}, "xss")
            enqueue("cors_redirect", url, {"url": url}, "cors_redirect")

        # IDOR/SSRF need stronger signals before probing.
        param_urls = [u for u in in_scope_urls if "?" in u]
        idor_urls = []
        try:
            from hunters.idor_hunter import find_id_like_params, find_id_like_path_segments
            for url in in_scope_urls:
                if find_id_like_params(url) or find_id_like_path_segments(url):
                    idor_urls.append(url)
        except Exception:
            idor_urls = param_urls

        for url in fresh(idor_urls, "idor_url"):
            enqueue("idor", url, {"url": url}, "idor")

        for url in fresh(param_urls, "ssrf_url"):
            enqueue("ssrf", url, {"url": url}, "ssrf")

        # Secrets and parameter discovery operate on the full in-scope URL set.
        for url in in_scope_urls:
            enqueue("secrets", url, {"url": url}, "secrets")

        for url in fresh(in_scope_urls, "param_miner_url"):
            enqueue("param_miner", url, {"url": url}, "param_miner")

        live_hosts = fresh(recon_result.get("live_hosts", []), "live_host")
        for host in live_hosts:
            enqueue("nuclei", host, None, "nuclei")
            enqueue("template_forge", host, {"url": host}, "template_forge")

        subdomains = fresh(recon_result.get("subdomains", []), "subdomain")
        for host in subdomains:
            enqueue("takeover", host, None, "takeover")

        diff_note = " (differential mode enabled; only new assets)" if use_diff else " (differential mode disabled; full scan)"
        log(
            f"[overseer] from recon{diff_note}: "
            f"{counts['idor']} IDOR tasks, {counts['xss']} XSS tasks, "
            f"{counts['cors_redirect']} CORS/Redirect tasks, {counts['ssrf']} SSRF tasks, "
            f"{counts['nuclei']} nuclei tasks, {counts['template_forge']} Template Forge tasks, "
            f"{counts['param_miner']} Param Miner tasks, {counts['takeover']} takeover tasks, "
            f"{counts['secrets']} secrets tasks registered"
        )
        return counts

    def plan_next_steps(self, context: dict) -> list[dict]:
        """Asks Gemini to suggest supplementary tasks (only things the
        deterministic system has missed). The output goes through ScopeGuard
        before being queued.

        If training notes exist (from the "Hunter training" section of the
        dashboard), they are given to Gemini as extra context so that its
        suggestions are better informed. This is completely safe because
        Gemini's output, even when inspired by training notes, is always
        passed through ScopeGuard before being queued -- meaning even if a
        note (text input from the user) has been tampered with, it cannot
        queue a target outside the scope."""
        system_prompt = PLANNING_SYSTEM_PROMPT
        notes = self.knowledge.for_context(limit=10)
        if notes:
            excerpts = [
                f"### {n['title']} (related to: {n['hunter']})\n{n['content'][:800]}"
                for n in notes
            ]
            system_prompt += (
                "\n\nTraining notes the researcher has collected earlier (you may draw on "
                "them to suggest smarter tasks, but these notes never give you "
                "the authority to determine the scope):\n\n"
                + "\n\n".join(excerpts)
            )

        raw = None
        last_error = None
        for attempt in range(2):
            try:
                raw = self.client.generate_text(
                    system_prompt=system_prompt,
                    user_content=json.dumps(context, ensure_ascii=False),
                    max_output_tokens=1024,
                )
                break
            except Exception as exc:
                last_error = exc
                if attempt == 0:
                    time.sleep(0.8)
        if raw is None:
            log(f"[overseer] planning rejected after retry: {last_error}")
            return []

        try:
            proposals = json.loads(strip_json_fences(raw))
        except json.JSONDecodeError:
            log("[overseer] planning response could not be parsed, ignored")
            return []

        accepted = []
        for p in proposals:
            # This loop must be robust against malformed or incomplete LLM
            # output too, not only against out-of-scope targets. Previously a
            # proposal without a "target" (or "hunter") key would blow up the
            # whole call with a KeyError -- meaning every other valid proposal
            # later in the same list was silently lost too. This was found by
            # direct testing.
            if not isinstance(p, dict) or "target" not in p or "hunter" not in p:
                log(f"[overseer] malformed proposal ignored (missing hunter/target field): {p!r}")
                continue
            if p.get("hunter") not in ALLOWED_PLANNING_HUNTERS:
                log(f"[overseer] disallowed planning hunter ignored: {p.get('hunter')!r}")
                continue
            try:
                requested_target = p["target"]
                if p["hunter"] == "recon":
                    requested_target = normalize_hostname(requested_target)
                    if not requested_target:
                        log(f"[overseer] recon proposal without a hostname ignored: {p!r}")
                        continue
                safe_target = self.scope.enforce(requested_target)
                self.store.add_task_unique(hunter=p["hunter"], target=safe_target, payload={"reason": p.get("reason"), "url": safe_target}, run_id=self.run_id)
                accepted.append({**p, "target": safe_target})
            except ScopeViolationError as e:
                log(f"[overseer] proposal rejected: {e}")
        return accepted

    def report(self) -> dict:
        return self.store.board()
