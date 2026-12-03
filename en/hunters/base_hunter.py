"""
hunters/base_hunter.py

Base class for all Hunters. Key point: the run() method never calls the
target directly — it always goes through self.scope.enforce() first.
If you write a new Hunter and forget this line, ScopeViolationError will
also stop it anywhere else a subprocess is called (provided enforce is used
correctly).
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from core.scope import ScopeGuard, ScopeViolationError
from core.task_store import TaskStore
from core.findings_store import FindingsStore
from core.rate_limiter import RateLimiter
from core.logger import log


class BaseHunter(ABC):
    name: str = "base"

    def __init__(
        self,
        scope: ScopeGuard,
        store: TaskStore,
        findings: FindingsStore | None = None,
        rate_limiter: RateLimiter | None = None,
    ):
        self.scope = scope
        self.store = store
        self.findings = findings or FindingsStore()
        self.rate_limiter = rate_limiter or RateLimiter()
        self.run_id = None

    def report_finding(self, target: str, vuln_type: str, severity: str, evidence: dict, confidence: str = "candidate"):
        """Standard way to record a finding. severity: info/low/medium/high/critical"""
        fid = self.findings.add_finding(
            hunter=self.name, target=target, vuln_type=vuln_type,
            severity=severity, evidence=evidence, confidence=confidence,
        )
        marker = "🔴" if confidence == "confirmed" else "🟡"
        log(f"[{self.name}] {marker} New finding ({severity}/{confidence}): {vuln_type} at {target} — id={fid}")
        return fid

    def run_next(self) -> dict | None:
        """Returns: the task result (dict) if a task was processed (whether
        successful or not), or None *only* when there really is no other task
        left in the queue. This distinction matters: there used to be a bug
        here where the failure of one task (e.g. a scope violation) was
        confused with "the queue is empty" and stopped the whole processing
        loop too early — meaning the remaining valid tasks were never
        processed. Now only the absence of tasks causes a stop."""
        task = self.store.next_task(self.name)
        if task is None:
            return None  # the queue is really empty
        try:
            # This line is mandatory - every Hunter must enforce its target
            safe_target = self.scope.enforce(task["target"])
            result = self.execute(safe_target, task["payload"])
            self.store.complete_task(task["id"], result)
            return result
        except ScopeViolationError as e:
            self.store.fail_task(task["id"], str(e))
            log(f"[{self.name}] ⛔ {e}")
            return {"error": str(e), "scope_violation": True}
        except Exception as e:
            self.store.fail_task(task["id"], f"{type(e).__name__}: {e}")
            log(f"[{self.name}] ⚠️ Task failed with an error: {e}")
            return {"error": str(e)}

    @abstractmethod
    def execute(self, target: str, payload: dict) -> dict:
        """The actual logic of each Hunter is implemented here. Up to this
        point, the target is guaranteed to have passed scope enforcement."""
        ...
