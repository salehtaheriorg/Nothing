"""
core/scan_runner.py

Full logic for running one scan round (recon → seed hunters → run hunters →
generate reports). This module is called from both the command line
(main.py) and the web dashboard — a single version of the logic, two entry
points.

From the dashboard, run_scan_in_background() opens a separate thread so that
Flask can still answer other requests (status, live log, etc.). The scan
state (idle/running/completed/error/stopped) is kept in a global variable
guarded by a lock.

Stopping the scan (stop) is "soft": it is checked between tasks, not in the
middle of an HTTP request that is in flight; meaning it may take a few
seconds before it actually stops.
"""

from __future__ import annotations
import os
import json
import threading
import uuid
from pathlib import Path
from datetime import datetime, timezone

from core.overseer import Overseer
from core.findings_store import FindingsStore
from core.rate_limiter import RateLimiter
from core.report_generator import generate_all_reports
from core.runs_store import RunsStore
from core.logger import log, clear_log
from hunters.recon_hunter import ReconHunter
from hunters.idor_hunter import IDORHunter
from hunters.xss_hunter import XSSHunter
from hunters.cors_redirect_hunter import CorsRedirectHunter
from hunters.ssrf_hunter import SSRFHunter
from hunters.nuclei_hunter import NucleiHunter
from hunters.template_forge_hunter import TemplateForgeHunter
from hunters.param_miner_hunter import ParamMinerHunter
from hunters.takeover_hunter import TakeoverHunter
from hunters.secrets_hunter import SecretsHunter

# These paths used to be relative strings ("config/scope.json" etc.).
# This file is called both from main.py (CWD = project root) and from the
# dashboard (which, per the guide, is run with "cd dashboard && python
# app.py", i.e. CWD = dashboard/). With a relative path, when run from the
# dashboard it looked for dashboard/config/scope.json, which does not exist
# -- so the "Start scan" button always failed immediately with the error
# "scope file not found" (this was found by direct testing: I ran exactly
# the scenario documented in the guide and caught the error). Now, like
# dashboard/app.py, we use an absolute PROJECT_ROOT so that both entry
# points read and write exactly the same files (config, tasks.db,
# findings.db, runs.db, reports/) -- not a separate copy under another
# directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCOPE_FILE = str(PROJECT_ROOT / "config" / "scope.json")
SETTINGS_FILE = str(PROJECT_ROOT / "config" / "settings.json")
HUNTERS_ENABLED_FILE = str(PROJECT_ROOT / "config" / "hunters_enabled.json")
API_KEYS_FILE = str(PROJECT_ROOT / "config" / "api_keys.json")
TASK_DB = str(PROJECT_ROOT / "tasks.db")
FINDINGS_DB = str(PROJECT_ROOT / "findings.db")
RUNS_DB = str(PROJECT_ROOT / "runs.db")
REPORTS_DIR = str(PROJECT_ROOT / "reports")

_status_lock = threading.Lock()
_status = {"state": "idle", "message": "", "started_at": None, "finished_at": None}
_stop_event = threading.Event()


def get_status() -> dict:
    with _status_lock:
        return dict(_status)


def _set_status(**kwargs):
    with _status_lock:
        _status.update(kwargs)


def request_stop():
    _stop_event.set()


def _load_json(path: str, default):
    p = Path(path)
    if not p.exists():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def _apply_api_key_from_file():
    """If an API key was saved from the dashboard, sets it as an environment
    variable so that the Overseer can use it. If the file is missing or
    empty, the existing GEMINI_API_KEY environment variable is used
    (unchanged)."""
    keys = _load_json(API_KEYS_FILE, {})
    if keys.get("gemini_api_key"):
        os.environ["GEMINI_API_KEY"] = keys["gemini_api_key"]


def run_scan():
    """Runs one full scan round synchronously (blocking). Called both from
    the CLI and from the dashboard's background thread."""
    run_id = None
    runs = RunsStore(RUNS_DB)
    try:
        _set_status(
            state="running", message="Starting...",
            started_at=datetime.now(timezone.utc).isoformat(), finished_at=None,
        )
        clear_log()  # clear the previous scan's log so the log is fresh and relevant
        _apply_api_key_from_file()

        settings = _load_json(SETTINGS_FILE, {"requests_per_second": 5})
        enabled = _load_json(HUNTERS_ENABLED_FILE, {
            "recon": True, "idor": True, "xss": True, "cors_redirect": True, "ssrf": True,
            "nuclei": True, "template_forge": True, "param_miner": True,
            "takeover": True, "secrets": True, "diffscan": True,
        })
        use_diff = enabled.get("diffscan", True)

        rate_limiter = RateLimiter(requests_per_second=settings.get("requests_per_second", 5))
        # Each scan gets its own run id. Unfinished work from an older/interrupted
        # run is stale because the queue is seeded deterministically from fresh recon.
        run_id = str(uuid.uuid4())
        overseer = Overseer(scope_file=SCOPE_FILE, db_path=TASK_DB,
                             diff_db_path=str(PROJECT_ROOT / "diff.db"),
                             knowledge_db_path=str(PROJECT_ROOT / "knowledge.db"),
                             run_id=run_id)
        cleared = overseer.store.purge_pending()
        if cleared:
            log(f"[queue] {cleared} old pending tasks purged")
        findings = FindingsStore(FINDINGS_DB)
        runs.start_run(program_name=overseer.scope.program_name, run_id=run_id)

        hunters = {
            "recon": ReconHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter),
            "idor": IDORHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter, auth_file=str(PROJECT_ROOT / "config" / "auth.json")),
            "xss": XSSHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter),
            "cors_redirect": CorsRedirectHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter),
            "ssrf": SSRFHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter, settings_file=SETTINGS_FILE),
            "nuclei": NucleiHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter),
            "template_forge": TemplateForgeHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter),
            "param_miner": ParamMinerHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter),
            "takeover": TakeoverHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter),
            "secrets": SecretsHunter(scope=overseer.scope, store=overseer.store, findings=findings, rate_limiter=rate_limiter),
        }
        for _hunter in hunters.values():
            _hunter.run_id = run_id

        if enabled.get("recon", True):
            overseer.seed_recon()
            _set_status(message="Running Recon...")
            log("=== Recon stage ===")
            while not _stop_event.is_set():
                result = hunters["recon"].run_next()
                if result is None:
                    break
                log(f"[recon] {result['target']}: {len(result.get('subdomains', []))} subdomains, "
                    f"{len(result.get('live_hosts', []))} live hosts, {len(result.get('urls', []))} URLs")
                if result.get("warning"):
                    log(f"[recon] ⚠️ {result['warning']}")
                overseer.seed_vuln_hunters_from_recon(result, use_diff=use_diff)
                try:
                    overseer.plan_next_steps(context=result)
                except Exception as e:
                    log(f"[overseer] planning skipped: {e}")
        else:
            log("=== Recon is disabled, skipped ===")

        for hunter_name in ("takeover", "secrets", "param_miner", "idor", "xss", "cors_redirect", "ssrf", "nuclei", "template_forge"):
            if _stop_event.is_set():
                break
            if not enabled.get(hunter_name, True):
                log(f"=== {hunter_name} is disabled, skipped ===")
                continue
            _set_status(message=f"Running {hunter_name}...")
            log(f"=== {hunter_name} stage ===")
            hunter = hunters[hunter_name]
            count = 0
            while not _stop_event.is_set():
                result = hunter.run_next()
                if result is None:
                    break
                count += 1
            log(f"[{hunter_name}] {count} tasks processed")

        all_findings = findings.all_findings()
        if all_findings:
            report_paths = generate_all_reports(all_findings, output_dir=REPORTS_DIR)
            for fid, path in report_paths:
                findings.set_report_path(fid, path)
            log(f"{len(report_paths)} draft reports created in the reports/ folder")

        summary = findings.summary()
        final_status = "stopped" if _stop_event.is_set() else "completed"
        runs.finish_run(run_id, findings_count=summary["total"], status=final_status)

        _set_status(
            state=final_status,
            message=f"Finished. {summary['total']} findings found.",
            finished_at=datetime.now(timezone.utc).isoformat(),
        )
        log(f"=== Scan finished ({final_status}): {summary['total']} findings ===")

    except Exception as e:
        log(f"❌ Error while running the scan: {e}")
        if run_id:
            runs.finish_run(run_id, findings_count=0, status="error")
        _set_status(state="error", message=str(e), finished_at=datetime.now(timezone.utc).isoformat())


def run_scan_in_background() -> bool:
    """Starts the scan in a separate thread (for the web dashboard, so Flask
    doesn't get blocked). If a scan is already running, returns False.
    
    The status check and the thread start are done atomically (under
    _status_lock) so that two simultaneous requests cannot start scans at the
    same time (TOCTOU race condition)."""
    with _status_lock:
        if _status["state"] == "running":
            return False
        _status["state"] = "running"
    _stop_event.clear()
    thread = threading.Thread(target=run_scan, daemon=True)
    thread.start()
    return True
