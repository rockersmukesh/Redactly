import copy
import threading
import time
import uuid

from .http_client import ScanConnectionError, ScanTimeoutError
from .scanner import run_security_scan
from .url_validator import (
    ScanTargetDenied,
    ScanURLValidationError,
    ScannerNotConfigured,
)


_JOBS = {}
_LOCK = threading.Lock()
_JOB_LIMIT = 20
_MAX_ACTIVE_JOBS = 1
_JOB_TTL_SECONDS = 900


class ScanJobCapacityError(RuntimeError):
    pass


def _purge_expired_jobs(now):
    expired = [
        scan_id for scan_id, job in _JOBS.items()
        if job["status"] != "running" and now - job["updated_at"] > _JOB_TTL_SECONDS
    ]
    for scan_id in expired:
        del _JOBS[scan_id]


def _prune_jobs(now):
    _purge_expired_jobs(now)
    while len(_JOBS) >= _JOB_LIMIT:
        completed = next((scan_id for scan_id, job in _JOBS.items() if job["status"] != "running"), None)
        if completed is None:
            raise ScanJobCapacityError("The scanner is busy. Wait for a running scan to finish.")
        del _JOBS[completed]


def start_scan_job(
    url,
    authorized,
    categories,
    allowed_hosts,
    use_firecrawl=False,
    firecrawl_api_key=None,
):
    now = time.time()
    scan_id = uuid.uuid4().hex
    with _LOCK:
        active_jobs = sum(job["status"] == "running" for job in _JOBS.values())
        if active_jobs >= _MAX_ACTIVE_JOBS:
            raise ScanJobCapacityError("A safe website assessment is already running. Wait for it to finish.")
        _prune_jobs(now)
        _JOBS[scan_id] = {
            "scan_id": scan_id,
            "status": "running",
            "progress": 0,
            "stage": "Queued",
            "completed_steps": [],
            "result": None,
            "error": None,
            "updated_at": now,
        }

    def update_progress(stage, progress, completed_steps):
        with _LOCK:
            job = _JOBS.get(scan_id)
            if not job or job["status"] != "running":
                return
            job.update({
                "stage": stage,
                "progress": progress,
                "completed_steps": list(completed_steps),
                "updated_at": time.time(),
            })

    def execute():
        try:
            result = run_security_scan(
                url,
                authorized,
                categories,
                allowed_hosts,
                progress_callback=update_progress,
                use_firecrawl=use_firecrawl,
                firecrawl_api_key=firecrawl_api_key,
            )
        except ScannerNotConfigured as error:
            _fail(scan_id, str(error), "target_not_allowed")
        except (ScanTargetDenied, ScanURLValidationError) as error:
            _fail(scan_id, str(error), "target_not_allowed")
        except ScanTimeoutError as error:
            _fail(scan_id, str(error), "timeout")
        except ScanConnectionError as error:
            _fail(scan_id, str(error), "connection_error")
        else:
            with _LOCK:
                job = _JOBS.get(scan_id)
                if job:
                    job.update({
                        "status": result["status"],
                        "progress": 100,
                        "stage": "Assessment complete",
                        "completed_steps": list(dict.fromkeys(job["completed_steps"] + ["summary"])),
                        "result": result,
                        "updated_at": time.time(),
                    })
        finally:
            with _LOCK:
                job = _JOBS.get(scan_id)
                if job and job["status"] == "running":
                    job.update({
                        "status": "failed",
                        "stage": "Scan stopped",
                        "error": {
                            "code": "internal_error",
                            "message": "The scan could not be completed safely. Check the local server logs.",
                        },
                        "updated_at": time.time(),
                    })
    threading.Thread(target=execute, name=f"redactly-scan-{scan_id[:8]}", daemon=True).start()
    return get_scan_job(scan_id)


def _fail(scan_id, message, code):
    with _LOCK:
        job = _JOBS.get(scan_id)
        if job:
            job.update({
                "status": "failed",
                "stage": "Scan stopped",
                "error": {"code": code, "message": message},
                "updated_at": time.time(),
            })


def get_scan_job(scan_id):
    with _LOCK:
        _purge_expired_jobs(time.time())
        job = _JOBS.get(scan_id)
        return copy.deepcopy(job) if job else None
