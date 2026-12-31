import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime


class TaskQueue:
    """Simple in-process async task queue for long-running jobs."""

    def __init__(self, max_workers=8):
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._tasks = {}
        self._lock = threading.Lock()

    def submit(self, func, *args, **kwargs):
        task_id = uuid.uuid4().hex
        with self._lock:
            self._tasks[task_id] = {
                "status": "queued",
                "created_at": datetime.utcnow().isoformat() + "Z",
                "result": None,
                "error": None,
            }

        future = self._executor.submit(func, *args, **kwargs)

        def _done_callback(done_future):
            with self._lock:
                try:
                    self._tasks[task_id]["result"] = done_future.result()
                    self._tasks[task_id]["status"] = "completed"
                except (RuntimeError, ValueError, TimeoutError) as exc:
                    self._tasks[task_id]["status"] = "failed"
                    self._tasks[task_id]["error"] = str(exc)

        future.add_done_callback(_done_callback)
        with self._lock:
            self._tasks[task_id]["status"] = "running"
        return task_id

    def get(self, task_id):
        with self._lock:
            return self._tasks.get(task_id)
