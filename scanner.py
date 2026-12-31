import os
import subprocess
import sys
from datetime import datetime


class PrivilegeError(RuntimeError):
    pass


def _is_elevated():
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return False


def require_elevated_startup():
    if not _is_elevated():
        raise PrivilegeError("This tool requires elevated privileges. Please run with sudo.")


def run_privileged_tool(command_list, timeout=600, target="unknown"):
    if not isinstance(command_list, list) or not command_list:
        return "[X] Invalid command payload."
    if not _is_elevated():
        return "[X] Privileged execution denied: process is not elevated."

    timestamp = datetime.utcnow().isoformat()
    print(
        f"[PRIV] ts={timestamp} target={target} command={' '.join(command_list)}",
        file=sys.stderr
    )
    try:
        result = subprocess.run(
            command_list,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        output = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0:
            print(f"[PRIV][ERROR] rc={result.returncode} target={target}", file=sys.stderr)
        return output
    except subprocess.TimeoutExpired:
        return "[X] Error: Command timed out."
    except OSError as exc:
        return f"[X] OS error while executing privileged command: {exc}"
