
import shutil
import subprocess
from pathlib import Path


# Locate the Volatility 3 executable in the active environment.
VOLATILITY_PATH = shutil.which("vol")


# Only allow approved Windows memory-forensics plugins.
ALLOWED_PLUGINS = {
    "windows.info.Info",
    "windows.pslist.PsList",
    "windows.pstree.PsTree",
    "windows.psscan.PsScan",
    "windows.netscan.NetScan",
    "windows.dlllist.DllList",
    "windows.malware.malfind.Malfind",
}

DEFAULT_TIMEOUT = 600
MAX_OUTPUT_LENGTH = 1_000_000


def run_plugin(evidence_path, plugin, timeout=DEFAULT_TIMEOUT):
    """
    Execute an approved Volatility 3 plugin against a memory image.

    Returns a dictionary containing the execution status and output.
    """

    if not VOLATILITY_PATH:
        return {
            "success": False,
            "status": "ERROR",
            "message": "Volatility 3 executable was not found.",
        }

    if plugin not in ALLOWED_PLUGINS:
        return {
            "success": False,
            "status": "REJECTED",
            "message": "This Volatility plugin is not allowed.",
        }

    try:
        image_path = Path(evidence_path).resolve()

        if not image_path.is_file():
            return {
                "success": False,
                "status": "ERROR",
                "message": "Memory evidence file does not exist.",
            }

        if image_path.stat().st_size == 0:
            return {
                "success": False,
                "status": "ERROR",
                "message": "Memory evidence file is empty.",
            }

        if timeout <= 0:
            return {
                "success": False,
                "status": "ERROR",
                "message": "Timeout must be greater than zero.",
            }

        command = [
            VOLATILITY_PATH,
            "-f",
            str(image_path),
            plugin,
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            check=False,
        )

        stdout = result.stdout or ""
        stderr = result.stderr or ""

        return {
            "success": result.returncode == 0,
            "status": "COMPLETED" if result.returncode == 0 else "FAILED",
            "plugin": plugin,
            "return_code": result.returncode,
            "output": stdout[:MAX_OUTPUT_LENGTH],
            "error": stderr[:MAX_OUTPUT_LENGTH],
            "output_truncated": len(stdout) > MAX_OUTPUT_LENGTH,
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "status": "TIMEOUT",
            "message": "Volatility analysis exceeded the time limit.",
        }

    except OSError as error:
        return {
            "success": False,
            "status": "ERROR",
            "message": str(error),
        }
