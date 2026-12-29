from __future__ import annotations

import asyncio
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vre.poc_runtime import (  # noqa: E402
    _terminate_process_tree,
    execute_poc_source_async,
)


def main() -> int:
    if sys.platform != "win32":
        raise SystemExit("This smoke test must run on Windows.")

    with tempfile.TemporaryDirectory(prefix="aptt-win-poc-tree-") as directory:
        root = Path(directory)
        child_pid_file = root / "child.pid"
        child_marker = root / "child-survived.txt"
        child_code = (
            "import pathlib,time; time.sleep(4); "
            f"pathlib.Path({str(child_marker)!r}).write_text('survived')"
        )
        parent_code = (
            "import pathlib,subprocess,sys,time;"
            f"child=subprocess.Popen([sys.executable,'-c',{child_code!r}]);"
            f"pathlib.Path({str(child_pid_file)!r}).write_text(str(child.pid));"
            "time.sleep(30)"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", parent_code],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        try:
            deadline = time.monotonic() + 10
            while not child_pid_file.exists():
                if process.poll() is not None:
                    raise RuntimeError("PoC parent exited before creating its child.")
                if time.monotonic() >= deadline:
                    raise TimeoutError("PoC child PID was not published in time.")
                time.sleep(0.05)

            child_pid = int(child_pid_file.read_text(encoding="utf-8"))
            _terminate_process_tree(process)
            process.wait(timeout=10)
            time.sleep(4.5)

            if child_marker.exists():
                raise RuntimeError(
                    f"PoC descendant process {child_pid} survived tree termination."
                )

            async_pid_file = root / "async-child.pid"
            async_child_marker = root / "async-child-survived.txt"
            async_child_code = (
                "import pathlib,time; time.sleep(8); "
                f"pathlib.Path({str(async_child_marker)!r}).write_text('survived')"
            )
            async_parent_code = (
                "import pathlib,subprocess,sys,time;"
                f"child=subprocess.Popen([sys.executable,'-c',{async_child_code!r}]);"
                f"pathlib.Path({str(async_pid_file)!r}).write_text(str(child.pid));"
                "time.sleep(30)"
            )
            async_result = asyncio.run(execute_poc_source_async(
                source_code=async_parent_code,
                language="python",
                timeout_seconds=5,
            ))
            if async_result["timed_out"] is not True:
                raise RuntimeError(
                    f"Async PoC did not time out as expected: {async_result!r}"
                )
            if not async_pid_file.exists():
                raise RuntimeError(
                    "Async PoC parent did not publish its child PID; "
                    f"result={async_result!r}"
                )
            async_child_pid = int(async_pid_file.read_text(encoding="utf-8"))
            time.sleep(8.5)
            if async_child_marker.exists():
                raise RuntimeError(
                    f"Async PoC descendant process {async_child_pid} survived tree termination."
                )
            print("Windows sync and async PoC process-tree termination passed.")
            return 0
        finally:
            if process.poll() is None:
                _terminate_process_tree(process)
                process.wait(timeout=10)


if __name__ == "__main__":
    raise SystemExit(main())
