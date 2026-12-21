"""The programs that make some of the formats."""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path

logger = logging.getLogger("v0cday.osquery.setup")

_TIMEOUT = 120


class SetupUnavailable(RuntimeError):
    """This platform cannot make the file."""


def run(program: str, *arguments: str, cwd: Path) -> None:
    path = shutil.which(program)
    if path is None:
        raise SetupUnavailable(f"This platform cannot make this file: {program} is not installed")
    # Neither the platform's secrets nor its settings: PATH and a home of its own.
    environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(cwd), "LC_ALL": "C.UTF-8", "TMPDIR": str(cwd)}
    try:
        done = subprocess.run([path, *arguments], cwd=cwd, env=environment, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, errors="replace", timeout=_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SetupUnavailable(f"{program} could not make this file") from exc
    if done.returncode != 0:
        logger.error("%s failed (%d): %s", program, done.returncode, (done.stdout + done.stderr)[-2000:])
        raise SetupUnavailable(f"{program} could not make this file")
