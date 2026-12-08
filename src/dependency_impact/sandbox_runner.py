"""Sandboxed compatibility testing engine using isolated virtual environments."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import venv
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class TestRunOutcome:
    """Captured execution outcome for a single test suite run."""

    label: str
    command: list[str]
    exit_code: int
    duration_seconds: float
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False

    @property
    def passed(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["passed"] = self.passed
        return data


@dataclass
class SandboxComparisonResult:
    """Comparison of running project tests against old vs new dependency environments."""

    old_outcome: TestRunOutcome
    new_outcome: TestRunOutcome
    regression_detected: bool
    performance_delta_seconds: float
    performance_ratio: float
    summary: str
    new_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_outcome": self.old_outcome.to_dict(),
            "new_outcome": self.new_outcome.to_dict(),
            "regression_detected": self.regression_detected,
            "performance_delta_seconds": self.performance_delta_seconds,
            "performance_ratio": self.performance_ratio,
            "summary": self.summary,
            "new_errors": self.new_errors,
        }


def _venv_python(venv_dir: Path) -> Path:
    if sys.platform == "win32":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _extract_error_lines(text: str) -> list[str]:
    errs: list[str] = []
    for line in text.splitlines():
        if any(tok in line for tok in ("Error:", "Exception:", "FAIL:", "ERROR:", "Traceback")):
            errs.append(line.strip())
    return errs[:20]


def run_in_isolated_env(
    project_root: str | Path,
    label: str,
    test_command: list[str] | None = None,
    install_specs: list[str] | None = None,
    extra_pythonpath: list[str | Path] | None = None,
    create_venv: bool = True,
    timeout: int = 120,
) -> TestRunOutcome:
    """Execute project tests inside an isolated venv (or clean PYTHONPATH subprocess)."""
    root = Path(project_root).resolve()
    cmd_args = test_command or ["-m", "unittest", "discover", "-s", "tests"]

    with tempfile.TemporaryDirectory(prefix=f"depimpact_sbx_{label}_") as tmp:
        tmp_path = Path(tmp)
        py_exe = Path(sys.executable)

        if create_venv:
            venv_dir = tmp_path / "venv"
            venv.create(venv_dir, with_pip=bool(install_specs), system_site_packages=not bool(install_specs))
            py_exe = _venv_python(venv_dir)
            if install_specs:
                subprocess.run(
                    [str(py_exe), "-m", "pip", "install", "--quiet", *install_specs],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )

        env = os.environ.copy()
        if extra_pythonpath:
            pp = os.pathsep.join(str(Path(p).resolve()) for p in extra_pythonpath)
            existing = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{pp}{os.pathsep}{existing}" if existing else pp

        full_cmd = [str(py_exe), *cmd_args]
        t0 = time.perf_counter()
        timed_out = False
        try:
            proc = subprocess.run(
                full_cmd,
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            exit_code = proc.returncode
            stdout, stderr = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            exit_code = -1
            stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            stderr = f"Timed out after {timeout}s"
        duration = round(time.perf_counter() - t0, 4)

    return TestRunOutcome(
        label=label,
        command=cmd_args,
        exit_code=exit_code,
        duration_seconds=duration,
        stdout=stdout[-6000:],
        stderr=stderr[-6000:],
        timed_out=timed_out,
    )


def compare_sandboxed_runs(
    project_root: str | Path,
    old_specs: list[str] | None = None,
    new_specs: list[str] | None = None,
    old_pythonpath: list[str | Path] | None = None,
    new_pythonpath: list[str | Path] | None = None,
    test_command: list[str] | None = None,
    create_venv: bool = True,
    timeout: int = 120,
) -> SandboxComparisonResult:
    """Run tests against old and new dependency environments and compare results & speed."""
    old_out = run_in_isolated_env(
        project_root=project_root,
        label="old",
        test_command=test_command,
        install_specs=old_specs,
        extra_pythonpath=old_pythonpath,
        create_venv=create_venv,
        timeout=timeout,
    )
    new_out = run_in_isolated_env(
        project_root=project_root,
        label="new",
        test_command=test_command,
        install_specs=new_specs,
        extra_pythonpath=new_pythonpath,
        create_venv=create_venv,
        timeout=timeout,
    )

    regression = (old_out.passed and not new_out.passed) or (
        old_out.exit_code != new_out.exit_code and new_out.exit_code != 0
    )
    delta = round(new_out.duration_seconds - old_out.duration_seconds, 4)
    ratio = round(new_out.duration_seconds / max(old_out.duration_seconds, 0.0001), 3)

    old_errs = set(_extract_error_lines(old_out.stdout + "\n" + old_out.stderr))
    new_errs = [
        e for e in _extract_error_lines(new_out.stdout + "\n" + new_out.stderr) if e not in old_errs
    ]

    if regression:
        summary = f"Regression detected: old passed (exit {old_out.exit_code}), new failed (exit {new_out.exit_code})."
    elif not old_out.passed and not new_out.passed:
        summary = f"Both old and new environments failed (old exit={old_out.exit_code}, new exit={new_out.exit_code})."
    else:
        summary = f"All tests passed in both environments (duration delta: {delta:+.3f}s, {ratio}x)."

    return SandboxComparisonResult(
        old_outcome=old_out,
        new_outcome=new_out,
        regression_detected=regression,
        performance_delta_seconds=delta,
        performance_ratio=ratio,
        summary=summary,
        new_errors=new_errs,
    )
