"""Profile-driven acceptance checks.

The only verdict that matters is behavioural: does the patched binary actually
work, and does it still refuse? Everything else (signature, version string) is
supporting evidence.

A profile declares the checks; this module only executes them, so a new
application needs no code.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ANSI = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")


@dataclass
class CheckResult:
    id: str
    ok: bool
    detail: str


def _clean(raw: bytes) -> str:
    return ANSI.sub("", raw.decode("utf-8", "replace").replace("\x00", ""))


def _expand(value, binary: Path) -> str:
    return str(value).replace("{bin}", str(binary))


def _run(cmd: list[str], timeout: float, env: dict) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
        return proc.returncode, _clean(proc.stdout + proc.stderr)
    except subprocess.TimeoutExpired as exc:
        return 124, _clean((exc.stdout or b"") + (exc.stderr or b""))


def _run_pty(cmd: list[str], timeout: float, env: dict, expect: str | None) -> tuple[int, str]:
    """Run an interactive command under a pseudo-terminal.

    Some CLIs only produce a result on the interactive path; ``script`` gives us
    a tty without a human. We poll the transcript and stop as soon as the
    expected marker appears.
    """
    script = shutil.which("script")
    if not script:
        return 127, "script(1) not available"
    log = Path(tempfile.mkstemp(prefix="binpatch-pty-", suffix=".log")[1])
    proc = subprocess.Popen(
        [script, "-q", str(log), *cmd],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
        start_new_session=True,
    )
    deadline = time.time() + timeout
    text = ""
    try:
        while time.time() < deadline:
            time.sleep(1)
            text = _clean(log.read_bytes())
            if expect and expect in text:
                return 0, text
            if proc.poll() is not None:
                break
        return (0 if proc.poll() == 0 else 124), text
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            log.unlink()
        except OSError:
            pass


def _compile(pattern: str | None, where: str, ignore_case: bool = False) -> re.Pattern | None:
    if not pattern:
        return None
    try:
        return re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except re.error as exc:
        raise ValueError(f"invalid regex in {where}: {exc}") from None


def run(binary: Path, profile: dict, verbose: bool = False) -> list[CheckResult]:
    spec = profile.get("verify") or {}
    # Compile once, up front: a bad pattern should be a profile error, not a
    # crash halfway through a check.
    default_deny = _compile(spec.get("deny_regex"), "verify.deny_regex", ignore_case=True)
    env = dict(os.environ)
    for key, value in (spec.get("env") or {}).items():
        env[key] = _expand(value, binary)

    results: list[CheckResult] = []
    for check in spec.get("checks", []):
        cid = check.get("id", "check")
        deny = default_deny
        if "deny_regex" in check:
            deny = _compile(check["deny_regex"], f"check {cid}.deny_regex", ignore_case=True)
        expect_re = _compile(check.get("expect_regex"), f"check {cid}.expect_regex")
        timeout = float(check.get("timeout", 60))

        if "pty" in check:
            cmd = [str(binary)] + [_expand(a, binary) for a in check["pty"]]
            code, out = _run_pty(cmd, timeout, env, check.get("expect_contains"))
        else:
            cmd = [_expand(a, binary) for a in check["run"]]
            code, out = _run(cmd, timeout, env)

        problems = []
        if "expect_exit" in check:
            if code != check["expect_exit"]:
                problems.append(f"exit {code} != {check['expect_exit']}")
        elif code != 0:
            problems.append(f"exit {code}")
        if "expect_contains" in check and check["expect_contains"] not in out:
            problems.append(f"missing {check['expect_contains']!r}")
        if expect_re and not expect_re.search(out):
            problems.append(f"no match for /{check['expect_regex']}/")
        if deny and deny.search(out):
            problems.append("restriction notice present")

        ok = not problems
        detail = "; ".join(problems) if problems else (check.get("label") or "ok")
        if verbose and not ok:
            detail += f" | output: {out.strip()[:300]}"
        results.append(CheckResult(cid, ok, detail))
    return results
