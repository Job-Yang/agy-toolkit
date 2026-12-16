"""Framework: inspect, apply, re-sign, re-verify.

The rules encoded here are the point of the project:

1. never write to the source;
2. never overwrite an existing output;
3. change only the bytes a strategy named, nothing else;
4. re-read the result and prove it now reports ``already_applied``;
5. keep the source byte-identical (checked before and after).

A strategy that cannot satisfy these is rejected rather than trusted.
"""

from __future__ import annotations

import hashlib
import json
import plistlib
import shutil
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from .macho import MachO
from .strategies import Finding, get as get_strategy


class PatchError(RuntimeError):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(argv: list[str], what: str) -> bytes:
    result = subprocess.run(argv, capture_output=True, timeout=120)
    if result.returncode != 0:
        raise PatchError(f"{what} failed: {result.stderr.decode('utf-8', 'replace')[-1500:]}")
    return result.stdout


def inspect(source: Path, profile: dict, check_fingerprint: bool = True) -> Finding:
    data = source.read_bytes()

    # A version file is pinned to one build. Refusing a mismatched source is
    # what makes "download the profile and run it" safe.
    # The post-sign re-inspection deliberately skips this: there we are checking
    # the *output*, whose hash is expected to differ.
    expected = profile.get("source_sha256")
    if check_fingerprint and expected:
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            raise PatchError(
                f"source fingerprint mismatch\n  expected {expected}\n  actual   {actual}\n"
                "This profile is pinned to one official build. If you are pointing it at "
                "a patched output, use `binpatch verify` instead."
            )

    macho = MachO(data)
    strategy = get_strategy(profile["strategy"])
    finding = strategy.inspect(macho, profile.get("params", {}))
    _check_expected(finding, profile)
    return finding


def _check_expected(finding: Finding, profile: dict) -> None:
    """Compare the strategy's result against the sites recorded for this build.

    The strategy answers "what does this shape match here". ``expected_patch``
    answers "what did we verify last time". If they disagree, the shape matched
    somewhere else — which is exactly the silent failure this project exists to
    prevent, so it is an error rather than a warning.
    """
    expected_spec = profile.get("expected_patch") or {}
    expected_sites = expected_spec.get("sites") or []
    if not expected_sites:
        return
    expected = sorted(
        (int(s["offset"], 16), int(s["after"], 16)) for s in expected_sites
    )
    actual = sorted((s.offset, s.patched) for s in finding.sites)
    if expected != actual:
        def fmt(items):
            return ", ".join(f"0x{off:x}=0x{word:08x}" for off, word in items)
        raise PatchError(
            "patch sites do not match expected_patch\n"
            f"  expected {fmt(expected)}\n"
            f"  actual   {fmt(actual)}"
        )


def report_dict(finding: Finding, **extra) -> dict:
    payload = {
        "strategy": finding.strategy,
        "status": finding.status,
        "changed_instruction_bytes": finding.changed_bytes,
        "sites": [
            {
                "offset": hex(s.offset),
                "original": f"0x{s.original:08x}",
                "patched": f"0x{s.patched:08x}",
                "note": s.note,
            }
            for s in finding.sites
        ],
        "proof": finding.proof,
        "details": finding.details,
    }
    payload.update(extra)
    return payload


def _entitlements_of(path: Path) -> bytes:
    """Read the existing entitlements as XML; empty dict when there are none."""
    result = subprocess.run(
        ["codesign", "-d", "--entitlements", ":-", str(path)],
        capture_output=True,
        timeout=60,
    )
    raw = result.stdout.strip()
    if raw:
        try:
            plistlib.loads(raw)
            return raw
        except Exception:
            pass
    return plistlib.dumps({})


def _sign(path: Path, entitlements: bytes, identifier: str | None = None) -> None:
    ent = path.with_suffix(path.suffix + ".entitlements.plist")
    if ent.exists():
        ent.unlink()
    ent.write_bytes(entitlements)
    cmd = ["codesign", "--force", "--sign", "-"]
    if identifier:
        cmd += ["--identifier", identifier]
    cmd += ["--entitlements", str(ent), str(path)]
    _run(cmd, "codesign")
    _run(["codesign", "--verify", "--strict", str(path)], "codesign verify")


def _discard(path: Path) -> None:
    for p in (path, path.with_suffix(path.suffix + ".entitlements.plist")):
        try:
            p.unlink()
        except OSError:
            pass


def _apply_and_sign(source: Path, output: Path, data: bytearray, touched: set[int],
                    profile: dict, source_sha: str) -> str:
    """Write the patched bytes, prove only they changed, sign, and re-inspect."""
    output.write_bytes(bytes(data))

    # Only the intended words may differ. Compare the untouched spans in bulk so
    # this stays fast on very large images.
    original = source.read_bytes()
    cursor = 0
    for off in sorted(touched):
        if original[cursor:off] != bytes(data[cursor:off]):
            raise PatchError(f"unexpected modification before 0x{off:x}")
        cursor = off + 4
    if original[cursor:] != bytes(data[cursor:]):
        raise PatchError(f"unexpected modification after 0x{cursor:x}")

    # Reproducibility anchor: the hash of the code before signing. Signature
    # bytes depend on the signing identity, so they are not stable; this is.
    code_sha = hashlib.sha256(bytes(data)).hexdigest()

    _sign(output, _entitlements_of(source), profile.get("sign_identifier"))

    after = inspect(output, profile, check_fingerprint=False)
    if after.status != "already_applied":
        raise PatchError(f"post-sign verification failed (status={after.status})")
    if _sha256(source) != source_sha:
        raise PatchError("source changed during patching")
    return code_sha


def patch(source: Path, output: Path, profile: dict) -> dict:
    if sys.platform != "darwin":
        raise PatchError("re-signing is implemented for macOS only")
    if not source.is_file() or source.is_symlink():
        raise PatchError(f"source must be a regular file: {source}")
    if output.exists() or output.is_symlink():
        raise PatchError(f"output already exists, refusing to overwrite: {output}")
    if not output.parent.is_dir():
        raise PatchError(f"output directory does not exist: {output.parent}")

    source_sha = _sha256(source)
    finding = inspect(source, profile)
    if finding.status != "needs_patch":
        raise PatchError(f"nothing to patch (status={finding.status})")

    data = bytearray(source.read_bytes())
    touched: set[int] = set()
    for site in finding.sites:
        if site.original == site.patched:
            continue
        current = int.from_bytes(data[site.offset : site.offset + 4], "little")
        if current != site.original:
            raise PatchError(f"byte drift at 0x{site.offset:x}")
        data[site.offset : site.offset + 4] = site.patched.to_bytes(4, "little")
        touched.add(site.offset)

    shutil.copy2(source, output)
    try:
        code_sha = _apply_and_sign(source, output, data, touched, profile, source_sha)
    except BaseException:
        # A failed run must not leave a file that blocks the retry.
        _discard(output)
        raise

    payload = report_dict(
        finding,
        source=str(source),
        source_sha256=source_sha,
        output=str(output),
        code_sha256=code_sha,
        output_sha256=_sha256(output),
        codesign_verified=True,
        source_unchanged=True,
    )
    return payload


def write_report(payload: dict, path: Path) -> None:
    if path.exists():
        raise PatchError(f"report already exists: {path}")
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
