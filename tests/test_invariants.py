"""Invariant tests that need no binary: they pin the safety rules themselves."""

import tempfile
import unittest
from pathlib import Path

from binpatch.patch import PatchError, _check_expected, _discard
from binpatch.strategies import Finding, Site
from binpatch.verify import _compile


def finding(*sites):
    return Finding(strategy="t", status="needs_patch", sites=list(sites))


class TestExpectedPatch(unittest.TestCase):
    def test_match_passes(self):
        f = finding(Site(0x100, 0x54FFF901, 0x17FFFFC8))
        _check_expected(f, {"expected_patch": {"sites": [
            {"offset": "0x100", "after": "0x17ffffc8"}]}})

    def test_wrong_offset_raises(self):
        f = finding(Site(0x100, 0x54FFF901, 0x17FFFFC8))
        with self.assertRaises(PatchError):
            _check_expected(f, {"expected_patch": {"sites": [
                {"offset": "0x104", "after": "0x17ffffc8"}]}})

    def test_wrong_word_raises(self):
        f = finding(Site(0x100, 0x54FFF901, 0x17FFFFC8))
        with self.assertRaises(PatchError):
            _check_expected(f, {"expected_patch": {"sites": [
                {"offset": "0x100", "after": "0x17ffffc9"}]}})

    def test_missing_site_raises(self):
        f = finding(Site(0x100, 0, 0xD503201F), Site(0x200, 0, 0xD503201F))
        with self.assertRaises(PatchError):
            _check_expected(f, {"expected_patch": {"sites": [
                {"offset": "0x100", "after": "0xd503201f"}]}})

    def test_absent_expectation_is_not_an_error(self):
        _check_expected(finding(Site(0x100, 0, 0)), {})


class TestDiscard(unittest.TestCase):
    def test_removes_output_and_sidecar(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "agy"
            out.write_bytes(b"x")
            side = out.with_suffix(".entitlements.plist")
            side.write_bytes(b"y")
            _discard(out)
            self.assertFalse(out.exists())
            self.assertFalse(side.exists())

    def test_missing_files_are_tolerated(self):
        with tempfile.TemporaryDirectory() as d:
            _discard(Path(d) / "never-existed")


class TestRegexValidation(unittest.TestCase):
    def test_bad_pattern_is_a_value_error(self):
        with self.assertRaises(ValueError):
            _compile("([unclosed", "test")

    def test_empty_is_none(self):
        self.assertIsNone(_compile("", "test"))
        self.assertIsNone(_compile(None, "test"))


if __name__ == "__main__":
    unittest.main()
