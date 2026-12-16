"""Smoke tests that need no binary fixture.

Run with: python3 -m unittest discover -s tests -v
"""

import unittest

from binpatch import isa
from binpatch.cli import build_parser
from binpatch.strategies import REGISTRY, StrategyError, get


class TestIsa(unittest.TestCase):
    def test_cmp_immediate_roundtrip(self):
        # CMP x8, #9  -> 0xf100251f
        self.assertTrue(isa.is_cmp_immediate(0xF100251F, 9))
        self.assertFalse(isa.is_cmp_immediate(0xF100251F, 8))
        # CMP w7, #114 ('r') -> 0x7101c8ff
        self.assertTrue(isa.is_cmp_immediate(0x7101C8FF, 114, wide=False))

    def test_branch_encodings(self):
        # B.NE with imm19 = -10
        target, kind = isa.branch_target(0x54FFFEC1, 0x1000)
        self.assertEqual(kind, "b.cond")
        self.assertEqual(target, 0x1000 - 40)

        # B with imm26 = -10
        target, kind = isa.branch_target(0x17FFFFF6, 0x1000)
        self.assertEqual(kind, "b")
        self.assertEqual(target, 0x1000 - 40)

    def test_encode_b_matches_observed_patch(self):
        # A real patch seen in the wild: B.NE 0x54fff901 -> B 0x17ffffc8,
        # i.e. a back edge 0xE0 bytes behind the branch.
        self.assertEqual(isa.encode_b(0x20152C0, 0x20151E0), 0x17FFFFC8)

    def test_err_check(self):
        self.assertTrue(isa.is_err_check(0xB5000960))  # CBNZ x0
        self.assertTrue(isa.is_err_check(0xB5001720))  # CBNZ x0
        self.assertFalse(isa.is_err_check(0xB5000961))  # CBNZ x1
        self.assertFalse(isa.is_err_check(0xD503201F))  # NOP


class TestRegistry(unittest.TestCase):
    def test_known_strategies(self):
        self.assertEqual(set(REGISTRY), {"branch-flip", "call-site-check"})

    def test_unknown_strategy_fails(self):
        with self.assertRaises(StrategyError):
            get("nope")


class TestCli(unittest.TestCase):
    def test_subcommands(self):
        parser = build_parser()
        args = parser.parse_args(["inspect", "--profile", "p.json", "--source", "b"])
        self.assertEqual(args.command, "inspect")
        with self.assertRaises(SystemExit):
            parser.parse_args(["patch"])


if __name__ == "__main__":
    unittest.main()
