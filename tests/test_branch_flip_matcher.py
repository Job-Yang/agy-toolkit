"""Regression tests for the branch-flip matcher, built from raw instructions.

These exist because a real bug shipped past the first test suite: the matcher
assumed the constant register was the same as the loaded-value register, so it
skipped the correct site and matched a different loop that happened to look
similar. The binary was patched, signed, and did nothing.

Encoding instructions by hand is the point: it pins the *shape* the strategy
claims to recognise, independently of any particular build.
"""

import unittest

from binpatch.macho import Text
from binpatch.strategies.branch_flip import _match

BASE = 0x1000
SIZE = 0x100

# Real encodings observed in Go output.
CMP_X4_9 = 0xF100249F
CMP_X8_9 = 0xF100251F
LDR_X4_X3 = 0xF9400064
LDR_X8_X7 = 0xF94000E8
LDRB_W3_X3_8 = 0x39402063
LDRB_W7_X7_8 = 0x394020E7
CMP_X4_X5 = 0xEB05009F
CMP_X8_X6 = 0xEB06011F
CMP_W3_114 = 0x7101C87F
CMP_W7_114 = 0x7101C8FF
MOVZ_X5 = 0xD28E4CC5
MOVK_X5_16 = 0xF2ACACA5
MOVK_X5_32 = 0xF2CE85A5
MOVK_X5_48 = 0xF2ECAD25
MOVZ_X6 = 0xD28E4CC6
MOVK_X6_16 = 0xF2ACACA6
MOVK_X6_32 = 0xF2CE85A6
MOVK_X6_48 = 0xF2ECAD26
NOP = 0xD503201F


def b_cond(pc_off: int, target_off: int, cond: int = 1) -> int:
    imm = ((BASE + target_off) - (BASE + pc_off)) // 4
    return 0x54000000 | ((imm & 0x7FFFF) << 5) | cond


def build(entries: dict[int, int]) -> bytes:
    buf = bytearray(SIZE)
    for off, word in entries.items():
        buf[off : off + 4] = word.to_bytes(4, "little")
    return bytes(buf)


PARAMS = {"compare_value": 9, "prefix": "free-tie", "tail": "r"}


def match(data: bytes, at: int):
    text = Text(offset=0, addr=BASE, size=SIZE)
    return _match(data, text, 0, SIZE, at, PARAMS)


class TestInlineLayout(unittest.TestCase):
    def setUp(self):
        # loop head at 0x00, site at 0x40, constant rebuilt inline into x5
        self.data = build({
            0x00: NOP,
            0x40: CMP_X4_9,
            0x44: b_cond(0x44, 0x00),
            0x48: LDR_X4_X3,
            0x4C: MOVZ_X5,
            0x50: MOVK_X5_16,
            0x54: MOVK_X5_32,
            0x58: MOVK_X5_48,
            0x5C: CMP_X4_X5,
            0x60: b_cond(0x60, 0x00),
            0x64: LDRB_W3_X3_8,
            0x68: CMP_W3_114,
            0x6C: b_cond(0x6C, 0x00),
        })

    def test_matches(self):
        hit = match(self.data, 0x40)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["layout"], "inline")
        self.assertEqual(hit["branch"], 0x44)
        self.assertEqual(hit["loop"], 0x00)
        self.assertFalse(hit["applied"])

    def test_wrong_tail_byte_does_not_match(self):
        data = bytearray(self.data)
        data[0x68:0x6C] = (CMP_W3_114 ^ (1 << 10)).to_bytes(4, "little")  # 113
        self.assertIsNone(match(bytes(data), 0x40))

    def test_constant_in_a_different_register_still_matches(self):
        # The bug: constant in x5 while the loaded value is in x4. The matcher
        # must read the register from the instruction, not assume.
        self.assertIsNotNone(match(self.data, 0x40))


class TestHoistedLayout(unittest.TestCase):
    def setUp(self):
        self.data = build({
            0x00: MOVZ_X6,
            0x04: MOVK_X6_16,
            0x08: MOVK_X6_32,
            0x0C: MOVK_X6_48,
            0x10: NOP,
            0x40: CMP_X8_9,
            0x44: b_cond(0x44, 0x10),
            0x48: LDR_X8_X7,
            0x4C: CMP_X8_X6,
            0x50: b_cond(0x50, 0x10),
            0x54: LDRB_W7_X7_8,
            0x58: CMP_W7_114,
            0x5C: b_cond(0x5C, 0x10),
        })

    def test_matches(self):
        hit = match(self.data, 0x40)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["layout"], "hoisted")
        self.assertEqual(hit["loop"], 0x10)

    def test_missing_constant_does_not_match(self):
        data = bytearray(self.data)
        for off in (0x00, 0x04, 0x08, 0x0C):
            data[off : off + 4] = NOP.to_bytes(4, "little")
        self.assertIsNone(match(bytes(data), 0x40))


class TestAlreadyApplied(unittest.TestCase):
    def test_unconditional_branch_is_reported_as_applied(self):
        data = bytearray(build({
            0x00: NOP,
            0x40: CMP_X4_9,
            0x48: LDR_X4_X3,
            0x4C: MOVZ_X5,
            0x50: MOVK_X5_16,
            0x54: MOVK_X5_32,
            0x58: MOVK_X5_48,
            0x5C: CMP_X4_X5,
            0x60: b_cond(0x60, 0x00),
            0x64: LDRB_W3_X3_8,
            0x68: CMP_W3_114,
            0x6C: b_cond(0x6C, 0x00),
        }))
        imm = (0x00 - 0x44) // 4
        data[0x44:0x48] = (0x14000000 | (imm & 0x3FFFFFF)).to_bytes(4, "little")
        hit = match(bytes(data), 0x40)
        self.assertIsNotNone(hit)
        self.assertTrue(hit["applied"])


if __name__ == "__main__":
    unittest.main()
