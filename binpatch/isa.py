"""Just enough AArch64 decoding to recognise the few shapes we patch.

Every helper here is a *matcher*, not a disassembler: it answers "is this the
instruction I expect?" and nothing more. Unrecognised encodings return False so
a strategy fails closed instead of guessing.
"""

from __future__ import annotations

NOP = 0xD503201F


def signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def is_b_cond(word: int) -> bool:
    return word & 0xFF000010 == 0x54000000


def is_b_uncond(word: int) -> bool:
    return word & 0xFC000000 == 0x14000000


def is_bl(word: int) -> bool:
    return word & 0xFC000000 == 0x94000000


def branch_target(word: int, pc: int) -> tuple[int, str]:
    """Decode a B/BL/B.cond into (target address, kind).

    kind is "b.cond" (any condition), "b" or "bl".
    """
    if is_b_cond(word):
        return pc + signed((word >> 5) & 0x7FFFF, 19) * 4, "b.cond"
    if is_b_uncond(word):
        return pc + signed(word & 0x3FFFFFF, 26) * 4, "b"
    if is_bl(word):
        return pc + signed(word & 0x3FFFFFF, 26) * 4, "bl"
    raise ValueError("not a branch instruction")


def cond_name(word: int) -> str:
    names = [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
    ]
    return names[word & 0xF]


def is_cmp_immediate(word: int, value: int, wide: bool = True) -> bool:
    """CMP <reg>, #imm  (SUBS with Rd = XZR)."""
    opcode = (0xF100001F if wide else 0x7100001F) | (value << 10)
    return word & ~0x3E0 == opcode


def is_cmp_register(word: int) -> bool:
    """CMP <reg>, <reg>  (SUBS with Rd = XZR)."""
    return word & 0xFFE0FC1F == 0xEB00001F


def cmp_registers(word: int) -> tuple[int, int]:
    """Return (rn, rm) for a CMP-register instruction."""
    return (word >> 5) & 31, (word >> 16) & 31


def is_ldr_x_imm(word: int) -> bool:
    return word & 0xFFC00000 == 0xF9400000


def is_ldr_w_imm(word: int) -> bool:
    return word & 0xFFC00000 == 0xB9400000


def is_ldrb_imm(word: int) -> bool:
    return word & 0xFFC00000 == 0x39400000


def load_imm_parts(word: int) -> tuple[int, int, int]:
    """(rt, rn, imm12) for LDR/LDRB immediate forms."""
    return word & 31, (word >> 5) & 31, (word >> 10) & 0xFFF


def is_movz(word: int) -> bool:
    return word & 0xFF800000 == 0xD2800000


def is_movk(word: int) -> bool:
    return word & 0xFF800000 == 0xF2800000


def mov_imm_parts(word: int) -> tuple[int, int, int]:
    """(rd, imm16, shift) for MOVZ/MOVK."""
    return word & 31, (word >> 5) & 0xFFFF, ((word >> 21) & 3) * 16


ERR_CHECK_OPS = (0xB5000000, 0xB4000000, 0x35000000, 0x34000000)


def is_err_check(word: int) -> bool:
    """CBNZ/CBZ on x0 or w0 — the usual shape of Go's ``if err != nil``."""
    return word & 0xFF000000 in ERR_CHECK_OPS and (word & 31) == 0


def encode_b(from_pc: int, to_pc: int) -> int:
    return 0x14000000 | (((to_pc - from_pc) // 4) & 0x3FFFFFF)
