"""Flip the length-check branch inside a Go string-scan loop.

Typical target shape (Go, arm64)::

    CMP   xN, #<len>              ; candidate string length
    B.NE  loop                    ; <- flipped to unconditional B
    LDR   xM, [xP, #0]            ; first 8 bytes
    ... constant compare against "<prefix>" ...
    B.NE  loop
    LDRB  wK, [xP, #8]            ; 9th byte
    CMP   wK, #<tail>
    B.NE  loop

Flipping the first branch to unconditional ``B`` means the loop can never accept
the target string, which is what "this token is not in the list" means to the
caller. Only 4 bytes change.

Two constant layouts are supported, because Go's optimiser moves between them
without warning:

* ``inline``  — MOVZ/MOVK rebuilt inside the loop body (older builds)
* ``hoisted`` — the constant built once before the loop, compared by register
"""

from __future__ import annotations

from .. import isa
from ..gosym import find_unique
from ..macho import MachO
from .base import Finding, Site, Strategy, StrategyError


def _mov_sequence(data: bytes, start: int, end: int, reg: int, prefix: int) -> list[int]:
    """Offsets of MOVZ/MOVK runs that build ``prefix`` into ``reg``."""
    found = []
    for off in range(start, end - 12, 4):
        first = int.from_bytes(data[off : off + 4], "little")
        if not isa.is_movz(first) or isa.mov_imm_parts(first)[0] != reg:
            continue
        value, shifts, cur, ok = 0, [], off, True
        for n in range(4):
            word = int.from_bytes(data[cur : cur + 4], "little")
            expected = isa.is_movz(word) if n == 0 else isa.is_movk(word)
            if not expected:
                ok = False
                break
            rd, imm, shift = isa.mov_imm_parts(word)
            if rd != reg or shift in shifts:
                ok = False
                break
            shifts.append(shift)
            value = (value & ~(0xFFFF << shift)) | (imm << shift)
            cur += 4
        if ok and value == prefix and set(shifts) == {0, 16, 32, 48}:
            found.append(off)
    return found


def _match(data: bytes, text, func_start: int, func_end: int, at: int, p: dict):
    """Return a site dict if ``at`` starts the expected loop, else None."""
    len_val = p["compare_value"]
    prefix = int.from_bytes(p["prefix"].encode(), "little")
    tail = ord(p["tail"])
    word = lambda o: int.from_bytes(data[o : o + 4], "little")

    if not isa.is_cmp_immediate(word(at), len_val):
        return None
    try:
        loop_addr, kind = isa.branch_target(word(at + 4), text.to_addr(at + 4))
    except ValueError:
        return None
    loop = text.to_offset(loop_addr)  # report offsets everywhere
    if kind not in ("b.cond", "b") or not (func_start <= loop < at):
        return None
    if kind == "b.cond" and isa.cond_name(word(at + 4)) != "ne":
        return None

    ldr = word(at + 8)
    if not isa.is_ldr_x_imm(ldr):
        return None
    _, ptr, imm = isa.load_imm_parts(ldr)
    if imm != 0:
        return None
    value_reg = ldr & 31

    nxt = word(at + 12)
    if isa.is_movz(nxt):
        # inline: the constant is rebuilt here, in its own register
        const_reg = nxt & 31
        if const_reg in (ptr, value_reg):
            return None
        seq = _mov_sequence(data, at + 12, min(at + 32, func_end), const_reg, prefix)
        if len(seq) != 1 or seq[0] != at + 12:
            return None
        cur = at + 28
        cmp_word = word(cur)
        if not isa.is_cmp_register(cmp_word):
            return None
        rn, rm = isa.cmp_registers(cmp_word)
        if rn != value_reg or rm != const_reg:
            return None
        cur += 4
        layout = "inline"
    elif isa.is_cmp_register(nxt):
        # hoisted: compare against a register built earlier in the function
        rn, rm = isa.cmp_registers(nxt)
        if rn != value_reg or rm in (ptr, value_reg):
            return None
        if len(_mov_sequence(data, func_start, at, rm, prefix)) != 1:
            return None
        cur = at + 16
        layout = "hoisted"
    else:
        return None

    try:
        target, kind2 = isa.branch_target(word(cur), text.to_addr(cur))
    except ValueError:
        return None
    if kind2 != "b.cond" or target != loop_addr:
        return None

    ldrb = word(cur + 4)
    if not isa.is_ldrb_imm(ldrb):
        return None
    rt, rn, imm = isa.load_imm_parts(ldrb)
    if rn != ptr or imm != 8:
        return None

    cmp_tail = word(cur + 8)
    if not isa.is_cmp_immediate(cmp_tail, tail, wide=False):
        return None
    if (cmp_tail >> 5) & 31 != rt:
        return None

    try:
        target2, kind3 = isa.branch_target(word(cur + 12), text.to_addr(cur + 12))
    except ValueError:
        return None
    if kind3 != "b.cond" or target2 != loop_addr:
        return None

    branch_off = at + 4
    applied = word(branch_off) == isa.encode_b(text.to_addr(branch_off), loop_addr)
    return {
        "compare": at,
        "branch": branch_off,
        "loop": loop,
        "layout": layout,
        "applied": applied,
    }


class BranchFlip(Strategy):
    name = "branch-flip"

    def inspect(self, macho: MachO, params: dict) -> Finding:
        for key in ("function", "prefix", "tail"):
            if key not in params:
                raise StrategyError(f"missing param: {key}")

        function = params["function"]
        if not isinstance(function, str) or not function:
            raise StrategyError("function must be a non-empty string")
        prefix = params["prefix"]
        if not isinstance(prefix, str) or len(prefix.encode("utf-8")) != 8:
            raise StrategyError("prefix must be exactly 8 bytes (one arm64 register)")
        tail = params["tail"]
        if not isinstance(tail, str) or len(tail) != 1:
            raise StrategyError("tail must be a single character")
        compare_value = params.get("compare_value", 9)
        if (not isinstance(compare_value, int) or isinstance(compare_value, bool)
                or not 0 <= compare_value <= 4095):
            raise StrategyError("compare_value must be an integer in 0..4095 (CMP immediate)")

        p = {"compare_value": compare_value, "prefix": prefix, "tail": tail}
        func = find_unique(macho, function)
        if not (0 < func.size < 65536):
            raise StrategyError("function size out of expected range")

        data = macho.data
        candidates = []
        for at in range(func.start, func.end - 32, 4):
            hit = _match(data, macho.text, func.start, func.end, at, p)
            if hit:
                candidates.append(hit)

        # A function can legitimately contain more than one such loop (for
        # example one scanning a plan list and one scanning entitlements).
        # ``constant_layout`` narrows the choice without pinning an address.
        wanted = params.get("constant_layout", "any")
        if wanted not in ("any", "inline", "hoisted"):
            raise StrategyError(f"bad constant_layout: {wanted!r}")
        if wanted != "any":
            candidates = [c for c in candidates if c["layout"] == wanted]

        if len(candidates) != 1:
            seen = ", ".join(f"{c['layout']}@0x{c['compare']:x}" for c in candidates) or "none"
            raise StrategyError(
                f"expected exactly 1 match, found {len(candidates)} ({seen}); "
                "set constant_layout to narrow it"
            )
        c = candidates[0]

        branch_pc = macho.text.to_addr(c["branch"])
        patched = isa.encode_b(branch_pc, macho.text.to_addr(c["loop"]))
        site = Site(c["branch"], macho.word(c["branch"]), patched,
                    note=f"length branch ({c['layout']} constant)")
        return Finding(
            strategy=self.name,
            status="already_applied" if c["applied"] else "needs_patch",
            sites=[site],
            proof=[
                f"CMP #{p['compare_value']} immediately before the branch",
                "branch jumps back inside the same function",
                f"constant {p['prefix']!r} built for the compared register ({c['layout']})",
                f"9th byte compared with {p['tail']!r}",
            ],
            details={
                "function": func.name,
                "function_range": [hex(func.start), hex(func.end)],
                "compare": hex(c["compare"]),
                "loop": hex(c["loop"]),
                "layout": c["layout"],
            },
        )
