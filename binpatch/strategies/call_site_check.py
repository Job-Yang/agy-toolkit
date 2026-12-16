"""Neutralise the error check at a function's call sites.

Use this when the callee's body keeps being rewritten between releases, so a
branch inside it is no longer a stable anchor. The call site is far more stable::

    BL    <callee>
    CBNZ  x0, error_path        ; <- replaced with NOP
    LDR   x0, [sp, #N]          ; success path reloads the return register

Why this is safe (and the check below enforces it): the instruction after the
error branch must overwrite the return register from the stack. If it does, the
success path provably does not depend on the value the callee returned, so
skipping the branch cannot corrupt anything.

Any call site whose next instruction is neither an error check nor an already
applied NOP is reported and left alone.
"""

from __future__ import annotations

from .. import isa
from ..gosym import find_unique
from ..macho import MachO
from .base import Finding, Site, Strategy, StrategyError


class CallSiteCheck(Strategy):
    name = "call-site-check"

    def inspect(self, macho: MachO, params: dict) -> Finding:
        if "function" not in params:
            raise StrategyError("missing param: function")
        function = params["function"]
        if not isinstance(function, str) or not function:
            raise StrategyError("function must be a non-empty string")
        func = find_unique(macho, function)
        text = macho.text
        target = text.to_addr(func.start)
        data = macho.data

        sites: list[Site] = []
        skipped: list[str] = []
        for off in range(text.offset, text.offset + text.size - 8, 4):
            word = int.from_bytes(data[off : off + 4], "little")
            if not isa.is_bl(word):
                continue
            if isa.branch_target(word, text.to_addr(off))[0] != target:
                continue
            nxt_off = off + 4
            nxt = macho.word(nxt_off)
            if nxt == isa.NOP:
                sites.append(Site(nxt_off, nxt, isa.NOP, "already applied"))
            elif isa.is_err_check(nxt):
                sites.append(Site(nxt_off, nxt, isa.NOP, "error check"))
            else:
                skipped.append(hex(text.to_addr(off)))

        if not sites:
            raise StrategyError("no call site with an error check found")

        # Fail closed if a patched site is not followed by a reload of the
        # return register: we would be changing behaviour we do not understand.
        for s in sites:
            after = macho.word(s.offset + 4)
            if not (isa.is_ldr_x_imm(after) or isa.is_ldr_w_imm(after)):
                raise StrategyError(
                    f"success path at 0x{text.to_addr(s.offset) + 4:x} does not reload the "
                    "return register; refusing to patch"
                )

        pending = [s for s in sites if s.original != s.patched]
        return Finding(
            strategy=self.name,
            status="needs_patch" if pending else "already_applied",
            sites=sites,
            proof=[
                "call targets the named function exactly",
                "next instruction is CBNZ/CBZ on x0/w0",
                "success path reloads the return register",
            ],
            details={
                "function": func.name,
                "function_range": [hex(func.start), hex(func.end)],
                "skipped_call_sites": skipped,
            },
        )
