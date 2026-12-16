"""Go symbol lookup via the pclntab (``__gopclntab``).

Go binaries carry a function table that survives stripping. Reading it directly
gives exact function boundaries in milliseconds, with no disassembler and no
external tool. That is the whole reason this project can stay dependency-free.

Supported magic values: 0xFFFFFFF1 and 0xFFFFFFF0 (Go 1.18+ layout).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .macho import MachO, Text

GO_MAGICS = (0xFFFFFFF1, 0xFFFFFFF0)


class GoSymbolError(ValueError):
    pass


@dataclass(frozen=True)
class Function:
    start: int  # file offset
    end: int  # file offset (exclusive)
    name: str

    @property
    def size(self) -> int:
        return self.end - self.start


def _try_table(data: bytes, text: Text, base: int) -> list[Function] | None:
    try:
        if base + 72 > len(data):
            return None
        # ptr_size must be 8 for 64-bit
        if data[base + 6 : base + 8] != b"\x04\x08":
            return None
        nfunc = struct.unpack_from("<Q", data, base + 8)[0]
        start, fn_off, cu_off, ftab, pctab, pcln = struct.unpack_from("<6Q", data, base + 24)
        if start not in (0, text.addr):
            return None
        if not (0 < nfunc < 500_000):
            return None
        if not (72 <= fn_off < cu_off <= ftab < pctab < pcln and base + pcln < len(data)):
            return None
        entries_at = base + pcln
        names_at = base + fn_off
        if entries_at + 8 * (nfunc + 1) > len(data):
            return None

        out: list[Function] = []
        previous = -1
        for i in range(nfunc):
            entry, func_off = struct.unpack_from("<II", data, entries_at + i * 8)
            if not (previous < entry < text.size and entry % 4 == 0):
                return None
            previous = entry
            info = entries_at + func_off
            if info + 8 > len(data) or struct.unpack_from("<I", data, info)[0] != entry:
                return None
            name_off = struct.unpack_from("<i", data, info + 4)[0]
            at = names_at + name_off
            if not (names_at <= at < base + cu_off):
                return None
            end = data.find(b"\0", at, min(base + cu_off, at + 2048))
            if end <= at:
                return None
            out.append((text.offset + entry, data[at:end].decode("utf-8")))
        # last entry is an exclusive boundary, not a function start
        sentinel = struct.unpack_from("<I", data, entries_at + nfunc * 8)[0]
        if not (previous < sentinel <= text.size):
            return None

        funcs = [
            Function(out[i][0], out[i + 1][0] if i + 1 < len(out) else text.offset + sentinel, out[i][1])
            for i in range(len(out))
        ]
        return funcs
    except (struct.error, UnicodeDecodeError, IndexError):
        return None


def functions(macho: MachO) -> list[Function]:
    """Return every function in the image, sorted by address."""
    data = macho.data
    pattern_magics = GO_MAGICS
    results: list[list[Function]] = []
    for magic in pattern_magics:
        needle = struct.pack("<I", magic) + b"\0\0"
        pos = 0
        while True:
            base = data.find(needle, pos)
            if base < 0:
                break
            pos = base + 1
            table = _try_table(data, macho.text, base)
            if table:
                results.append(table)
    if len(results) != 1:
        raise GoSymbolError(f"expected exactly one Go pclntab, found {len(results)}")
    return results[0]


def find_unique(macho: MachO, name: str) -> Function:
    """Find one function by name, falling back to a qualified-name suffix.

    Go records fully qualified names (``pkg/path.(*T).Method``), so a caller
    usually has the trailing part only. Exact matches win; otherwise the name
    must uniquely match as a suffix. Ambiguity is an error, never a guess.
    """
    all_funcs = functions(macho)
    exact = [f for f in all_funcs if f.name == name]
    matches = exact or [f for f in all_funcs if f.name.endswith(name)]
    if len(matches) != 1:
        raise GoSymbolError(f"function {name!r} matched {len(matches)} times; refusing to guess")
    return matches[0]


def find_suffix(macho: MachO, suffix: str) -> Function:
    """Find one function whose name ends with ``suffix`` (e.g. a method name)."""
    matches = [f for f in functions(macho) if f.name.endswith(suffix)]
    if len(matches) != 1:
        raise GoSymbolError(f"suffix {suffix!r} matched {len(matches)} functions")
    return matches[0]
