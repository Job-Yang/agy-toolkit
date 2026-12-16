"""Minimal, dependency-free Mach-O reader.

Only what a version-pinned binary patch needs: the ``__text`` section and the
address<->file-offset mapping. Thin 64-bit Mach-O images only (arm64 / x86_64).

The reader is deliberately strict: it validates load-command bounds and refuses
anything it does not fully understand, because silently guessing a layout is how
a patch ends up landing on the wrong bytes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_X86_64 = 0x01000007
LC_SEGMENT_64 = 0x19


class MachOError(ValueError):
    """Raised when the image is not a layout this reader can trust."""


@dataclass(frozen=True)
class Section:
    name: str
    addr: int
    size: int
    offset: int

    def contains_offset(self, off: int) -> bool:
        return self.offset <= off < self.offset + self.size

    def contains_addr(self, addr: int) -> bool:
        return self.addr <= addr < self.addr + self.size


@dataclass(frozen=True)
class Text:
    """The executable section, which is what patch strategies operate on."""

    offset: int
    addr: int
    size: int

    def to_offset(self, addr: int) -> int:
        return self.offset + (addr - self.addr)

    def to_addr(self, offset: int) -> int:
        return self.addr + (offset - self.offset)


class MachO:
    def __init__(self, data: bytes):
        self.data = data
        self._parse()

    def _parse(self) -> None:
        data = self.data
        if len(data) < 32:
            raise MachOError("file too small to be Mach-O")
        magic, cpu, _sub, _filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
            "<IiiIIIII", data, 0
        )
        if magic != MH_MAGIC_64:
            raise MachOError("only thin 64-bit Mach-O is supported")
        if cpu not in (CPU_TYPE_ARM64, CPU_TYPE_X86_64):
            raise MachOError(f"unsupported cpu type 0x{cpu:08x}")
        if not (0 < ncmds < 1024) or 32 + sizeofcmds > len(data):
            raise MachOError("invalid load command table")

        sections: list[Section] = []
        off = 32
        for _ in range(ncmds):
            cmd, length = struct.unpack_from("<II", data, off)
            if length < 8 or off + length > 32 + sizeofcmds:
                raise MachOError("load command out of bounds")
            if cmd == LC_SEGMENT_64:
                if length < 72:
                    raise MachOError("truncated segment command")
                _vmaddr, _vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, off + 24)
                if fileoff + filesize > len(data):
                    raise MachOError("segment exceeds file size")
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                if 72 + nsects * 80 > length:
                    raise MachOError("section table out of bounds")
                for n in range(nsects):
                    base = off + 72 + n * 80
                    name = data[base : base + 16].rstrip(b"\0").decode("utf-8", "replace")
                    addr, size, offset = struct.unpack_from("<QQI", data, base + 32)
                    if offset + size > len(data):
                        raise MachOError(f"section {name} exceeds file size")
                    sections.append(Section(name, addr, size, offset))
            off += length

        texts = [s for s in sections if s.name == "__text"]
        if len(texts) != 1:
            raise MachOError("cannot uniquely identify __text")
        t = texts[0]
        self.text = Text(t.offset, t.addr, t.size)
        self.sections = tuple(sections)

    def word(self, offset: int) -> int:
        if not (0 <= offset <= len(self.data) - 4):
            raise MachOError(f"read out of bounds at 0x{offset:x}")
        return struct.unpack_from("<I", self.data, offset)[0]

    def read(self, offset: int, size: int) -> bytes:
        if not (0 <= offset <= len(self.data) - size):
            raise MachOError(f"read out of bounds at 0x{offset:x}")
        return self.data[offset : offset + size]

    def section_of_offset(self, offset: int) -> Section | None:
        for s in self.sections:
            if s.contains_offset(offset):
                return s
        return None

    def section_of_addr(self, addr: int) -> Section | None:
        for s in self.sections:
            if s.contains_addr(addr):
                return s
        return None
