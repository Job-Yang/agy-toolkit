"""binpatch — version-pinned binary patching with proofs, not guesses.

Standard library only. macOS for the re-signing step; the analysis code is
platform-independent.
"""

__version__ = "0.1.0"

from .macho import MachO, MachOError, Text  # noqa: F401
from .gosym import Function, GoSymbolError, find_suffix, find_unique, functions  # noqa: F401
