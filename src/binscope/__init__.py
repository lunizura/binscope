"""binscope — triage any binary in seconds. Zero dependencies."""
from .analysis import capabilities, entropy, extract_strings, hashes, imphash
from .diff import diff_binaries, diff_bytes
from .formats import detect, parse
from .scan import BUILTIN_SIGNATURES, compile_pattern, scan
from .structparse import parse_struct

__version__ = "0.1.0"
__all__ = ["__version__", "parse", "detect", "entropy", "extract_strings",
           "hashes", "imphash", "capabilities", "diff_binaries", "diff_bytes",
           "scan", "compile_pattern", "BUILTIN_SIGNATURES", "parse_struct"]
